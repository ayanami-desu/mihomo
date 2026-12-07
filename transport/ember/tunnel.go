package ember

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type TunnelState uint8

const (
	TunnelInitWait TunnelState = 1
	TunnelActive   TunnelState = 2
	TunnelDead     TunnelState = 3
)

type winBucket struct {
	ackedBytes   uint64
	recvBytes    uint64
	retransBytes uint64
	dsackBytes   uint64
	rtoCount     uint32
}

// TunnelSnapshot captures a consistent view of a tunnel's 5-10s rolling telemetry,
// EWMA rates, SRTT, and liveness state.
type TunnelSnapshot struct {
	Metrics         TCPMetrics
	WinAckedBytes   uint64
	WinRecvBytes    uint64
	WinRetransBytes uint64
	WinDSackBytes   uint64
	WinRTOs         uint32
	InRTO           bool
	EWMATxRateBps   float64
	EWMARxRateBps   float64
	LastTrafficAt   time.Time
	SRTT            time.Duration
	HasRTT          bool
	ConsecPingMiss  int
}

// Tunnel represents one independent TCP + TLS 1.3 connection (§2.1, §6.2, §8.1).
// Leaf lock (mu): NEVER acquires Session.mu or Stream.mu while holding Tunnel.mu.
type Tunnel struct {
	ID            uint64
	Conn          net.Conn
	CreatedAt     time.Time
	maxHygieneAge time.Duration

	session *Session
	queue   *PriorityQueue
	writeMu sync.Mutex // serializes Conn.Write between writeLoop and final SESSION_CLOSE

	mu              sync.Mutex
	state           TunnelState
	connWriteIdx    uint8 // starts at 1 after c0 handshake record
	lastRxAuth      time.Time
	lastTrafficAt   time.Time
	srtt            time.Duration
	rttvar          time.Duration
	rttInitialized  bool
	pendingPings    map[uint64]time.Time
	consecPingMiss  int
	lastPingSent    time.Time
	nextIdlePing    time.Time
	lastTCPAcked    uint64
	lastTCPRecv     uint64
	tcpStatsInit    bool
	lastMetrics     TCPMetrics
	lastMetricsAt   time.Time
	currentLowat    int
	lastLowatAdjust time.Time

	// Dual-bucket 5-second rolling telemetry window (covers 5-10s).
	winCur          winBucket
	winPrev         winBucket
	winRotateAt     time.Time
	prevMetrics     TCPMetrics
	prevMetricsInit bool
	prevInRTO       bool
	prevConsecRTO   uint32
	lastTickInRTO   bool

	// Bidirectional application-layer EWMA throughput (B/s) + byte fallback when TCP_INFO unavailable.
	appTxBytes         atomic.Uint64
	appRxBytes         atomic.Uint64
	prevAppTxBytes     uint64
	prevAppRxBytes     uint64
	ewmaTxRateBps      float64
	ewmaRxRateBps      float64
	ewmaTxPendingBytes uint64
	ewmaRxPendingBytes uint64
	ewmaTxStart        time.Time
	ewmaRxStart        time.Time
	lastTxRateUpdate   time.Time
	lastRxRateUpdate   time.Time

	// Peer-collapse tracking for relative idle hygiene rotation.
	backlogSince time.Time
	collapsedAt  time.Time

	// Optional test hook for deterministic TCPMetrics simulation (nil -> ReadTCPMetrics).
	metricsReader func(net.Conn) TCPMetrics

	// Atomic mirrors for fast read without locking.
	stateAtomic        atomic.Uint32
	pastCStop          atomic.Bool
	currentLowatAtomic atomic.Int32

	closeOnce sync.Once
	doneCh    chan struct{}
}

func NewTunnel(id uint64, conn net.Conn, s *Session, initialState TunnelState) *Tunnel {
	now := time.Now()
	// Randomized hygiene age in [15m, 30m] (§9.1 / idle-only rotation)
	hygieneAge := 15*time.Minute + time.Duration(CryptoRandUint32n(15*60*1000))*time.Millisecond
	initLowat := DefaultNotsentLowat
	t := &Tunnel{
		ID:              id,
		Conn:            conn,
		CreatedAt:       now,
		maxHygieneAge:   hygieneAge,
		session:         s,
		queue:           NewPriorityQueue(),
		state:           initialState,
		connWriteIdx:    1, // c0 was already written in TUNNEL_INIT / TUNNEL_READY
		lastRxAuth:      now,
		lastTrafficAt:   now,
		srtt:            DefaultSRTT,
		rttvar:          DefaultRTTVAR,
		pendingPings:    make(map[uint64]time.Time),
		nextIdlePing:    now.Add(randomIdlePingInterval()),
		currentLowat:    initLowat,
		lastLowatAdjust: now,
		winRotateAt:     now,
		doneCh:          make(chan struct{}),
	}
	t.stateAtomic.Store(uint32(initialState))
	t.currentLowatAtomic.Store(int32(initLowat))
	rules := s.PaddingRules()
	if rules == nil || t.connWriteIdx >= rules.ConnStop {
		t.pastCStop.Store(true)
	}
	return t
}

func randomIdlePingInterval() time.Duration {
	// §8.1: 30s ± 50% (15s..45s)
	ms := 15000 + CryptoRandUint32n(30001)
	return time.Duration(ms) * time.Millisecond
}

func (t *Tunnel) State() TunnelState {
	return TunnelState(t.stateAtomic.Load())
}

func (t *Tunnel) IsActive() bool {
	return t.State() == TunnelActive
}

func (t *Tunnel) PastConnStop() bool {
	return t.pastCStop.Load()
}

func (t *Tunnel) QueuedBytes() int64 {
	return t.queue.QueuedBytes()
}

func (t *Tunnel) Done() <-chan struct{} {
	return t.doneCh
}

func (t *Tunnel) SetActive() bool {
	now := time.Now()
	t.mu.Lock()
	if t.state == TunnelDead {
		t.mu.Unlock()
		return false
	}
	t.state = TunnelActive
	t.stateAtomic.Store(uint32(TunnelActive))
	t.lastRxAuth = now
	t.lastTrafficAt = now
	t.lastLowatAdjust = now
	t.winRotateAt = now
	t.mu.Unlock()
	t.RefreshMetrics(now, false)
	t.CheckTCPProgress() // initialize kernel TCP progress baseline
	return true
}

// MarkDeadAndClose permanently freezes the tunnel queue and closes the underlying TLS/TCP conn.
func (t *Tunnel) MarkDeadAndClose() bool {
	changed := false
	t.mu.Lock()
	if t.state != TunnelDead {
		t.state = TunnelDead
		t.stateAtomic.Store(uint32(TunnelDead))
		changed = true
	}
	t.mu.Unlock()

	t.closeOnce.Do(func() {
		drained := t.queue.CloseAndDrain()
		for _, qf := range drained {
			if qf != nil && qf.Frame != nil {
				qf.Frame.Release()
			}
		}
		if t.Conn != nil {
			_ = t.Conn.Close()
		}
		close(t.doneCh)
	})
	return changed
}

// CloseWithFinalFrame freezes the queue, writes an optional final wire frame (e.g. SESSION_CLOSE)
// serialized via writeMu with a short deadline, and closes the underlying connection asynchronously.
func (t *Tunnel) CloseWithFinalFrame(wire []byte) {
	t.mu.Lock()
	t.state = TunnelDead
	t.stateAtomic.Store(uint32(TunnelDead))
	t.mu.Unlock()

	t.closeOnce.Do(func() {
		drained := t.queue.CloseAndDrain()
		for _, qf := range drained {
			if qf != nil && qf.Frame != nil {
				qf.Frame.Release()
			}
		}
		go func() {
			if len(wire) > 0 && t.Conn != nil {
				t.writeMu.Lock()
				_ = t.Conn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
				_, _ = t.Conn.Write(wire)
				t.writeMu.Unlock()
			}
			if t.Conn != nil {
				_ = t.Conn.Close()
			}
			close(t.doneCh)
		}()
	})
}

// Enqueue adds frames to the tunnel's 3-tier priority queue.
func (t *Tunnel) Enqueue(items ...*QueuedFrame) bool {
	if !t.IsActive() {
		return false
	}
	return t.queue.Enqueue(items...)
}

// NotifyStreamReady marks st ready for pull-based P2 transmission on this tunnel.
func (t *Tunnel) NotifyStreamReady(st *Stream, pendingBytes int64) bool {
	if !t.IsActive() {
		return false
	}
	return t.queue.MarkStreamReady(st, pendingBytes)
}

// EnqueueOpenAndReady atomically enqueues OPEN and marks st ready for pull-based PREOPEN DATA.
func (t *Tunnel) EnqueueOpenAndReady(openQF *QueuedFrame, st *Stream, pendingBytes int64) bool {
	if !t.IsActive() {
		return false
	}
	return t.queue.EnqueueOpenAndReady(openQF, st, pendingBytes)
}

// RemoveStream drops all queued frames and pull entries for streamID from this tunnel.
func (t *Tunnel) RemoveStream(streamID uint64) {
	t.queue.RemoveStream(streamID)
}

// RecordTraffic updates lastTrafficAt (only for application-level frames, NOT PING/PONG/WASTE).
func (t *Tunnel) RecordTraffic(now time.Time) {
	t.mu.Lock()
	if now.After(t.lastTrafficAt) {
		t.lastTrafficAt = now
	}
	t.mu.Unlock()
}

// LastTrafficAt returns the timestamp of the last application-level traffic on this tunnel.
func (t *Tunnel) LastTrafficAt() time.Time {
	t.mu.Lock()
	ts := t.lastTrafficAt
	t.mu.Unlock()
	return ts
}

// RecordAuthenticatedRx updates last_rx_authenticated ONLY after a valid TLS-decrypted frame is parsed (§8.1).
func (t *Tunnel) RecordAuthenticatedRx(now time.Time) {
	t.mu.Lock()
	t.lastRxAuth = now
	if t.consecPingMiss > 0 {
		t.consecPingMiss = 0
	}
	t.nextIdlePing = now.Add(randomIdlePingInterval())
	t.mu.Unlock()
}

// SendPing enqueues a padded P0 PING frame (16..256B padding per §8.1) and records its probe_token.
func (t *Tunnel) SendPing(now time.Time, countMiss bool) bool {
	var tb [8]byte
	_, _ = rand.Read(tb[:])
	token := binary.BigEndian.Uint64(tb[:])

	t.mu.Lock()
	if t.state != TunnelActive {
		t.mu.Unlock()
		return false
	}
	// Prune old pending pings (>30s) to keep map bounded.
	for k, ts := range t.pendingPings {
		if now.Sub(ts) > 30*time.Second {
			delete(t.pendingPings, k)
		}
	}
	t.pendingPings[token] = now
	t.lastPingSent = now
	if countMiss {
		t.consecPingMiss++
	}
	t.nextIdlePing = now.Add(randomIdlePingInterval())
	t.mu.Unlock()

	frame := &Frame{
		Type:       FramePing,
		Offset:     token,
		PaddingLen: RandomPadding(16, 256),
	}
	return t.Enqueue(&QueuedFrame{
		Frame:    frame,
		Priority: 0,
	})
}

// SendPong enqueues a padded P0 PONG frame on THIS EXACT tunnel echoing probe_token (§8.1).
func (t *Tunnel) SendPong(token uint64) bool {
	frame := &Frame{
		Type:       FramePong,
		Offset:     token,
		PaddingLen: RandomPadding(16, 256),
	}
	return t.Enqueue(&QueuedFrame{
		Frame:    frame,
		Priority: 0,
	})
}

// HandlePong processes an inbound PONG and updates RFC 6298 SRTT/RTTVAR if token matches (§8.1).
func (t *Tunnel) HandlePong(token uint64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sentAt, ok := t.pendingPings[token]
	if !ok {
		return // unknown/expired token: last_rx_authenticated was already updated; silently ignore.
	}
	delete(t.pendingPings, token)
	sample := now.Sub(sentAt)
	if sample < time.Millisecond {
		sample = time.Millisecond
	}
	if !t.rttInitialized {
		t.srtt = sample
		t.rttvar = sample / 2
		t.rttInitialized = true
	} else {
		diff := t.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		t.rttvar = (3*t.rttvar + diff) / 4
		t.srtt = (7*t.srtt + sample) / 8
	}
}

// SeedInitialRTT seeds SRTT/RTTVAR from the TUNNEL_INIT -> TUNNEL_READY handshake RTT,
// eliminating the 500ms DefaultSRTT initial poisoning on macOS, Windows, and non-TCP connections.
func (t *Tunnel) SeedInitialRTT(rtt time.Duration) {
	if rtt < time.Millisecond {
		rtt = time.Millisecond
	}
	t.mu.Lock()
	if !t.rttInitialized {
		t.srtt = rtt
		t.rttvar = rtt / 2
		t.rttInitialized = true
	}
	t.mu.Unlock()
}

// RecordRxRateSample feeds a receiver-side DRS rate sample into the tunnel's RX EWMA.
func (t *Tunnel) RecordRxRateSample(rateBps float64, now time.Time) {
	if rateBps <= 0 {
		return
	}
	t.mu.Lock()
	if t.ewmaRxRateBps == 0 || (!t.lastRxRateUpdate.IsZero() && now.Sub(t.lastRxRateUpdate) > 15*time.Second) {
		t.ewmaRxRateBps = rateBps
	} else {
		t.ewmaRxRateBps = 0.75*t.ewmaRxRateBps + 0.25*rateBps
	}
	t.lastRxRateUpdate = now
	t.mu.Unlock()
}

// RefreshMetrics queries kernel TCPMetrics (if supported), updates the 5s dual-bucket
// rolling telemetry window and bidirectional EWMA throughput, and optionally adapts TCP_NOTSENT_LOWAT.
func (t *Tunnel) RefreshMetrics(now time.Time, allowLowat bool) TCPMetrics {
	if t.Conn == nil && t.metricsReader == nil {
		return TCPMetrics{}
	}
	var m TCPMetrics
	if t.metricsReader != nil {
		m = t.metricsReader(t.Conn)
	} else {
		m = ReadTCPMetrics(t.Conn)
	}
	return t.applyMetrics(now, allowLowat, m)
}

func updateBidirectionalEWMA(
	deltaBytes uint64,
	now time.Time,
	lastMetricsAt time.Time,
	ewmaRate *float64,
	pending *uint64,
	winStart *time.Time,
	lastUpdate *time.Time,
) {
	if deltaBytes > 0 {
		if winStart.IsZero() {
			if !lastMetricsAt.IsZero() {
				*winStart = lastMetricsAt
			} else {
				*winStart = now
			}
		}
		*pending += deltaBytes
	}
	if *pending >= 16*1024 {
		dt := now.Sub(*winStart)
		if dt < 10*time.Millisecond {
			dt = 10 * time.Millisecond
		}
		sample := float64(*pending) / dt.Seconds()
		if *ewmaRate == 0 || (!lastUpdate.IsZero() && now.Sub(*lastUpdate) > 15*time.Second) {
			*ewmaRate = sample
		} else {
			*ewmaRate = 0.75*(*ewmaRate) + 0.25*sample
		}
		*pending = 0
		*winStart = time.Time{}
		*lastUpdate = now
	} else if !lastUpdate.IsZero() && now.Sub(*lastUpdate) > 15*time.Second {
		*ewmaRate = 0
		*pending = 0
		*winStart = time.Time{}
	}
}

func (t *Tunnel) rotateBucketsLocked(now time.Time) {
	if t.winRotateAt.IsZero() {
		t.winRotateAt = now
		return
	}
	elapsed := now.Sub(t.winRotateAt)
	if elapsed >= 10*time.Second {
		t.winPrev = winBucket{}
		t.winCur = winBucket{}
		t.winRotateAt = now
	} else if elapsed >= 5*time.Second {
		t.winPrev = t.winCur
		t.winCur = winBucket{}
		t.winRotateAt = now
	}
}

func (t *Tunnel) applyMetrics(now time.Time, allowLowat bool, m TCPMetrics) TCPMetrics {
	appTxCur := t.appTxBytes.Load()
	appRxCur := t.appRxBytes.Load()

	t.mu.Lock()
	t.rotateBucketsLocked(now)

	deltaAppTx := uint64(0)
	if appTxCur >= t.prevAppTxBytes {
		deltaAppTx = appTxCur - t.prevAppTxBytes
	}
	t.prevAppTxBytes = appTxCur

	deltaAppRx := uint64(0)
	if appRxCur >= t.prevAppRxBytes {
		deltaAppRx = appRxCur - t.prevAppRxBytes
	}
	t.prevAppRxBytes = appRxCur

	var deltaAcked, deltaRecv, deltaRetrans, deltaDSack uint64
	var rtoDelta uint32
	inRTO := false

	if m.Supported {
		if !t.prevMetricsInit {
			t.prevMetrics = m
			t.prevMetricsInit = true
			t.prevInRTO = m.InRTO
			t.prevConsecRTO = m.ConsecRTO
			inRTO = m.InRTO
		} else {
			if m.BytesAcked >= t.prevMetrics.BytesAcked {
				deltaAcked = m.BytesAcked - t.prevMetrics.BytesAcked
			}
			if m.BytesReceived >= t.prevMetrics.BytesReceived {
				deltaRecv = m.BytesReceived - t.prevMetrics.BytesReceived
			}
			if m.BytesRetrans >= t.prevMetrics.BytesRetrans {
				deltaRetrans = m.BytesRetrans - t.prevMetrics.BytesRetrans
			}
			if m.DSackBytes >= t.prevMetrics.DSackBytes {
				deltaDSack = m.DSackBytes - t.prevMetrics.DSackBytes
			}
			if m.TotalRTO > t.prevMetrics.TotalRTO {
				d := m.TotalRTO - t.prevMetrics.TotalRTO
				if d > math.MaxUint32 {
					rtoDelta = math.MaxUint32
				} else {
					rtoDelta = uint32(d)
				}
			} else if (!t.prevInRTO && m.InRTO) || (m.ConsecRTO > t.prevConsecRTO) {
				rtoDelta = 1
			}
			inRTO = m.InRTO || (m.TotalRTO > t.prevMetrics.TotalRTO)
			t.prevMetrics = m
			t.prevInRTO = m.InRTO
			t.prevConsecRTO = m.ConsecRTO
		}
	} else {
		deltaAcked = deltaAppTx
		deltaRecv = deltaAppRx
	}

	t.winCur.ackedBytes += deltaAcked
	t.winCur.recvBytes += deltaRecv
	t.winCur.retransBytes += deltaRetrans
	t.winCur.dsackBytes += deltaDSack
	t.winCur.rtoCount += rtoDelta

	updateBidirectionalEWMA(deltaAcked, now, t.lastMetricsAt, &t.ewmaTxRateBps, &t.ewmaTxPendingBytes, &t.ewmaTxStart, &t.lastTxRateUpdate)
	updateBidirectionalEWMA(deltaRecv, now, t.lastMetricsAt, &t.ewmaRxRateBps, &t.ewmaRxPendingBytes, &t.ewmaRxStart, &t.lastRxRateUpdate)

	t.lastMetrics = m
	t.lastMetricsAt = now
	t.lastTickInRTO = inRTO

	ewmaTxRate := t.ewmaTxRateBps
	curLowat := t.currentLowat
	lastLowatAt := t.lastLowatAdjust
	srtt := t.srtt
	if m.Supported && m.SRTT > 0 {
		srtt = m.SRTT
	}
	t.mu.Unlock()

	if allowLowat && m.Supported {
		maxLowat := MaxNotsentLowat
		rateBps := float64(m.DeliveryRateBps)
		if rateBps <= 0 {
			rateBps = ewmaTxRate
		}
		if rateBps > 0 {
			qDur := srtt / 3
			if qDur < 20*time.Millisecond {
				qDur = 20 * time.Millisecond
			}
			if qDur > 60*time.Millisecond {
				qDur = 60 * time.Millisecond
			}
			desired := int(rateBps * qDur.Seconds())
			if desired < MinNotsentLowat {
				desired = MinNotsentLowat
			}
			if desired > maxLowat {
				desired = maxLowat
			}

			shouldSet := false
			if desired > curLowat {
				// Fast scale-up (>= 250ms, >25% increase).
				if (desired-curLowat)*4 > curLowat && now.Sub(lastLowatAt) >= 250*time.Millisecond {
					shouldSet = true
				}
			} else if desired < curLowat {
				// Slow scale-down (>= 2s, >25% decrease) ONLY when neither app-limited nor in loss recovery.
				if (curLowat-desired)*4 > curLowat && !m.AppLimited && !inRTO && !m.InFastRecovery && now.Sub(lastLowatAt) >= 2*time.Second {
					shouldSet = true
				}
			}
			if shouldSet {
				if err := SetTCPNotSentLowat(t.Conn, desired); err == nil {
					t.mu.Lock()
					t.currentLowat = desired
					t.lastLowatAdjust = now
					t.mu.Unlock()
					t.currentLowatAtomic.Store(int32(desired))
				}
			}
		}
	}
	return m
}

// TelemetrySnapshot returns the tunnel's rolling 5-10s telemetry, EWMA rates, and SRTT,
// lazily refreshing if older than 100ms when Conn is present.
func (t *Tunnel) TelemetrySnapshot(now time.Time) TunnelSnapshot {
	t.mu.Lock()
	at := t.lastMetricsAt
	t.mu.Unlock()

	if (t.Conn != nil || t.metricsReader != nil) && (at.IsZero() || now.Sub(at) > 100*time.Millisecond) {
		_ = t.RefreshMetrics(now, false)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.rotateBucketsLocked(now)

	txRate := t.ewmaTxRateBps
	if !t.lastTxRateUpdate.IsZero() && now.Sub(t.lastTxRateUpdate) > 15*time.Second {
		txRate = 0
	}
	rxRate := t.ewmaRxRateBps
	if !t.lastRxRateUpdate.IsZero() && now.Sub(t.lastRxRateUpdate) > 15*time.Second {
		rxRate = 0
	}
	srtt := t.srtt
	hasRTT := t.rttInitialized
	if t.lastMetrics.Supported && t.lastMetrics.SRTT > 0 {
		srtt = t.lastMetrics.SRTT
		hasRTT = true
	}

	return TunnelSnapshot{
		Metrics:         t.lastMetrics,
		WinAckedBytes:   t.winCur.ackedBytes + t.winPrev.ackedBytes,
		WinRecvBytes:    t.winCur.recvBytes + t.winPrev.recvBytes,
		WinRetransBytes: t.winCur.retransBytes + t.winPrev.retransBytes,
		WinDSackBytes:   t.winCur.dsackBytes + t.winPrev.dsackBytes,
		WinRTOs:         t.winCur.rtoCount + t.winPrev.rtoCount,
		InRTO:           t.lastTickInRTO,
		EWMATxRateBps:   txRate,
		EWMARxRateBps:   rxRate,
		LastTrafficAt:   t.lastTrafficAt,
		SRTT:            srtt,
		HasRTT:          hasRTT,
		ConsecPingMiss:  t.consecPingMiss,
	}
}

// CachedMetrics returns the most recent kernel TCPMetrics (refreshing lazily if older than 100ms).
func (t *Tunnel) CachedMetrics(now time.Time) TCPMetrics {
	return t.TelemetrySnapshot(now).Metrics
}

// CheckTCPProgress inspects kernel TCPMetrics on the underlying TCP socket.
// If the kernel is actively receiving ACKs or inbound TCP segments from the peer,
// the tunnel is surviving heavy packet loss (NOT a unidirectional blackhole!),
// so we reset consecPingMiss and return true. Returns false on non-TCP conns or true blackholes.
func (t *Tunnel) CheckTCPProgress() bool {
	var m TCPMetrics
	if t.metricsReader != nil {
		m = t.metricsReader(t.Conn)
	} else {
		m = ReadTCPMetrics(t.Conn)
	}
	if !m.Supported {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tcpStatsInit {
		t.lastTCPAcked = m.BytesAcked
		t.lastTCPRecv = m.BytesReceived
		t.tcpStatsInit = true
		return false
	}
	if m.BytesAcked > t.lastTCPAcked || m.BytesReceived > t.lastTCPRecv {
		t.lastTCPAcked = m.BytesAcked
		t.lastTCPRecv = m.BytesReceived
		t.consecPingMiss = 0
		return true
	}
	return false
}

// SnapshotLiveness returns timing parameters for the 250ms liveness monitor.
func (t *Tunnel) SnapshotLiveness() (state TunnelState, lastRx, lastPing, nextIdle time.Time, srtt, rttvar time.Duration, consecMiss int) {
	t.mu.Lock()
	state = t.state
	lastRx = t.lastRxAuth
	lastPing = t.lastPingSent
	nextIdle = t.nextIdlePing
	srtt = t.srtt
	rttvar = t.rttvar
	consecMiss = t.consecPingMiss
	t.mu.Unlock()
	return
}

// SRTT returns the current smoothed RTT estimate (using kernel SRTT if no PONG sample yet).
func (t *Tunnel) SRTT() time.Duration {
	t.mu.Lock()
	init := t.rttInitialized
	d := t.srtt
	km := t.lastMetrics
	t.mu.Unlock()
	if !init && km.Supported && km.SRTT > 0 {
		return km.SRTT
	}
	return d
}

// KernelOrAppSRTT prefers live kernel TCP SRTT when available, falling back to app SRTT.
func (t *Tunnel) KernelOrAppSRTT() time.Duration {
	t.mu.Lock()
	km := t.lastMetrics
	d := t.srtt
	t.mu.Unlock()
	if km.Supported && km.SRTT > 0 {
		return km.SRTT
	}
	return d
}

// StartWriteLoop launches the tunnel's outbound write goroutine.
func (t *Tunnel) StartWriteLoop() {
	go t.writeLoop()
}

// StartReadLoop launches the tunnel's inbound read goroutine.
func (t *Tunnel) StartReadLoop() {
	go t.readLoop()
}

// StartLoops launches the tunnel's read and write goroutines.
func (t *Tunnel) StartLoops() {
	t.StartWriteLoop()
	t.StartReadLoop()
}

// effectiveBulkMaxPop returns the writeLoop pull batch cap clamped to [MaxFrameSize, 64 KiB].
func (t *Tunnel) effectiveBulkMaxPop() int {
	const bulkBatchMax = 64 * 1024
	n := int(t.currentLowatAtomic.Load())
	if n < MaxFrameSize {
		return MaxFrameSize
	}
	if n > bulkBatchMax {
		return bulkBatchMax
	}
	return n
}

func (t *Tunnel) writeLoop() {
	const bulkBatchMax = 64 * 1024
	wireBuf := make([]byte, 0, bulkBatchMax)
	txScratch := make([]byte, 4*MaxDataBodySize)
	var pullFrameSlots [8]Frame
	frames := make([]*Frame, 0, 16)

	for {
		maxPop := MaxFrameSize
		if t.PastConnStop() {
			maxPop = t.effectiveBulkMaxPop()
		}
		batch, pullStream, pullBudget, ok := t.queue.PopWork(maxPop)
		if !ok {
			return
		}
		frames = frames[:0]
		var streamRule *PaddingRule
		hasAppTraffic := false
		for _, qf := range batch {
			frames = append(frames, qf.Frame)
			if streamRule == nil && qf.StreamRule != nil {
				streamRule = qf.StreamRule
			}
			ft := qf.Frame.Type
			if ft == FrameOpen || ft == FrameOpenOk || ft == FrameData || ft == FrameFin {
				hasAppTraffic = true
			}
		}

		if pullStream != nil {
			pulledRule, hasMore, remPending := pullStream.PullTxFrames(t, pullBudget, txScratch, pullFrameSlots[:], &frames)
			if streamRule == nil && pulledRule != nil {
				streamRule = pulledRule
			}
			if len(frames) > len(batch) {
				hasAppTraffic = true
			}
			if hasMore {
				t.queue.MarkStreamReady(pullStream, remPending)
			}
		}

		if len(frames) == 0 {
			continue
		}
		if hasAppTraffic {
			t.RecordTraffic(time.Now())
		}

		// Determine if connection-level c1..c{conn_stop-1} applies.
		var connRule *PaddingRule
		if !t.PastConnStop() {
			rules := t.session.PaddingRules()
			t.mu.Lock()
			if rules != nil && t.connWriteIdx < rules.ConnStop {
				connRule = rules.ConnRules[t.connWriteIdx]
				t.connWriteIdx++
				if t.connWriteIdx >= rules.ConnStop {
					t.pastCStop.Store(true)
				}
			} else {
				t.pastCStop.Store(true)
			}
			t.mu.Unlock()
		}

		var wireWritten uint64
		for _, f := range frames {
			wireWritten += uint64(f.WireSize())
		}

		var err error
		t.writeMu.Lock()
		if connRule != nil {
			err = WriteShapedBatch(t.Conn, frames, connRule)
		} else if streamRule != nil {
			err = WriteShapedBatch(t.Conn, frames, streamRule)
		} else {
			wireBuf, err = WriteCoalescedFramesBuf(t.Conn, frames, wireBuf)
		}
		t.writeMu.Unlock()
		for _, f := range frames {
			f.Release()
		}
		if err != nil {
			t.session.OnTunnelDead(t, true, "write_error")
			return
		}
		if wireWritten > 0 {
			t.appTxBytes.Add(wireWritten)
		}
	}
}

func (t *Tunnel) readLoop() {
	dir := DirServerToClient
	if t.session.isServer {
		dir = DirClientToServer
	}
	br := bufio.NewReaderSize(t.Conn, 64*1024)
	scratch := make([]byte, 4096)
	for {
		frame, err := ReadFrame(br, dir, scratch)
		if err != nil {
			if t.State() == TunnelDead {
				return
			}
			// Distinguish wire protocol header/direction violation vs transport EOF/reset.
			if isProtoFrameError(err) {
				t.session.FailSession(ErrProtocolError, err.Error())
				return
			}
			t.session.OnTunnelDead(t, true, "read_error")
			return
		}
		// §8.1: ONLY authenticated, successfully parsed frames update last_rx_authenticated.
		now := time.Now()
		t.appRxBytes.Add(uint64(frame.WireSize()))
		t.RecordAuthenticatedRx(now)
		if frame.Type == FrameOpen || frame.Type == FrameOpenOk || frame.Type == FrameData || frame.Type == FrameFin {
			t.RecordTraffic(now)
		}
		t.session.HandleFrame(t, frame, now)
	}
}

func isProtoFrameError(err error) bool {
	return err != nil && (err == ErrFrameHeaderInvalid ||
		err == ErrFrameDirection ||
		err == ErrFrameBodyInvalid ||
		unwrapProtoErr(err))
}

func unwrapProtoErr(err error) bool {
	type unwrapper interface{ Unwrap() error }
	for err != nil {
		if err == ErrFrameHeaderInvalid || err == ErrFrameDirection || err == ErrFrameBodyInvalid {
			return true
		}
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
