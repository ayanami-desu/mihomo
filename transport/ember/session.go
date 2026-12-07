package ember

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrClosedSession   = errors.New("ember: session closed")
	ErrSessionDetached = errors.New("ember: session detached (no active tunnels)")
	ErrTooManyStreams  = errors.New("ember: max concurrent streams exceeded")
)

type SessionState uint8

const (
	SessionActive   SessionState = 1
	SessionDetached SessionState = 2
	SessionClosed   SessionState = 3
)

// MemoryProfile controls SessionMemoryBudget, MaxStreamWindow, and negotiable PREOPEN defaults.
type MemoryProfile string

const (
	MemoryProfileAuto   MemoryProfile = "auto"
	MemoryProfileServer MemoryProfile = "server"
)

// ComputeMemoryDefaults derives unified SessionMemoryBudget, MaxStreamWindow, and server
// PreopenSendLimit from the requested profile and host system RAM (§9.1).
func ComputeMemoryDefaults(profile MemoryProfile) (budget int64, maxStreamWin uint64, serverPreopenLimit int) {
	switch profile {
	case MemoryProfileServer:
		return 256 * 1024 * 1024, 16 * 1024 * 1024, ServerProfilePreopenLimit
	default: // auto
		totalRAM := SystemTotalRAM()
		if totalRAM == 0 {
			budget = 32 * 1024 * 1024
		} else {
			budget = int64(totalRAM / 8)
		}
		const minBudget = 8 * 1024 * 1024
		const maxBudget = 256 * 1024 * 1024
		if budget < minBudget {
			budget = minBudget
		}
		if budget > maxBudget {
			budget = maxBudget
		}

		maxWin := uint64(budget) / 16
		if maxWin < 1*1024*1024 {
			maxWin = 1 * 1024 * 1024
		}
		if maxWin > MaxConfigurableWin {
			maxWin = MaxConfigurableWin
		}

		preopen := DefaultServerPreopenLimit
		if budget < 32*1024*1024 {
			preopen = PreopenSendLimit
		}
		return budget, maxWin, preopen
	}
}

// Config holds tunable Session parameters (with §9.1 recommended defaults).
type Config struct {
	MinTunnels             int
	MaxTunnels             int
	MaxStreams             int
	MaxStreamWindow        uint64
	SessionSoftBudget      int64
	MemoryProfile          MemoryProfile
	ServerPreopenSendLimit int
	DetachedGrace          time.Duration
	InitTimeout            time.Duration
	MinDetect              time.Duration
	MaxDetect              time.Duration
	StallEvictDuration     time.Duration
	PaddingRules           *PaddingRuleSet
	Logger                 *slog.Logger

	// Callbacks
	OnOpenStream      func(s *Session, st *Stream) // Server only: dial target async
	OnTunnelPoolLow   func(s *Session)             // Client only: replenish/scale tunnels
	OnSessionClosed   func(s *Session, code ErrorCode, reason string)
	OnSessionDetached func(s *Session)
	OnSessionResumed  func(s *Session)
}

func (c *Config) normalize(isServer bool) {
	if c.MaxTunnels <= 0 {
		if isServer {
			c.MaxTunnels = MaxServerTunnelsDefault
		} else {
			c.MaxTunnels = DefaultMaxTunnels
		}
	}
	if c.MinTunnels <= 0 {
		c.MinTunnels = minVal(DefaultMinTunnels, c.MaxTunnels)
	}
	if c.MinTunnels > c.MaxTunnels {
		c.MinTunnels = c.MaxTunnels
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = DefaultMaxStreams
	}

	profBudget, profMaxWin, profPreopen := ComputeMemoryDefaults(c.MemoryProfile)
	if c.SessionSoftBudget <= 0 {
		c.SessionSoftBudget = profBudget
	}
	if c.MaxStreamWindow < MinInitialWindow {
		c.MaxStreamWindow = profMaxWin
	}
	if c.MaxStreamWindow > MaxConfigurableWin {
		c.MaxStreamWindow = MaxConfigurableWin
	}
	if c.ServerPreopenSendLimit <= 0 {
		c.ServerPreopenSendLimit = profPreopen
	}
	// Ensure ServerPreopenSendLimit respects both MaxStreamWindow and SessionSoftBudget.
	budgetPreopenCap := int(maxVal(int64(PreopenSendLimit), c.SessionSoftBudget/8))
	if c.ServerPreopenSendLimit > budgetPreopenCap {
		c.ServerPreopenSendLimit = budgetPreopenCap
	}
	if uint64(c.ServerPreopenSendLimit) > c.MaxStreamWindow {
		c.ServerPreopenSendLimit = int(c.MaxStreamWindow)
	}
	if c.ServerPreopenSendLimit < PreopenSendLimit {
		c.ServerPreopenSendLimit = PreopenSendLimit
	}
	if c.ServerPreopenSendLimit > MaxPreopenSendLimit {
		c.ServerPreopenSendLimit = MaxPreopenSendLimit
	}

	if c.DetachedGrace <= 0 {
		c.DetachedGrace = time.Duration(DefaultDetachedGraceMs) * time.Millisecond
	}
	if c.InitTimeout <= 0 {
		c.InitTimeout = DefaultInitTimeout
	}
	if c.MinDetect <= 0 {
		c.MinDetect = DefaultMinDetect
	}
	if c.MaxDetect <= 0 {
		c.MaxDetect = DefaultMaxDetect
	}
	if c.MaxDetect < c.MinDetect {
		c.MaxDetect = c.MinDetect
	}
	if c.StallEvictDuration <= 0 {
		c.StallEvictDuration = DefaultStallEvictDuration
	}
	if c.PaddingRules == nil {
		c.PaddingRules = DefaultPaddingRuleSet()
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Session manages a persistent multi-tunnel L2 session across TCP/TLS reconnects (§6, §7, §8).
// Lock hierarchy: Session.mu -> Stream.mu -> Tunnel/Queue.mu.
type Session struct {
	ID         [SessionIDSize]byte
	OwnerKeyID [KeyIDSize]byte
	AttemptID  [AttemptIDSize]byte
	isServer   bool
	cfg        Config

	paddingPtr       atomic.Pointer[PaddingRuleSet]
	totalRxBufBytes  atomic.Int64
	totalTxBufBytes  atomic.Int64
	peerPreopenLimit atomic.Int64
	desiredTunnels   atomic.Int32
	dataActivity     *DataActivityTracker

	txBudgetMu sync.Mutex
	txBudgetCh chan struct{}

	rxRateMu      sync.Mutex
	sessionRxRate float64
	sessionRxAt   time.Time

	mu            sync.Mutex
	state         SessionState
	detachedSince time.Time
	tunnels       map[uint64]*Tunnel
	deadTunnels   map[uint64]struct{}
	rrCursor      uint64
	nextStreamID  uint64 // Client JIT odd allocation: 1, 3, 5, ...
	nextTunnelID  uint64 // Client monotonic allocation: 1, 2, 3, ...
	streams       map[uint64]*Stream
	closeTracker  *CloseTracker

	sessionMinSRTT    time.Duration
	lastScaleUp       time.Time
	lastHygieneRetire atomic.Int64 // unix nanos; rate-limits idle hygiene rotation to <= 1 per 20s

	// Tracks streams awaiting migration when session was DETACHED.
	detachedStreams map[uint64]struct{}

	sessionIDReadyCh chan struct{}
	sessionIDOnce    sync.Once

	stopCh   chan struct{}
	stopOnce sync.Once
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func NewSession(id [SessionIDSize]byte, ownerKeyID [KeyIDSize]byte, attemptID [AttemptIDSize]byte, isServer bool, cfg Config) *Session {
	cfg.normalize(isServer)
	ttl := cfg.DetachedGrace
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	s := &Session{
		ID:              id,
		OwnerKeyID:      ownerKeyID,
		AttemptID:       attemptID,
		isServer:        isServer,
		cfg:             cfg,
		dataActivity:    NewDataActivityTracker(512),
		txBudgetCh:      make(chan struct{}),
		state:           SessionActive,
		tunnels:         make(map[uint64]*Tunnel),
		deadTunnels:     make(map[uint64]struct{}),
		nextStreamID:    1,
		nextTunnelID:    1,
		streams:         make(map[uint64]*Stream),
		closeTracker:     NewCloseTracker(DefaultRecentCloseEntries, ttl),
		detachedStreams:  make(map[uint64]struct{}),
		sessionIDReadyCh: make(chan struct{}),
		stopCh:           make(chan struct{}),
	}
	if !isAllZeroBytes(id[:]) {
		s.sessionIDOnce.Do(func() { close(s.sessionIDReadyCh) })
	}
	s.paddingPtr.Store(cfg.PaddingRules)
	s.peerPreopenLimit.Store(PreopenSendLimit)
	s.desiredTunnels.Store(int32(cfg.MinTunnels))
	go s.monitorLoop()
	return s
}

func (s *Session) PaddingRules() *PaddingRuleSet {
	return s.paddingPtr.Load()
}

func (s *Session) SessionID() [SessionIDSize]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ID
}

// SessionIDReady returns a channel closed once a non-zero SessionID is assigned.
func (s *Session) SessionIDReady() <-chan struct{} {
	return s.sessionIDReadyCh
}

func (s *Session) AssignSessionID(id [SessionIDSize]byte) error {
	if isAllZeroBytes(id[:]) {
		return errors.New("ember: zero session_id assigned")
	}
	s.mu.Lock()
	if isAllZeroBytes(s.ID[:]) {
		s.ID = id
		s.mu.Unlock()
		s.sessionIDOnce.Do(func() { close(s.sessionIDReadyCh) })
		return nil
	}
	match := s.ID == id
	s.mu.Unlock()
	if !match {
		return errors.New("ember: conflicting session_id assigned")
	}
	return nil
}

func (s *Session) SetDetachedGrace(d time.Duration) {
	s.mu.Lock()
	s.cfg.DetachedGrace = d
	s.mu.Unlock()
}

func (s *Session) SetPaddingRules(rs *PaddingRuleSet) {
	if rs != nil {
		s.paddingPtr.Store(rs)
	}
}

func (s *Session) SetPeerPreopenSendLimit(limit int) {
	if limit < PreopenSendLimit {
		limit = PreopenSendLimit
	}
	if limit > MaxPreopenSendLimit {
		limit = MaxPreopenSendLimit
	}
	s.peerPreopenLimit.Store(int64(limit))
}

func (s *Session) PeerPreopenSendLimit() int {
	v := int(s.peerPreopenLimit.Load())
	if v < PreopenSendLimit {
		return PreopenSendLimit
	}
	return v
}

// PreopenSendLimitForNewStream grants the server-advertised PreopenSendLimit ONLY when
// concurrent OPEN_SENT streams <= 4 and memory budget is comfortable; otherwise falls back to 64 KiB (§7.2).
func (s *Session) PreopenSendLimitForNewStream() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preopenLimitForNewStreamLocked()
}

func (s *Session) preopenLimitForNewStreamLocked() int {
	adv := int(s.peerPreopenLimit.Load())
	if adv <= PreopenSendLimit {
		return PreopenSendLimit
	}
	openSent := 0
	for _, st := range s.streams {
		if st.State() == StreamOpenSent {
			openSent++
		}
	}
	if openSent > 4 {
		return PreopenSendLimit
	}
	curMem := s.totalRxBufBytes.Load() + s.totalTxBufBytes.Load()
	if curMem >= s.cfg.SessionSoftBudget/2 {
		return PreopenSendLimit
	}
	capByBudget := int(s.cfg.SessionSoftBudget / 8)
	if adv > capByBudget {
		adv = capByBudget
	}
	if adv < PreopenSendLimit {
		adv = PreopenSendLimit
	}
	return adv
}

func (s *Session) DesiredTunnels() int {
	d := int(s.desiredTunnels.Load())
	if d < s.cfg.MinTunnels {
		return s.cfg.MinTunnels
	}
	if d > s.cfg.MaxTunnels {
		return s.cfg.MaxTunnels
	}
	return d
}

func (s *Session) MemoryBudget() int64 {
	return s.cfg.SessionSoftBudget
}

func (s *Session) State() SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Session) DetachedSince() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detachedSince
}

func (s *Session) TotalRxBufBytes() int64 {
	return s.totalRxBufBytes.Load()
}

func (s *Session) TotalTxBufBytes() int64 {
	return s.totalTxBufBytes.Load()
}

func (s *Session) txBudgetWaitChan() <-chan struct{} {
	s.txBudgetMu.Lock()
	ch := s.txBudgetCh
	s.txBudgetMu.Unlock()
	return ch
}

func (s *Session) wakeTxWriters() {
	s.txBudgetMu.Lock()
	close(s.txBudgetCh)
	s.txBudgetCh = make(chan struct{})
	s.txBudgetMu.Unlock()
}

func (s *Session) releaseTxBufBytes(n int64) {
	if n <= 0 {
		return
	}
	for {
		cur := s.totalTxBufBytes.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if s.totalTxBufBytes.CompareAndSwap(cur, next) {
			break
		}
	}
	s.wakeTxWriters()
}

func (s *Session) ActiveTunnelCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.tunnels {
		if t.IsActive() {
			n++
		}
	}
	return n
}

func (s *Session) ActiveStreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *Session) recordSessionRxRate(rateBps float64, now time.Time) {
	if rateBps <= 0 {
		return
	}
	s.rxRateMu.Lock()
	if s.sessionRxAt.IsZero() || now.Sub(s.sessionRxAt) > 15*time.Second || s.sessionRxRate == 0 {
		s.sessionRxRate = rateBps
	} else {
		s.sessionRxRate = 0.75*s.sessionRxRate + 0.25*rateBps
	}
	s.sessionRxAt = now
	s.rxRateMu.Unlock()
}

func (s *Session) getSessionRxRate(now time.Time) float64 {
	s.rxRateMu.Lock()
	defer s.rxRateMu.Unlock()
	if s.sessionRxAt.IsZero() || now.Sub(s.sessionRxAt) > 15*time.Second {
		return 0
	}
	return s.sessionRxRate
}

// ChooseInitialStreamWindow returns the current adaptive initial per-stream receive window (>= 64 KiB).
func (s *Session) ChooseInitialStreamWindow() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chooseInitialStreamWindowLocked(nil)
}

// chooseInitialStreamWindowLocked selects an RTT- and RX-BDP-aware initial receive window (§7.3):
// - >4 concurrent streams or >=50% budget -> 64 KiB floor;
// - LAN/loopback (srtt < 5ms) -> 256 KiB;
// - WAN -> clamp(max(base, min(2*rxRateBps*srtt, min(4 MiB, budget/64))), 64 KiB, maxWin).
// Caller MUST hold s.mu.
func (s *Session) chooseInitialStreamWindowLocked(tRef *Tunnel) uint64 {
	maxWin := s.cfg.MaxStreamWindow
	if maxWin < MinInitialWindow {
		maxWin = MinInitialWindow
	}
	if len(s.streams) > 4 {
		return MinInitialWindow
	}
	budget := uint64(s.cfg.SessionSoftBudget)
	curMem := s.totalRxBufBytes.Load() + s.totalTxBufBytes.Load()
	if curMem >= int64(budget/2) {
		return MinInitialWindow
	}

	now := time.Now()
	srtt := DefaultSRTT
	var tunRxRate float64
	if tRef != nil {
		snap := tRef.TelemetrySnapshot(now)
		if snap.SRTT > 0 {
			srtt = snap.SRTT
		}
		tunRxRate = snap.EWMARxRateBps
	} else {
		var bestSRTT time.Duration
		for _, t := range s.tunnels {
			if !t.IsActive() {
				continue
			}
			snap := t.TelemetrySnapshot(now)
			if snap.SRTT > 0 && (bestSRTT == 0 || snap.SRTT < bestSRTT) {
				bestSRTT = snap.SRTT
			}
			if snap.EWMARxRateBps > tunRxRate {
				tunRxRate = snap.EWMARxRateBps
			}
		}
		if bestSRTT > 0 {
			srtt = bestSRTT
		}
	}

	if srtt < 5*time.Millisecond {
		win := uint64(256 * 1024)
		if win > maxWin {
			win = maxWin
		}
		if win < MinInitialWindow {
			win = MinInitialWindow
		}
		return win
	}

	base := minVal(uint64(2*1024*1024), budget/128)
	rxRateBps := s.getSessionRxRate(now)
	if tunRxRate > rxRateBps {
		rxRateBps = tunRxRate
	}
	var bdpHint uint64
	if rxRateBps > 0 {
		bdpHint = uint64(2.0 * rxRateBps * srtt.Seconds())
	}
	maxHint := minVal(uint64(4*1024*1024), budget/64)
	if bdpHint > maxHint {
		bdpHint = maxHint
	}
	win := maxVal(base, bdpHint)
	if win > maxWin {
		win = maxWin
	}
	if win < MinInitialWindow {
		win = MinInitialWindow
	}
	return win
}

func (s *Session) AllocTunnelID() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextTunnelID
	s.nextTunnelID++
	return id
}

// RegisterInitWaitTunnel registers a Client tunnel in INIT_WAIT so the 250ms monitor
// detects INIT_WAIT blackholes and triggers TUNNEL_GONE pre-kill (§8.2).
func (s *Session) RegisterInitWaitTunnel(t *Tunnel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed {
		return ErrClosedSession
	}
	if _, dead := s.deadTunnels[t.ID]; dead {
		return errors.New("ember: tunnel_id already dead")
	}
	if _, exists := s.tunnels[t.ID]; exists {
		return errors.New("ember: duplicate tunnel_id")
	}
	s.tunnels[t.ID] = t
	return nil
}

// ReserveServerTunnel atomically validates dead_tunnels, duplicate tunnel_id, and MaxTunnels
// and reserves the tunnel slot in TunnelInitWait BEFORE the server writes TUNNEL_READY (§6.1).
func (s *Session) ReserveServerTunnel(t *Tunnel) (ErrorCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed {
		return ErrSessionClosed, ErrClosedSession
	}
	if _, dead := s.deadTunnels[t.ID]; dead {
		return ErrDuplicateTunnelID, errors.New("ember: tunnel_id dead or pre-killed")
	}
	if _, exists := s.tunnels[t.ID]; exists {
		return ErrDuplicateTunnelID, errors.New("ember: duplicate tunnel_id")
	}
	nonDead := 0
	for _, other := range s.tunnels {
		if other.State() != TunnelDead {
			nonDead++
		}
	}
	if nonDead >= s.cfg.MaxTunnels {
		return ErrTooManyTunnels, errors.New("ember: too many active tunnels")
	}
	s.tunnels[t.ID] = t
	return ErrNoError, nil
}

// ActivateTunnel transitions a tunnel (new or INIT_WAIT) into ACTIVE, checking dead_tunnels and limits (§6.1).
// Returns (resumedFromDetached, errCode, error).
func (s *Session) ActivateTunnel(t *Tunnel) (bool, ErrorCode, error) {
	return s.activateTunnel(t, true)
}

// ActivateTunnelDeferredRead transitions a tunnel into ACTIVE and starts its writeLoop ONLY,
// deferring StartReadLoop until the caller finishes reading TUNNEL_READY synchronously.
func (s *Session) ActivateTunnelDeferredRead(t *Tunnel) (bool, ErrorCode, error) {
	return s.activateTunnel(t, false)
}

func (s *Session) activateTunnel(t *Tunnel, startRead bool) (bool, ErrorCode, error) {
	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return false, ErrSessionClosed, ErrClosedSession
	}
	if _, dead := s.deadTunnels[t.ID]; dead {
		s.mu.Unlock()
		return false, ErrDuplicateTunnelID, errors.New("ember: tunnel_id dead or pre-killed")
	}
	if existing, ok := s.tunnels[t.ID]; ok && existing != t {
		s.mu.Unlock()
		return false, ErrDuplicateTunnelID, errors.New("ember: duplicate tunnel_id")
	}
	activeCount := 0
	for _, other := range s.tunnels {
		if other != t && other.IsActive() {
			activeCount++
		}
	}
	if activeCount >= s.cfg.MaxTunnels {
		s.mu.Unlock()
		return false, ErrTooManyTunnels, errors.New("ember: too many active tunnels")
	}
	if !t.SetActive() {
		s.mu.Unlock()
		return false, ErrDuplicateTunnelID, errors.New("ember: tunnel already dead")
	}
	s.tunnels[t.ID] = t

	resumed := false
	var toMigrate []*Stream
	if s.state == SessionDetached {
		s.state = SessionActive
		s.detachedSince = time.Time{}
		resumed = true
		for sid := range s.detachedStreams {
			if st, ok := s.streams[sid]; ok {
				toMigrate = append(toMigrate, st)
			}
		}
		clearMap(s.detachedStreams)
	}
	s.mu.Unlock()

	if startRead {
		t.StartLoops()
	} else {
		t.StartWriteLoop()
	}

	for _, st := range toMigrate {
		st.mu.Lock()
		st.migrateToTunnelLocked(t)
		st.mu.Unlock()
	}

	if resumed && s.cfg.OnSessionResumed != nil {
		s.cfg.OnSessionResumed(s)
	}
	return resumed, ErrNoError, nil
}

// IsTunnelDeadOrUsed reports whether tid is currently active or already in dead_tunnels.
func (s *Session) IsTunnelDeadOrUsed(tid uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dead := s.deadTunnels[tid]; dead {
		return true
	}
	_, used := s.tunnels[tid]
	return used
}

// selectActiveTunnelLocked picks an ACTIVE tunnel using Symmetric Warm-Aware HoL-Isolated scheduling.
// Caller MUST hold s.mu.
func (s *Session) selectActiveTunnelLocked(excludeID uint64) *Tunnel {
	return s.selectTunnelWithPrefLocked(excludeID, nil)
}

func (s *Session) selectTunnelWithPrefLocked(excludeID uint64, preferred *Tunnel) *Tunnel {
	ids := make([]uint64, 0, len(s.tunnels))
	for id, t := range s.tunnels {
		if id == excludeID || !t.IsActive() {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	for i := 1; i < len(ids); i++ {
		k := ids[i]
		j := i - 1
		for j >= 0 && ids[j] > k {
			ids[j+1] = ids[j]
			j--
		}
		ids[j+1] = k
	}

	boundCounts := make(map[uint64]int, len(ids))
	bulkCounts := make(map[uint64]int, len(ids))
	for _, st := range s.streams {
		if st.State() == StreamClosed {
			continue
		}
		if tid := st.TxTunnelID(); tid != 0 {
			boundCounts[tid]++
			if st.IsBulk() {
				bulkCounts[tid]++
			}
		}
	}

	type candInfo struct {
		t            *Tunnel
		sevDegraded  bool
		bulkStreams  int
		totalStreams int
		qBytes       int64
		congested    bool
		warmBDP      uint64
		isWarm       bool
	}

	now := time.Now()
	cands := make([]candInfo, 0, len(ids))
	hasNonDegraded := false
	var minSRTT time.Duration
	start := int(s.rrCursor % uint64(len(ids)))
	for i := 0; i < len(ids); i++ {
		t := s.tunnels[ids[(start+i)%len(ids)]]
		snap := t.TelemetrySnapshot(now)
		m := snap.Metrics

		sevDegraded := snap.ConsecPingMiss > 0 || snap.InRTO || snap.WinRTOs >= 2
		if !sevDegraded {
			hasNonDegraded = true
		}

		bulkStreams := bulkCounts[t.ID]
		totalStreams := boundCounts[t.ID]
		qBytes := t.QueuedBytes() + int64(m.KernelQueueBytes)
		congested := bulkStreams > 0 || qBytes >= 32*1024

		srtt := snap.SRTT
		if srtt > 0 && (minSRTT == 0 || srtt < minSRTT) {
			minSRTT = srtt
		}

		var warmBDP uint64
		if now.Sub(snap.LastTrafficAt) <= 10*time.Second {
			warmBDP = m.SendCwndBytes
			if txBDP := uint64(snap.EWMATxRateBps * srtt.Seconds()); txBDP > warmBDP {
				warmBDP = txBDP
			}
			if rxBDP := uint64(snap.EWMARxRateBps * srtt.Seconds()); rxBDP > warmBDP {
				warmBDP = rxBDP
			}
		}
		isWarm := warmBDP >= 64*1024

		cands = append(cands, candInfo{
			t:            t,
			sevDegraded:  sevDegraded,
			bulkStreams:  bulkStreams,
			totalStreams: totalStreams,
			qBytes:       qBytes,
			congested:    congested,
			warmBDP:      warmBDP,
			isWarm:       isWarm,
		})
	}
	if minSRTT == 0 {
		minSRTT = DefaultSRTT
	}

	hasUncongested := false
	hasWarmUncongested := false
	for i := range cands {
		c := &cands[i]
		if hasNonDegraded && c.sevDegraded {
			continue
		}
		if !c.congested {
			hasUncongested = true
			if c.isWarm {
				hasWarmUncongested = true
			}
		}
	}

	var best *candInfo
	for i := range cands {
		c := &cands[i]
		if hasNonDegraded && c.sevDegraded {
			continue
		}
		if hasUncongested && c.congested {
			continue
		}
		if best == nil {
			best = c
			continue
		}
		if hasUncongested {
			if minSRTT < 20*time.Millisecond || !hasWarmUncongested {
				// LAN/loopback or all cold: spread across fewest totalStreams -> lowest qBytes -> preferred -> RR.
				if c.totalStreams != best.totalStreams {
					if c.totalStreams < best.totalStreams {
						best = c
					}
					continue
				}
				if c.qBytes != best.qBytes {
					if c.qBytes < best.qBytes {
						best = c
					}
					continue
				}
				if preferred != nil && c.t == preferred && best.t != preferred {
					best = c
				}
			} else {
				// WAN with warm uncongested tunnel(s): reuse highest warmBDP -> preferred -> fewest totalStreams -> lowest qBytes.
				if c.warmBDP != best.warmBDP {
					if c.warmBDP > best.warmBDP {
						best = c
					}
					continue
				}
				if preferred != nil && c.t == preferred && best.t != preferred {
					best = c
					continue
				}
				if preferred != nil && best.t == preferred && c.t != preferred {
					continue
				}
				if c.totalStreams != best.totalStreams {
					if c.totalStreams < best.totalStreams {
						best = c
					}
					continue
				}
				if c.qBytes < best.qBytes {
					best = c
				}
			}
		} else {
			// All eligible tunnels are congested: fewest bulkStreams -> fewest totalStreams -> lowest qBytes -> highest warmBDP.
			if c.bulkStreams != best.bulkStreams {
				if c.bulkStreams < best.bulkStreams {
					best = c
				}
				continue
			}
			if c.totalStreams != best.totalStreams {
				if c.totalStreams < best.totalStreams {
					best = c
				}
				continue
			}
			if c.qBytes != best.qBytes {
				if c.qBytes < best.qBytes {
					best = c
				}
				continue
			}
			if c.warmBDP > best.warmBDP {
				best = c
			}
		}
	}
	s.rrCursor++
	if best == nil {
		return nil
	}
	return best.t
}

// OpenStream allocates a JIT odd stream_id on Client, binds via Hard-Fact Least-Active-Streams,
// and enqueues OPEN + optional pull-based PREOPEN DATA + optional FIN atomically (§2.2, §6.2, §7.2).
func (s *Session) OpenStream(req Open, preopenData []byte, preopenFin bool) (*Stream, error) {
	if s.isServer {
		return nil, errors.New("ember: server cannot initiate application streams")
	}

	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return nil, ErrClosedSession
	}
	maxPreopen := maxVal(PreopenSendLimit, int(s.peerPreopenLimit.Load()))
	if len(preopenData) > maxPreopen {
		s.mu.Unlock()
		return nil, fmt.Errorf("ember: preopen data %d exceeds limit %d", len(preopenData), maxPreopen)
	}
	if len(s.streams) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	t := s.selectActiveTunnelLocked(0)
	if t == nil {
		s.mu.Unlock()
		return nil, ErrSessionDetached
	}
	if req.InitialReceiveLimit == 0 {
		req.InitialReceiveLimit = s.chooseInitialStreamWindowLocked(t)
	}
	if err := req.Validate(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	openBody, err := req.Encode()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// §2.2: Just-in-time odd stream_id allocation at exact commit point.
	sid := s.nextStreamID
	s.nextStreamID += 2

	peerLimit := uint64(s.preopenLimitForNewStreamLocked())
	if uint64(len(preopenData)) > peerLimit {
		peerLimit = uint64(len(preopenData))
	}
	rxWin := req.InitialReceiveLimit
	if rxWin < MinInitialWindow {
		rxWin = MinInitialWindow
	}
	st := newStream(sid, false, s, req, t, peerLimit, rxWin)
	s.streams[sid] = st
	s.mu.Unlock()

	// Build OPEN (+ optional pull-based PREOPEN DATA + FIN) under st.mu and enqueue atomically on t.
	st.mu.Lock()
	var openRule *PaddingRule
	rules := s.PaddingRules()
	now := time.Now()
	if t.PastConnStop() && rules != nil && rules.StreamStop > 0 {
		win := time.Duration(rules.IdleBurstMs) * time.Millisecond
		if s.dataActivity.OtherStreamsBytes(sid, win, now) < DefaultIdleBurstBytes {
			openRule = rules.StreamRules[0]
			st.streamBurstIdx = 1
		} else {
			st.streamBurstIdx = rules.StreamStop
		}
	}

	openQF := &QueuedFrame{
		Frame: &Frame{
			Type:     FrameOpen,
			StreamID: sid,
			Body:     openBody,
		},
		Priority:   1,
		StreamID:   sid,
		StreamRule: openRule,
	}

	var enqueued bool
	if len(preopenData) > 0 {
		st.sendBuf.Append(preopenData)
		s.totalTxBufBytes.Add(int64(len(preopenData)))
		if preopenFin {
			st.localFinSent = true
			st.localFinOffset = uint64(len(preopenData))
		}
		enqueued = t.EnqueueOpenAndReady(openQF, st, int64(len(preopenData)))
	} else if preopenFin {
		st.localFinSent = true
		st.localFinOffset = 0
		st.localFinFrameEmitted = true
		finQF := &QueuedFrame{
			Frame: &Frame{
				Type:     FrameFin,
				StreamID: sid,
				Offset:   0,
			},
			Priority: 1,
			StreamID: sid,
		}
		enqueued = t.Enqueue(openQF, finQF)
	} else {
		enqueued = t.Enqueue(openQF)
	}
	st.mu.Unlock()

	if !enqueued {
		// Tunnel died concurrently between selection and enqueue; trigger migration immediately.
		s.migrateSingleStream(st)
	}
	return st, nil
}

func (s *Session) migrateSingleStream(st *Stream) {
	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return
	}
	t := s.selectActiveTunnelLocked(0)
	if t == nil {
		s.detachedStreams[st.ID] = struct{}{}
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	st.migrateToTunnelLocked(t)
	st.mu.Unlock()
}

func (s *Session) EnsureStreamTunnelAndEnqueue(st *Stream, qf *QueuedFrame) {
	s.mu.Lock()
	t := s.selectActiveTunnelLocked(0)
	s.mu.Unlock()
	if t != nil {
		st.mu.Lock()
		if st.txTunnel == nil || !st.txTunnel.IsActive() {
			st.setTxTunnelLocked(t)
		}
		st.mu.Unlock()
		t.Enqueue(qf)
	}
}

func (s *Session) SendControlFrameOnAnyActive(qf *QueuedFrame) bool {
	s.mu.Lock()
	t := s.selectActiveTunnelLocked(0)
	s.mu.Unlock()
	if t == nil {
		return false
	}
	return t.Enqueue(qf)
}

// SendControlFrameOnBestActive selects the active tunnel avoiding severely degraded tunnels
// (and optionally avoiding `avoid`) for urgent control frames such as <25% WINDOW_UPDATE.
func (s *Session) SendControlFrameOnBestActive(qf *QueuedFrame, avoid *Tunnel) bool {
	now := time.Now()
	s.mu.Lock()
	var best *Tunnel
	var bestRTOs uint32 = math.MaxUint32
	var bestQ int64 = math.MaxInt64
	var bestDegraded bool = true
	for _, t := range s.tunnels {
		if !t.IsActive() {
			continue
		}
		snap := t.TelemetrySnapshot(now)
		degraded := (snap.ConsecPingMiss > 0 || snap.InRTO || snap.WinRTOs >= 2) || t == avoid
		q := t.QueuedBytes() + int64(snap.Metrics.KernelQueueBytes)
		if best == nil || (!degraded && bestDegraded) ||
			(degraded == bestDegraded && (snap.WinRTOs < bestRTOs || (snap.WinRTOs == bestRTOs && q < bestQ))) {
			best = t
			bestRTOs = snap.WinRTOs
			bestQ = q
			bestDegraded = degraded
		}
	}
	s.mu.Unlock()
	if best == nil {
		return false
	}
	return best.Enqueue(qf)
}

func (s *Session) FinalizeClosedStream(streamID uint64, entry CloseEntry) {
	s.mu.Lock()
	delete(s.streams, streamID)
	delete(s.detachedStreams, streamID)
	s.closeTracker.RecordClose(entry)
	s.mu.Unlock()
}

// OnTunnelDead handles local death detection (read/write error, liveness timeout, INIT_WAIT timeout)
// or peer TUNNEL_GONE notification (§8.2, §8.3).
func (s *Session) OnTunnelDead(t *Tunnel, notifyPeer bool, reason string) {
	if t == nil {
		return
	}
	tid := t.ID
	t.MarkDeadAndClose()

	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return
	}
	_, alreadyDead := s.deadTunnels[tid]
	s.deadTunnels[tid] = struct{}{}
	delete(s.tunnels, tid)

	var notifyTunnels []*Tunnel
	if notifyPeer && !alreadyDead {
		// Control resilience: send idempotent TUNNEL_GONE on up to 2 ACTIVE tunnels.
		var excl uint64 = tid
		if t1 := s.selectActiveTunnelLocked(excl); t1 != nil {
			notifyTunnels = append(notifyTunnels, t1)
			if t2 := s.selectActiveTunnelLocked(t1.ID); t2 != nil && t2.ID != tid {
				notifyTunnels = append(notifyTunnels, t2)
			}
		}
	}

	var affected []*Stream
	for _, st := range s.streams {
		affected = append(affected, st)
	}

	activeRemaining := 0
	for _, other := range s.tunnels {
		if other.IsActive() {
			activeRemaining++
		}
	}
	enteredDetached := false
	if activeRemaining == 0 && s.state == SessionActive {
		s.state = SessionDetached
		s.detachedSince = time.Now()
		enteredDetached = true
	}

	type migPair struct {
		st *Stream
		nt *Tunnel
	}
	var toMigrate []migPair
	for _, st := range affected {
		if activeRemaining > 0 {
			nt := s.selectActiveTunnelLocked(tid)
			toMigrate = append(toMigrate, migPair{st: st, nt: nt})
		} else {
			s.detachedStreams[st.ID] = struct{}{}
		}
	}
	s.mu.Unlock()

	s.cfg.Logger.Info("tunnel_dead",
		"tunnel_id", tid,
		"reason", reason,
		"notify_peer", notifyPeer && !alreadyDead,
		"active_remaining", activeRemaining,
		"detached", enteredDetached,
	)

	// Send P0 TUNNEL_GONE on up to 2 active tunnels (§8.2).
	for _, nt := range notifyTunnels {
		nt.Enqueue(&QueuedFrame{
			Frame: &Frame{
				Type:   FrameTunnelGone,
				Offset: tid,
			},
			Priority: 0,
		})
	}

	// Migrate streams whose txTunnel was the dead tunnel.
	for _, mp := range toMigrate {
		mp.st.mu.Lock()
		if mp.st.txTunnel == t || mp.st.txTunnel == nil || !mp.st.txTunnel.IsActive() {
			mp.st.migrateToTunnelLocked(mp.nt)
		}
		mp.st.mu.Unlock()
	}

	if enteredDetached && s.cfg.OnSessionDetached != nil {
		s.cfg.OnSessionDetached(s)
	}
	if !s.isServer && s.cfg.OnTunnelPoolLow != nil {
		s.cfg.OnTunnelPoolLow(s)
	}
}

// FailSession sends SESSION_CLOSE on all active tunnels and closes the session (§6.2).
func (s *Session) FailSession(code ErrorCode, reason string) {
	s.CloseWithCode(code, reason, true)
}

// CloseWithCode closes the session, optionally sending SESSION_CLOSE on all active tunnels.
func (s *Session) CloseWithCode(code ErrorCode, reason string, sendCloseFrame bool) {
	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return
	}
	s.state = SessionClosed
	tunnels := make([]*Tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		tunnels = append(tunnels, t)
	}
	clearMap(s.tunnels)
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	clearMap(s.streams)
	clearMap(s.detachedStreams)
	s.mu.Unlock()

	s.stopOnce.Do(func() { close(s.stopCh) })

	var closeWire []byte
	if sendCloseFrame {
		closeFrame := &Frame{
			Type: FrameSessionClose,
			Body: ErrorBody{Code: code, Reason: reason}.Encode(),
		}
		closeWire, _ = closeFrame.Encode(nil)
	}

	for _, t := range tunnels {
		if len(closeWire) > 0 && t.IsActive() {
			t.CloseWithFinalFrame(closeWire)
		} else {
			t.MarkDeadAndClose()
		}
	}
	for _, st := range streams {
		st.mu.Lock()
		st.markClosedLocked(CloseEntry{
			StreamID:  st.ID,
			Kind:      CloseKindRESET,
			ResetCode: code,
			ClosedAt:  time.Now(),
		}, fmt.Errorf("%w: %s (%s)", ErrClosedSession, code, reason), code)
		st.mu.Unlock()
	}

	if s.cfg.OnSessionClosed != nil {
		s.cfg.OnSessionClosed(s, code, reason)
	}
}

// HandleFrame dispatches an authenticated inbound frame on recvTunnel (§5–§8).
func (s *Session) HandleFrame(recvTunnel *Tunnel, frame *Frame, now time.Time) {
	switch frame.Type {
	case FrameWaste:
		return

	case FrameTunnelInit, FrameTunnelReady, FrameTunnelReject:
		s.FailSession(ErrProtocolError, "unexpected handshake frame in ACTIVE state")
		return

	case FramePaddingScheme:
		rs, err := DecodePaddingRuleSet(frame.Body)
		if err != nil {
			s.cfg.Logger.Warn("padding_update_rejected", "err", err)
			return
		}
		s.SetPaddingRules(rs)
		s.cfg.Logger.Info("padding_update", "scheme_id", fmt.Sprintf("0x%016x", rs.SchemeID))
		return

	case FramePing:
		recvTunnel.SendPong(frame.Offset)
		return

	case FramePong:
		recvTunnel.HandlePong(frame.Offset, now)
		return

	case FrameTunnelGone:
		s.handleTunnelGone(recvTunnel, frame.Offset)
		return

	case FrameSessionClose:
		eb, err := DecodeErrorBody(frame.Body)
		if err != nil {
			s.FailSession(ErrProtocolError, err.Error())
			return
		}
		s.cfg.Logger.Info("session_close_rx", "code", eb.Code.String())
		s.CloseWithCode(eb.Code, eb.Reason, false)
		return

	case FrameOpen:
		s.handleOpen(recvTunnel, frame, now)
		return

	case FrameOpenOk:
		s.handleOpenOk(frame, now)
		return

	case FrameData:
		s.handleData(recvTunnel, frame, now)
		return

	case FrameAck:
		s.handleAck(frame, now)
		return

	case FrameWindowUpdate:
		s.handleWindowUpdate(frame, now)
		return

	case FrameFin:
		s.handleFin(recvTunnel, frame, now)
		return

	case FrameReset:
		s.handleReset(frame, now)
		return

	default:
		s.FailSession(ErrProtocolError, fmt.Sprintf("unknown frame 0x%02x", uint8(frame.Type)))
	}
}

func (s *Session) handleTunnelGone(recvTunnel *Tunnel, tid uint64) {
	if tid == 0 || tid == recvTunnel.ID {
		s.FailSession(ErrProtocolError, "invalid TUNNEL_GONE target")
		return
	}

	s.mu.Lock()
	if _, alreadyDead := s.deadTunnels[tid]; alreadyDead {
		s.mu.Unlock()
		return
	}
	s.deadTunnels[tid] = struct{}{}
	target, exists := s.tunnels[tid]
	s.mu.Unlock()

	s.cfg.Logger.Info("tunnel_gone_rx", "dead_tunnel_id", tid, "existed", exists)
	if exists && target != nil {
		s.OnTunnelDead(target, false, "peer_tunnel_gone")
	}
}

func (s *Session) handleOpen(recvTunnel *Tunnel, frame *Frame, now time.Time) {
	req, err := DecodeOpen(frame.Body)
	if err != nil {
		if errors.Is(err, ErrOpenSemantic) {
			s.rejectNewOpen(recvTunnel, frame.StreamID, ErrProtocolError, "invalid OPEN semantics", now)
			return
		}
		s.FailSession(ErrProtocolError, err.Error())
		return
	}

	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return
	}
	if existing, ok := s.streams[frame.StreamID]; ok {
		s.mu.Unlock()
		existing.mu.Lock()
		if !existing.openReq.Equal(req) {
			existing.mu.Unlock()
			s.FailSession(ErrProtocolError, "duplicate OPEN mismatched fields")
			return
		}
		switch existing.state {
		case StreamOpenDialing:
			if existing.txTunnel == nil || !existing.txTunnel.IsActive() {
				existing.setTxTunnelLocked(recvTunnel)
			}
			existing.mu.Unlock()
		case StreamOpenActive, StreamHalfClosedLocal, StreamHalfClosedRemote:
			openOkFrame := existing.buildOpenOkFrameLocked()
			if existing.txTunnel == nil || !existing.txTunnel.IsActive() {
				existing.setTxTunnelLocked(recvTunnel)
			}
			existing.mu.Unlock()
			recvTunnel.Enqueue(&QueuedFrame{
				Frame:    openOkFrame,
				Priority: 1,
				StreamID: existing.ID,
			})
		default:
			existing.mu.Unlock()
		}
		return
	}

	if entry, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now); inRecent || inInterval {
		s.mu.Unlock()
		if inRecent && entry.Kind == CloseKindRESET {
			recvTunnel.Enqueue(&QueuedFrame{
				Frame: &Frame{
					Type:     FrameReset,
					StreamID: frame.StreamID,
					Body:     ErrorBody{Code: entry.ResetCode, Reason: "retransmit"}.Encode(),
				},
				Priority: 0,
				StreamID: frame.StreamID,
			})
		}
		return
	}

	if len(s.streams) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		s.rejectNewOpen(recvTunnel, frame.StreamID, ErrResourceLimit, "max streams reached", now)
		return
	}

	// Hard-fact Least-Active-Streams tunnel placement on Server (preferring recvTunnel on ties).
	s2cTunnel := s.selectTunnelWithPrefLocked(0, recvTunnel)
	if s2cTunnel == nil {
		s2cTunnel = recvTunnel
	}

	// Honor ServerPreopenSendLimit so pipelined PREOPEN DATA up to advertised limit is accepted cleanly.
	rxWin := s.chooseInitialStreamWindowLocked(recvTunnel)
	if uint64(s.cfg.ServerPreopenSendLimit) > rxWin {
		rxWin = uint64(s.cfg.ServerPreopenSendLimit)
	}
	if rxWin > s.cfg.MaxStreamWindow && s.cfg.MaxStreamWindow >= MinInitialWindow {
		rxWin = s.cfg.MaxStreamWindow
	}
	st := newStream(frame.StreamID, true, s, req, s2cTunnel, req.InitialReceiveLimit, rxWin)
	st.lastRxTunnel = recvTunnel
	s.streams[frame.StreamID] = st
	s.mu.Unlock()

	if s.cfg.OnOpenStream != nil {
		go s.cfg.OnOpenStream(s, st)
	}
}

func (s *Session) rejectNewOpen(recvTunnel *Tunnel, streamID uint64, code ErrorCode, reason string, now time.Time) {
	s.mu.Lock()
	s.closeTracker.RecordClose(CloseEntry{
		StreamID:  streamID,
		Kind:      CloseKindRESET,
		ResetCode: code,
		ClosedAt:  now,
	})
	s.mu.Unlock()

	recvTunnel.Enqueue(&QueuedFrame{
		Frame: &Frame{
			Type:     FrameReset,
			StreamID: streamID,
			Body:     ErrorBody{Code: code, Reason: reason}.Encode(),
		},
		Priority: 0,
		StreamID: streamID,
	})
}

func (s *Session) handleOpenOk(frame *Frame, now time.Time) {
	okBody, err := DecodeOpenOk(frame.Body)
	if err != nil {
		s.FailSession(ErrProtocolError, err.Error())
		return
	}

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		_, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		s.mu.Unlock()
		if inRecent || inInterval {
			return
		}
		s.FailSession(ErrProtocolError, "OPEN_OK for unknown stream")
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	if st.state == StreamOpenSent {
		st.setStateLocked(StreamOpenActive)
		if okBody.InitialReceiveLimit > st.peerReceiveLimit {
			st.peerReceiveLimit = okBody.InitialReceiveLimit
		}
		close(st.openReadyCh)
		st.flushSendLocked()
		signalCh(st.sendNotifyCh)
	} else {
		if okBody.InitialReceiveLimit > st.peerReceiveLimit {
			st.peerReceiveLimit = okBody.InitialReceiveLimit
			st.flushSendLocked()
			signalCh(st.sendNotifyCh)
		}
	}
	st.mu.Unlock()
}

func (s *Session) handleData(recvTunnel *Tunnel, frame *Frame, now time.Time) {
	defer frame.Release()
	bodyLen := uint64(len(frame.Body))
	if frame.Offset > math.MaxUint64-bodyLen {
		s.FailSession(ErrProtocolError, "DATA offset overflow")
		return
	}
	end := frame.Offset + bodyLen

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		_, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		s.mu.Unlock()
		if inRecent || inInterval {
			return
		}
		s.FailSession(ErrProtocolError, "DATA for unknown stream")
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.lastRxTunnel = recvTunnel

	if end > st.rxReceiveLimit {
		st.mu.Unlock()
		s.FailSession(ErrFlowControlError, "DATA exceeds stream_receive_limit")
		return
	}
	if st.remoteFinRecvd && end > st.remoteFinOffset {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, "DATA exceeds remote FIN final_size")
		return
	}
	if end <= st.rxContiguousOffset {
		st.mu.Unlock()
		return
	}
	if frame.Offset > st.rxContiguousOffset {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, fmt.Sprintf("DATA gap: offset %d > rx_contiguous %d", frame.Offset, st.rxContiguousOffset))
		return
	}

	payload := frame.Body
	if frame.Offset < st.rxContiguousOffset {
		overlap := st.rxContiguousOffset - frame.Offset
		payload = payload[overlap:]
	}
	if st.localClosed {
		// Local caller already closed Read(); advance delivered_offset without buffering unread payload,
		// and send FIN_ACK if this DATA completed the remote stream up to remoteFinOffset.
		st.rxContiguousOffset = end
		st.deliveredOffset = end
		shouldClose := false
		if st.remoteFinRecvd && st.deliveredOffset == st.remoteFinOffset && !st.remoteFinDelivered {
			st.remoteFinDelivered = true
			shouldClose = st.sendFinAckLocked()
		}
		st.mu.Unlock()
		if shouldClose {
			st.finalizeNormalClose()
		}
		return
	}
	st.rxBuf.Append(payload)
	st.rxContiguousOffset = end
	if st.rxContiguousOffset >= 128*1024 {
		st.isBulk.Store(true)
	}
	s.totalRxBufBytes.Add(int64(len(payload)))
	signalCh(st.recvNotifyCh)
	st.mu.Unlock()
}

func (s *Session) handleAck(frame *Frame, now time.Time) {
	ack, err := DecodeAck(frame.Body)
	if err != nil {
		s.FailSession(ErrProtocolError, err.Error())
		return
	}
	delivered := frame.Offset

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		_, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		s.mu.Unlock()
		if inRecent || inInterval {
			return
		}
		s.FailSession(ErrProtocolError, "ACK for unknown stream")
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	if delivered > st.sentHighWater {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, "ACK delivered_offset > sent_high_water")
		return
	}
	if ack.IsFinAck() {
		if !st.localFinSent || delivered != st.localFinOffset {
			st.mu.Unlock()
			s.FailSession(ErrProtocolError, "invalid FIN_ACK")
			return
		}
		st.localFinAcked = true
	}
	st.peerAckSeen = true
	if delivered > st.peerAckOffset {
		drop := int(delivered - st.peerAckOffset)
		if drop > st.sendBuf.Len() {
			drop = st.sendBuf.Len()
		}
		st.sendBuf.Consume(drop)
		st.peerAckOffset = delivered
		if st.nextTxOffset < st.peerAckOffset {
			st.nextTxOffset = st.peerAckOffset
		}
		if drop > 0 {
			s.releaseTxBufBytes(int64(drop))
		}
		signalCh(st.sendNotifyCh)
	}
	shouldClose := st.checkBothClosedLocked()
	st.mu.Unlock()

	if shouldClose {
		st.finalizeNormalClose()
	}
}

func (s *Session) handleWindowUpdate(frame *Frame, now time.Time) {
	wu, err := DecodeWindowUpdate(frame.Body)
	if err != nil {
		s.FailSession(ErrProtocolError, err.Error())
		return
	}
	newLimit := frame.Offset
	delivered := wu.DeliveredOffset

	if newLimit < delivered {
		s.FailSession(ErrProtocolError, "WINDOW_UPDATE limit < delivered_offset")
		return
	}

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		_, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		s.mu.Unlock()
		if inRecent || inInterval {
			return
		}
		s.FailSession(ErrProtocolError, "WINDOW_UPDATE for unknown stream")
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	if delivered > st.sentHighWater {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, "WINDOW_UPDATE delivered_offset > sent_high_water")
		return
	}
	st.peerAckSeen = true
	if delivered > st.peerAckOffset {
		drop := int(delivered - st.peerAckOffset)
		if drop > st.sendBuf.Len() {
			drop = st.sendBuf.Len()
		}
		st.sendBuf.Consume(drop)
		st.peerAckOffset = delivered
		if st.nextTxOffset < st.peerAckOffset {
			st.nextTxOffset = st.peerAckOffset
		}
		if drop > 0 {
			s.releaseTxBufBytes(int64(drop))
		}
	}
	if newLimit > st.peerReceiveLimit {
		st.peerReceiveLimit = newLimit
		st.flushSendLocked()
	}
	signalCh(st.sendNotifyCh)
	st.mu.Unlock()
}

func (s *Session) handleFin(recvTunnel *Tunnel, frame *Frame, now time.Time) {
	finalSize := frame.Offset

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		entry, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		allowStateless := false
		if !inRecent && inInterval {
			allowStateless = s.closeTracker.AllowStatelessFinAck(now)
		}
		s.mu.Unlock()

		if inRecent {
			switch entry.Kind {
			case CloseKindFIN:
				if finalSize != entry.RxFinalSize {
					s.FailSession(ErrProtocolError, "late FIN conflicts with recorded final_size")
					return
				}
				recvTunnel.Enqueue(&QueuedFrame{
					Frame: &Frame{
						Type:     FrameAck,
						StreamID: frame.StreamID,
						Offset:   finalSize,
						Body:     Ack{Flags: AckFlagFin}.Encode(),
					},
					Priority: 1,
					StreamID: frame.StreamID,
				})
			case CloseKindRESET:
				recvTunnel.Enqueue(&QueuedFrame{
					Frame: &Frame{
						Type:     FrameReset,
						StreamID: frame.StreamID,
						Body:     ErrorBody{Code: entry.ResetCode, Reason: "closed"}.Encode(),
					},
					Priority: 0,
					StreamID: frame.StreamID,
				})
			}
			return
		}
		if inInterval {
			if allowStateless {
				recvTunnel.Enqueue(&QueuedFrame{
					Frame: &Frame{
						Type:     FrameAck,
						StreamID: frame.StreamID,
						Offset:   finalSize,
						Body:     Ack{Flags: AckFlagFin}.Encode(),
					},
					Priority: 1,
					StreamID: frame.StreamID,
				})
			}
			return
		}
		s.FailSession(ErrProtocolError, "FIN for unknown stream")
		return
	}
	s.mu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.lastRxTunnel = recvTunnel
	if finalSize > st.rxReceiveLimit {
		st.mu.Unlock()
		s.FailSession(ErrFlowControlError, "FIN final_size > stream_receive_limit")
		return
	}
	if finalSize < st.rxContiguousOffset {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, "FIN final_size < rx_contiguous_offset")
		return
	}
	if st.remoteFinRecvd && st.remoteFinOffset != finalSize {
		st.mu.Unlock()
		s.FailSession(ErrProtocolError, "conflicting FIN final_size")
		return
	}
	st.remoteFinRecvd = true
	st.remoteFinOffset = finalSize

	shouldClose := false
	if st.remoteFinDelivered {
		recvTunnel.Enqueue(&QueuedFrame{
			Frame: &Frame{
				Type:     FrameAck,
				StreamID: frame.StreamID,
				Offset:   finalSize,
				Body:     Ack{Flags: AckFlagFin}.Encode(),
			},
			Priority: 1,
			StreamID: frame.StreamID,
		})
	} else if st.localClosed && st.rxContiguousOffset == finalSize {
		st.deliveredOffset = finalSize
		st.remoteFinDelivered = true
		shouldClose = st.sendFinAckLocked()
	} else {
		signalCh(st.recvNotifyCh)
	}
	st.mu.Unlock()
	if shouldClose {
		st.finalizeNormalClose()
	}
}

func (s *Session) handleReset(frame *Frame, now time.Time) {
	eb, err := DecodeErrorBody(frame.Body)
	if err != nil {
		s.FailSession(ErrProtocolError, err.Error())
		return
	}

	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		_, inRecent, inInterval := s.closeTracker.Lookup(frame.StreamID, now)
		if !inRecent && !inInterval && s.isServer {
			s.closeTracker.RecordClose(CloseEntry{
				StreamID:  frame.StreamID,
				Kind:      CloseKindRESET,
				ResetCode: eb.Code,
				ClosedAt:  now,
			})
		}
		s.mu.Unlock()
		return
	}
	delete(s.streams, frame.StreamID)
	delete(s.detachedStreams, frame.StreamID)
	s.closeTracker.RecordClose(CloseEntry{
		StreamID:  frame.StreamID,
		Kind:      CloseKindRESET,
		ResetCode: eb.Code,
		ClosedAt:  now,
	})
	s.mu.Unlock()

	st.mu.Lock()
	t := st.txTunnel
	st.markClosedLocked(CloseEntry{
		StreamID:  st.ID,
		Kind:      CloseKindRESET,
		ResetCode: eb.Code,
		ClosedAt:  now,
	}, fmt.Errorf("%w: %s (%s)", ErrStreamReset, eb.Code, eb.Reason), eb.Code)
	st.mu.Unlock()

	if t != nil {
		t.RemoveStream(st.ID)
	}
}

// monitorLoop runs periodic 10ms delayed-ACK flush and 250ms liveness/RTT/DETACHED/stall/pool maintenance.
func (s *Session) monitorLoop() {
	ackTicker := time.NewTicker(10 * time.Millisecond)
	livenessTicker := time.NewTicker(250 * time.Millisecond)
	defer ackTicker.Stop()
	defer livenessTicker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ackTicker.C:
			s.flushDelayedAcks()
		case now := <-livenessTicker.C:
			s.runLivenessAndMaintenance(now)
		}
	}
}

func (s *Session) flushDelayedAcks() {
	s.mu.Lock()
	if s.state != SessionActive || len(s.streams) == 0 {
		s.mu.Unlock()
		return
	}
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()

	now := time.Now()
	for _, st := range streams {
		st.mu.Lock()
		if !st.closed && st.deliveredOffset > st.lastAckedDelivered && now.Sub(st.lastAckSentAt) >= 10*time.Millisecond {
			st.afterDeliveryLocked(true)
		}
		st.mu.Unlock()
	}
}

func (s *Session) runLivenessAndMaintenance(now time.Time) {
	s.mu.Lock()
	if s.state == SessionClosed {
		s.mu.Unlock()
		return
	}

	if s.state == SessionDetached && !s.detachedSince.IsZero() && now.Sub(s.detachedSince) >= s.cfg.DetachedGrace {
		s.mu.Unlock()
		s.cfg.Logger.Info("detached_grace_expired")
		s.CloseWithCode(ErrNoError, "detached grace expired", false)
		return
	}

	tunnels := make([]*Tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		tunnels = append(tunnels, t)
	}
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()

	tunnelHasUnacked := make(map[uint64]bool, len(tunnels))
	boundCounts := make(map[uint64]int, len(tunnels))
	bulkStreams := 0
	highMemPressure := (s.totalRxBufBytes.Load() + s.totalTxBufBytes.Load()) >= s.cfg.SessionSoftBudget
	var stalledStreams []*Stream

	for _, st := range streams {
		if tid := st.TxTunnelID(); tid != 0 {
			boundCounts[tid]++
		}
		st.mu.Lock()
		if !st.closed {
			if st.IsBulk() {
				bulkStreams++
			}
			if st.txTunnel != nil && st.hasUnackedOutboundLocked() {
				tunnelHasUnacked[st.txTunnel.ID] = true
			}
			if highMemPressure && st.rxBuf.Len() > 0 {
				checkStep := minVal(time.Second, maxVal(250*time.Millisecond, s.cfg.StallEvictDuration/2))
				elapsed := now.Sub(st.stallCheckTime)
				if elapsed >= checkStep {
					delta := st.deliveredOffset - st.stallCheckOffset
					rate := float64(delta) / elapsed.Seconds()
					st.stallCheckTime = now
					st.stallCheckOffset = st.deliveredOffset
					if rate < StallMinRateBytesPerSec {
						if st.stallSince.IsZero() {
							st.stallSince = now
						} else if now.Sub(st.stallSince) >= s.cfg.StallEvictDuration {
							stalledStreams = append(stalledStreams, st)
						}
					} else {
						st.stallSince = time.Time{}
					}
				}
			} else {
				st.stallCheckTime = now
				st.stallCheckOffset = st.deliveredOffset
				st.stallSince = time.Time{}
			}
		}
		st.mu.Unlock()
	}

	for _, st := range stalledStreams {
		s.cfg.Logger.Warn("evict_stalled_stream", "stream_id", st.ID)
		st.Reset(ErrResourceLimit, "stalled stream evicted under buffer pressure")
	}

	// Refresh kernel TCP telemetry & adaptive TCP_NOTSENT_LOWAT on all ACTIVE tunnels.
	type tunDiag struct {
		t         *Tunnel
		snap      TunnelSnapshot
		m         TCPMetrics
		sevDegr   bool
		txRateBps float64
		qTotal    int64
		lossDenom uint64
		lossRatio float64
		healthy   bool
	}
	diags := make([]tunDiag, 0, len(tunnels))
	activeTunnels := 0
	healthyCount := 0
	var minSRTT time.Duration

	s.mu.Lock()
	sessMinSRTT := s.sessionMinSRTT
	s.mu.Unlock()

	for _, t := range tunnels {
		if t.IsActive() {
			activeTunnels++
			m := t.RefreshMetrics(now, true)
			snap := t.TelemetrySnapshot(now)
			sevDegr := snap.ConsecPingMiss > 0 || snap.InRTO || snap.WinRTOs >= 2
			h := !sevDegr
			if h {
				healthyCount++
			}
			if snap.HasRTT && snap.SRTT > 0 {
				if minSRTT == 0 || snap.SRTT < minSRTT {
					minSRTT = snap.SRTT
				}
				if sessMinSRTT == 0 || snap.SRTT < sessMinSRTT {
					sessMinSRTT = snap.SRTT
				}
			}
			txRate := float64(m.DeliveryRateBps)
			if txRate <= 0 {
				txRate = snap.EWMATxRateBps
			}
			denom := snap.WinAckedBytes + snap.WinRetransBytes
			var ratio float64
			if denom >= 64*1024 {
				realRetrans := uint64(0)
				if snap.WinRetransBytes > snap.WinDSackBytes {
					realRetrans = snap.WinRetransBytes - snap.WinDSackBytes
				}
				ratio = float64(realRetrans) / float64(denom)
			}
			diags = append(diags, tunDiag{
				t:         t,
				snap:      snap,
				m:         m,
				sevDegr:   sevDegr,
				txRateBps: txRate,
				qTotal:    t.QueuedBytes() + int64(m.KernelQueueBytes),
				lossDenom: denom,
				lossRatio: ratio,
				healthy:   h,
			})
		} else {
			diags = append(diags, tunDiag{t: t})
		}
	}

	if sessMinSRTT > 0 {
		s.mu.Lock()
		if s.sessionMinSRTT == 0 || sessMinSRTT < s.sessionMinSRTT {
			s.sessionMinSRTT = sessMinSRTT
		} else {
			sessMinSRTT = s.sessionMinSRTT
		}
		s.mu.Unlock()
	}
	if minSRTT == 0 {
		minSRTT = DefaultSRTT
	}

	// Bufferbloat VETO & peer-collapse tracking.
	bloated := false
	for i := range diags {
		d := &diags[i]
		if !d.t.IsActive() {
			continue
		}
		if d.snap.HasRTT && d.snap.SRTT > 0 {
			if d.m.Supported && d.m.MinRTT > 0 {
				if d.snap.SRTT > (d.m.MinRTT*3)/2+20*time.Millisecond {
					bloated = true
				}
			} else if sessMinSRTT > 0 {
				if d.snap.SRTT > (sessMinSRTT*3)/2+20*time.Millisecond {
					bloated = true
				}
			}
		}

		// Compute bestConcurrentPeerRate from active peer tunnels with >= 64 KiB acked in rolling 5-10s window.
		var bestPeerRate float64
		for j := range diags {
			if i == j || !diags[j].t.IsActive() {
				continue
			}
			if diags[j].snap.WinAckedBytes >= 64*1024 && diags[j].txRateBps > bestPeerRate {
				bestPeerRate = diags[j].txRateBps
			}
		}
		d.t.mu.Lock()
		if d.qTotal > 64*1024 && !d.m.AppLimited {
			if d.t.backlogSince.IsZero() {
				d.t.backlogSince = now
			} else if now.Sub(d.t.backlogSince) >= 3*time.Second && bestPeerRate > 0 && d.txRateBps < bestPeerRate/6 {
				d.t.collapsedAt = now
			}
		} else {
			d.t.backlogSince = time.Time{}
		}
		d.t.mu.Unlock()
	}

	// Client-side elastic tunnel pool (MinTunnels -> MaxTunnels).
	retiredOne := false
	if !s.isServer && s.State() == SessionActive {
		// 1. Demand-driven scale up +1 (vetoed by bufferbloat) at maxVal(4*minSRTT, 1s) cadence.
		if !bloated && activeTunnels > 0 && activeTunnels < s.cfg.MaxTunnels {
			bulkCap := minVal(s.cfg.MaxTunnels, 4)
			needScale := (bulkStreams > activeTunnels && activeTunnels < bulkCap) ||
				(len(streams) >= 8*activeTunnels && activeTunnels < s.cfg.MaxTunnels)
			scaleInterval := maxVal(4*minSRTT, 1*time.Second)
			if needScale && (s.lastScaleUp.IsZero() || now.Sub(s.lastScaleUp) >= scaleInterval) {
				nextDesired := minVal(s.cfg.MaxTunnels, maxVal(s.cfg.MinTunnels, activeTunnels+1))
				if int32(nextDesired) > s.desiredTunnels.Load() {
					s.desiredTunnels.Store(int32(nextDesired))
				}
				s.lastScaleUp = now
				if s.cfg.OnTunnelPoolLow != nil {
					s.cfg.OnTunnelPoolLow(s)
				}
			}
		}

		// 2. Fast scale down: retire at most 1 excess idle tunnel after 20s idle back to MinTunnels.
		if activeTunnels > s.cfg.MinTunnels {
			for _, d := range diags {
				if !d.t.IsActive() {
					continue
				}
				if boundCounts[d.t.ID] == 0 && d.t.QueuedBytes() == 0 && now.Sub(d.t.LastTrafficAt()) >= 20*time.Second {
					s.desiredTunnels.Store(int32(maxVal(s.cfg.MinTunnels, activeTunnels-1)))
					s.OnTunnelDead(d.t, true, "idle_scale_down")
					retiredOne = true
					break
				}
			}
		}
	}

	// 3. Relative idle-only hygiene rotation on BOTH Server and Client:
	// Rate-limited to <= 1 per 20s, requiring activeTunnels > 1, boundCounts == 0, QueuedBytes == 0, idleDur >= 3s.
	if !retiredOne && s.State() == SessionActive && activeTunnels > 1 {
		lastRetireNs := s.lastHygieneRetire.Load()
		if lastRetireNs == 0 || now.Sub(time.Unix(0, lastRetireNs)) >= 20*time.Second {
			for i := range diags {
				d := &diags[i]
				if !d.t.IsActive() {
					continue
				}
				if boundCounts[d.t.ID] != 0 || d.t.QueuedBytes() != 0 {
					continue
				}
				idleDur := now.Sub(d.snap.LastTrafficAt)
				agedOut := now.Sub(d.t.CreatedAt) >= d.t.maxHygieneAge && idleDur >= 5*time.Second

				badHist := false
				if idleDur >= 3*time.Second {
					hasCleanRTOPeer := false
					hasLowLossPeer := false
					var bestPeerRate float64
					for j := range diags {
						if i == j || !diags[j].t.IsActive() {
							continue
						}
						other := &diags[j]
						if other.snap.WinRTOs == 0 {
							hasCleanRTOPeer = true
						}
						if other.lossDenom >= 64*1024 && other.lossRatio < 0.10 {
							hasLowLossPeer = true
						}
						if other.snap.WinAckedBytes >= 64*1024 && other.txRateBps > bestPeerRate {
							bestPeerRate = other.txRateBps
						}
					}

					rtoStorm := d.snap.WinRTOs >= 3 && hasCleanRTOPeer

					d.t.mu.Lock()
					recentCollapse := !d.t.collapsedAt.IsZero() && now.Sub(d.t.collapsedAt) <= 30*time.Second
					activeCollapse := d.qTotal > 64*1024 && !d.m.AppLimited && !d.t.backlogSince.IsZero() &&
						now.Sub(d.t.backlogSince) >= 3*time.Second && bestPeerRate > 0 && d.txRateBps < bestPeerRate/6
					d.t.mu.Unlock()
					peerCollapsed := recentCollapse || activeCollapse

					highRealLoss := d.lossDenom >= 64*1024 && d.lossRatio > 0.35 && hasLowLossPeer
					badHist = rtoStorm || peerCollapsed || highRealLoss
				}

				if badHist || agedOut {
					reason := "idle_hygiene_age"
					if badHist {
						reason = "idle_hygiene_relative_degraded"
					}
					s.lastHygieneRetire.Store(now.UnixNano())
					s.OnTunnelDead(d.t, true, reason)
					break
				}
			}
		}
	}

	// Tunnel liveness monitoring (§8.1, §8.2).
	missLimit := 2
	if activeTunnels == 1 {
		missLimit = 3
	}
	for _, d := range diags {
		t := d.t
		m := d.m
		state, lastRx, lastPing, nextIdle, srtt, rttvar, consecMiss := t.SnapshotLiveness()
		switch state {
		case TunnelInitWait:
			if now.Sub(t.CreatedAt) >= s.cfg.InitTimeout {
				s.OnTunnelDead(t, true, "init_wait_timeout")
			}
		case TunnelActive:
			detectThresh := 4*srtt + 8*rttvar
			if detectThresh < s.cfg.MinDetect {
				detectThresh = s.cfg.MinDetect
			}
			if detectThresh > s.cfg.MaxDetect {
				detectThresh = s.cfg.MaxDetect
			}
			pingInterval := maxVal(srtt, 500*time.Millisecond)

			otherHealthy := healthyCount > 0
			if d.healthy {
				otherHealthy = healthyCount > 1
			}

			if tunnelHasUnacked[t.ID] {
				withinCryptoBackstop := now.Sub(lastRx) < s.cfg.MaxDetect
				earlyProbe := m.Supported && m.UnackedPackets > 0 && m.ConsecRTO >= 2 &&
					m.LastAckRecv > maxVal(4*m.MinRTT, time.Second) && otherHealthy

				if consecMiss == 0 {
					if now.Sub(lastRx) >= detectThresh || earlyProbe {
						if withinCryptoBackstop && t.CheckTCPProgress() {
							if lastPing.IsZero() || now.Sub(lastPing) >= 10*time.Second {
								t.SendPing(now, false)
							}
						} else {
							t.SendPing(now, true)
						}
					} else if lastPing.IsZero() || now.Sub(lastPing) >= 10*time.Second {
						t.CheckTCPProgress()
						t.SendPing(now, false)
					}
				} else if consecMiss < missLimit {
					if lastRx.After(lastPing) {
						// Recovered.
					} else if now.Sub(lastPing) >= pingInterval {
						if withinCryptoBackstop && t.CheckTCPProgress() {
							// TCP ACK/data progressed during probe window -> not a blackhole.
						} else {
							t.SendPing(now, true)
						}
					}
				} else {
					if !lastRx.After(lastPing) && now.Sub(lastPing) >= pingInterval {
						if withinCryptoBackstop && t.CheckTCPProgress() {
							// TCP ACK/data progressed -> cancel kill.
						} else {
							s.OnTunnelDead(t, true, "liveness_ping_timeout")
						}
					}
				}
			} else {
				// Idle tunnel probing (§8.1): 30s ± 50% (15s..45s).
				if consecMiss == 0 {
					if now.After(nextIdle) {
						t.SendPing(now, true)
					}
				} else if consecMiss < missLimit {
					idleRetry := maxVal(2*srtt, 2*time.Second)
					if !lastRx.After(lastPing) && now.Sub(lastPing) >= idleRetry {
						t.SendPing(now, true)
					}
				} else {
					idleRetry := maxVal(2*srtt, 2*time.Second)
					if !lastRx.After(lastPing) && now.Sub(lastPing) >= idleRetry {
						s.OnTunnelDead(t, true, "idle_ping_timeout")
					}
				}
			}
		}
	}
}
