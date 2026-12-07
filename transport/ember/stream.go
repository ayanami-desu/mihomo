package ember

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var _ net.Conn = (*Stream)(nil)

type streamAddr string

func (a streamAddr) Network() string { return "ember" }
func (a streamAddr) String() string  { return string(a) }

// streamDeadline implements race-free Go net.Conn read/write deadlines (stdlib net.Pipe pattern).
type streamDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makeStreamDeadline() streamDeadline {
	return streamDeadline{cancel: make(chan struct{})}
}

func (d *streamDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil
	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		ch := d.cancel
		d.timer = time.AfterFunc(dur, func() {
			close(ch)
		})
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *streamDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

var (
	ErrStreamClosed = errors.New("ember: stream closed")
	ErrStreamReset  = errors.New("ember: stream reset")
)

type StreamState uint8

const (
	StreamOpenSent         StreamState = 1 // Client only
	StreamOpenDialing      StreamState = 2 // Server only
	StreamOpenActive       StreamState = 3
	StreamHalfClosedLocal  StreamState = 4
	StreamHalfClosedRemote StreamState = 5
	StreamClosed           StreamState = 6
)

// byteQueue is a chunked 64 KiB pooled-slab FIFO byte buffer.
// Eliminates Go append() 2x over-allocation, O(N) memmove compactions, and GC pressure.
type slabChunk struct {
	ptr  *[]byte
	data []byte
	r    int // read offset
	w    int // write offset
}

type byteQueue struct {
	chunks []slabChunk
	total  int
}

func (q *byteQueue) Len() int {
	return q.total
}

func (q *byteQueue) Append(p []byte) {
	for len(p) > 0 {
		n := len(q.chunks)
		if n == 0 || q.chunks[n-1].w == len(q.chunks[n-1].data) {
			sp := GetSlab()
			q.chunks = append(q.chunks, slabChunk{ptr: sp, data: *sp})
			n = len(q.chunks)
		}
		c := &q.chunks[n-1]
		copied := copy(c.data[c.w:], p)
		c.w += copied
		q.total += copied
		p = p[copied:]
	}
}

// CopyHead copies up to len(dst) bytes from the front of the queue without consuming them.
func (q *byteQueue) CopyHead(dst []byte) int {
	if q.total == 0 || len(dst) == 0 {
		return 0
	}
	copied := 0
	for i := 0; i < len(q.chunks) && copied < len(dst); i++ {
		c := &q.chunks[i]
		n := copy(dst[copied:], c.data[c.r:c.w])
		copied += n
	}
	return copied
}

// CopyAt copies up to len(dst) bytes starting at logical byte offset off from the queue front.
func (q *byteQueue) CopyAt(off int, dst []byte) int {
	if off < 0 || off >= q.total || len(dst) == 0 {
		return 0
	}
	i := 0
	for i < len(q.chunks) {
		clen := q.chunks[i].w - q.chunks[i].r
		if off < clen {
			break
		}
		off -= clen
		i++
	}
	copied := 0
	for ; i < len(q.chunks) && copied < len(dst); i++ {
		c := &q.chunks[i]
		n := copy(dst[copied:], c.data[c.r+off:c.w])
		copied += n
		off = 0
	}
	return copied
}

func (q *byteQueue) Consume(n int) {
	if n <= 0 || q.total == 0 {
		return
	}
	if n >= q.total {
		q.Reset()
		return
	}
	q.total -= n
	dropChunks := 0
	for i := 0; i < len(q.chunks) && n > 0; i++ {
		c := &q.chunks[i]
		avail := c.w - c.r
		if n >= avail {
			n -= avail
			PutSlab(c.ptr)
			q.chunks[i] = slabChunk{}
			dropChunks++
		} else {
			c.r += n
			n = 0
		}
	}
	if dropChunks > 0 {
		rem := len(q.chunks) - dropChunks
		copy(q.chunks[:rem], q.chunks[dropChunks:])
		for i := rem; i < len(q.chunks); i++ {
			q.chunks[i] = slabChunk{}
		}
		q.chunks = q.chunks[:rem]
	}
}

func (q *byteQueue) Reset() {
	for i := range q.chunks {
		if q.chunks[i].ptr != nil {
			PutSlab(q.chunks[i].ptr)
			q.chunks[i] = slabChunk{}
		}
	}
	q.chunks = q.chunks[:0]
	q.total = 0
}

// Stream implements a single multiplexed bidirectional byte stream (§7).
// Lock hierarchy: Session.mu -> Stream.mu -> Tunnel/Queue.mu.
// NEVER acquire Session.mu while holding Stream.mu.
type Stream struct {
	ID       uint64
	isServer bool
	session  *Session
	openReq  Open

	txTunnelIDAtomic atomic.Uint64
	stateAtomic      atomic.Uint32
	isBulk           atomic.Bool

	mu    sync.Mutex
	state StreamState

	txTunnel     *Tunnel // Primary outbound tunnel
	lastRxTunnel *Tunnel // Most recent tunnel carrying inbound DATA (same-tunnel ACK preference)

	// Send side (replay_buffer holds [peerAckOffset, sendWriteEnd))
	sendBuf              byteQueue
	peerAckOffset        uint64
	nextTxOffset         uint64
	sentHighWater        uint64
	peerReceiveLimit     uint64
	localFinSent         bool
	localFinOffset       uint64
	localFinFrameEmitted bool
	localFinAcked        bool
	peerAckSeen          bool // Server uses this to know whether to retransmit OPEN_OK on migration (§8.3)
	openOkLimit          uint64
	streamBurstIdx       uint8

	// Receive side (rxBuf holds [deliveredOffset, rxContiguousOffset))
	rxBuf              byteQueue
	deliveredOffset    uint64
	rxContiguousOffset uint64
	rxReceiveLimit     uint64
	rxTargetWindow     uint64
	lastAckedDelivered uint64
	lastAckSentAt      time.Time
	drsStartOffset     uint64
	drsStartTime       time.Time
	remoteFinRecvd     bool
	remoteFinOffset    uint64
	remoteFinDelivered bool

	// Stall detection under high buffer pressure (§7.3)
	stallCheckTime   time.Time
	stallCheckOffset uint64
	stallSince       time.Time

	resetErr    error
	resetCode   ErrorCode
	localClosed bool
	closed      bool

	sendNotifyCh chan struct{}
	recvNotifyCh chan struct{}
	openReadyCh  chan struct{}
	closeCh      chan struct{}

	readDeadline  streamDeadline
	writeDeadline streamDeadline
}

func newStream(id uint64, isServer bool, s *Session, req Open, initialTxTunnel *Tunnel, initialPeerLimit uint64, initialRxWin uint64) *Stream {
	now := time.Now()
	initState := StreamOpenSent
	if isServer {
		initState = StreamOpenDialing
	}
	if initialPeerLimit < MinInitialWindow {
		initialPeerLimit = MinInitialWindow
	}
	if initialRxWin < MinInitialWindow {
		initialRxWin = MinInitialWindow
	}
	st := &Stream{
		ID:               id,
		isServer:         isServer,
		session:          s,
		openReq:          req,
		state:            initState,
		txTunnel:         initialTxTunnel,
		lastRxTunnel:     initialTxTunnel,
		peerReceiveLimit: initialPeerLimit,
		openOkLimit:      initialRxWin,
		rxReceiveLimit:   initialRxWin,
		rxTargetWindow:   initialRxWin,
		lastAckSentAt:    now,
		stallCheckTime:   now,
		sendNotifyCh:     make(chan struct{}, 1),
		recvNotifyCh:     make(chan struct{}, 1),
		openReadyCh:      make(chan struct{}),
		closeCh:          make(chan struct{}),
		readDeadline:     makeStreamDeadline(),
		writeDeadline:    makeStreamDeadline(),
	}
	st.stateAtomic.Store(uint32(initState))
	if initialTxTunnel != nil {
		st.txTunnelIDAtomic.Store(initialTxTunnel.ID)
	}
	return st
}

func (st *Stream) setTxTunnelLocked(t *Tunnel) {
	st.txTunnel = t
	if t != nil {
		st.txTunnelIDAtomic.Store(t.ID)
	} else {
		st.txTunnelIDAtomic.Store(0)
	}
}

func (st *Stream) setStateLocked(state StreamState) {
	st.state = state
	st.stateAtomic.Store(uint32(state))
}

func (st *Stream) TxTunnelID() uint64 {
	return st.txTunnelIDAtomic.Load()
}

// IsBulk reports whether this stream has transferred >= 128 KiB in either direction.
func (st *Stream) IsBulk() bool {
	return st.isBulk.Load()
}

func signalCh(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (st *Stream) State() StreamState {
	return StreamState(st.stateAtomic.Load())
}

func (st *Stream) OpenRequest() Open {
	return st.openReq
}

// Done returns a channel closed when the stream terminates (FIN or RESET).
func (st *Stream) Done() <-chan struct{} {
	return st.closeCh
}

// ResetCode returns the RESET error code if the stream was reset.
func (st *Stream) ResetCode() ErrorCode {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.resetCode
}

// PeerReceiveLimit returns the peer's currently advertised stream_receive_limit.
func (st *Stream) PeerReceiveLimit() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.peerReceiveLimit
}

// RxReceiveLimit returns the local stream_receive_limit advertised to the peer.
func (st *Stream) RxReceiveLimit() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.rxReceiveLimit
}

// WaitOpenReady waits until OPEN_OK arrives (Client) or stream fails/closes.
func (st *Stream) WaitOpenReady() error {
	select {
	case <-st.openReadyCh:
		return nil
	case <-st.closeCh:
		st.mu.Lock()
		err := st.resetErr
		st.mu.Unlock()
		if err != nil {
			return err
		}
		return ErrStreamClosed
	}
}

// ServerAcceptDial transitions Server stream from OPEN_DIALING -> OPEN_ACTIVE and sends OPEN_OK (§7.2).
func (st *Stream) ServerAcceptDial() error {
	st.mu.Lock()
	if st.closed || st.state != StreamOpenDialing {
		st.mu.Unlock()
		return ErrStreamClosed
	}
	st.setStateLocked(StreamOpenActive)
	st.openOkLimit = st.rxReceiveLimit
	t := st.txTunnel
	frame := st.buildOpenOkFrameLocked()
	st.mu.Unlock()

	if t != nil && t.IsActive() {
		t.Enqueue(&QueuedFrame{
			Frame:    frame,
			Priority: 1,
			StreamID: st.ID,
		})
	} else {
		st.session.EnsureStreamTunnelAndEnqueue(st, &QueuedFrame{
			Frame:    frame,
			Priority: 1,
			StreamID: st.ID,
		})
	}
	return nil
}

// buildOpenOkFrameLocked creates OPEN_OK with 16..128B random padding per §4.2 (does NOT consume s0).
func (st *Stream) buildOpenOkFrameLocked() *Frame {
	return &Frame{
		Type:       FrameOpenOk,
		StreamID:   st.ID,
		Body:       OpenOk{InitialReceiveLimit: st.openOkLimit}.Encode(),
		PaddingLen: RandomPadding(16, 128),
	}
}

// Write writes p into the stream's outbound flow-controlled replay buffer and notifies txTunnel.
// Exerts clean backpressure against both per-stream peerReceiveLimit/maxReplay and unified SessionMemoryBudget.
func (st *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	totalWritten := 0
	for len(p) > 0 {
		st.mu.Lock()
		if st.closed {
			err := st.resetErr
			st.mu.Unlock()
			if err != nil {
				return totalWritten, err
			}
			return totalWritten, ErrStreamClosed
		}
		if st.localFinSent || st.localClosed {
			st.mu.Unlock()
			return totalWritten, ErrStreamClosed
		}

		writeEnd := st.peerAckOffset + uint64(st.sendBuf.Len())
		avail := uint64(0)
		if st.peerReceiveLimit > writeEnd {
			avail = st.peerReceiveLimit - writeEnd
		}
		// Cap per-stream unacked replay buffer to avoid unbounded single-stream memory growth.
		maxReplay := st.session.cfg.MaxStreamWindow
		if maxReplay < MinInitialWindow {
			maxReplay = MinInitialWindow
		}
		if uint64(st.sendBuf.Len()) >= maxReplay {
			avail = 0
		} else if rem := maxReplay - uint64(st.sendBuf.Len()); avail > rem {
			avail = rem
		}

		// Unified SessionMemoryBudget backpressure on totalTxBufBytes (shared budget with 1/4 TX floor).
		if avail > 0 {
			budget := st.session.cfg.SessionSoftBudget
			curTx := st.session.totalTxBufBytes.Load()
			curRx := st.session.totalRxBufBytes.Load()
			var txBudgetRem int64
			if curTx+curRx < budget {
				txBudgetRem = budget - (curTx + curRx)
			} else if curTx < budget/4 {
				// Prevent stalled RX streams from deadlocking a healthy stream's TX.
				txBudgetRem = budget/4 - curTx
			}
			if txBudgetRem <= 0 {
				avail = 0
			} else if uint64(txBudgetRem) < avail {
				avail = uint64(txBudgetRem)
			}
		}

		if avail == 0 {
			memCh := st.session.txBudgetWaitChan()
			wDead := st.writeDeadline.wait()
			st.mu.Unlock()
			select {
			case <-wDead:
				return totalWritten, os.ErrDeadlineExceeded
			case <-st.sendNotifyCh:
				continue
			case <-memCh:
				continue
			case <-st.closeCh:
				st.mu.Lock()
				err := st.resetErr
				st.mu.Unlock()
				if err != nil {
					return totalWritten, err
				}
				return totalWritten, ErrStreamClosed
			}
		}

		chunk := len(p)
		if uint64(chunk) > avail {
			chunk = int(avail)
		}
		st.sendBuf.Append(p[:chunk])
		st.session.totalTxBufBytes.Add(int64(chunk))
		p = p[chunk:]
		totalWritten += chunk
		st.flushSendLocked()
		st.mu.Unlock()
	}
	return totalWritten, nil
}

// CloseWrite sends FIN for the local write direction (§7.4).
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.closed || st.localFinSent {
		st.mu.Unlock()
		return nil
	}
	writeEnd := st.peerAckOffset + uint64(st.sendBuf.Len())
	st.localFinSent = true
	st.localFinOffset = writeEnd
	if st.state == StreamOpenActive {
		st.setStateLocked(StreamHalfClosedLocal)
	}
	st.flushSendLocked()
	if st.nextTxOffset == st.localFinOffset && !st.localFinFrameEmitted && st.txTunnel != nil && st.txTunnel.IsActive() {
		st.localFinFrameEmitted = true
		st.txTunnel.Enqueue(&QueuedFrame{
			Frame: &Frame{
				Type:     FrameFin,
				StreamID: st.ID,
				Offset:   st.localFinOffset,
			},
			Priority: 1,
			StreamID: st.ID,
		})
	}
	st.mu.Unlock()
	return nil
}

// Reset sends RESET(code, reason) and immediately closes the stream (§7.4).
func (st *Stream) Reset(code ErrorCode, reason string) {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	t := st.txTunnel
	if t == nil || !t.IsActive() {
		t = st.lastRxTunnel
	}
	st.markClosedLocked(CloseEntry{
		StreamID:  st.ID,
		Kind:      CloseKindRESET,
		ResetCode: code,
		ClosedAt:  time.Now(),
	}, ErrStreamReset, code)
	st.mu.Unlock()

	resetFrame := &Frame{
		Type:     FrameReset,
		StreamID: st.ID,
		Body:     ErrorBody{Code: code, Reason: reason}.Encode(),
	}
	if t != nil && t.IsActive() {
		t.RemoveStream(st.ID)
		t.Enqueue(&QueuedFrame{
			Frame:    resetFrame,
			Priority: 0,
			StreamID: st.ID,
		})
	} else {
		st.session.SendControlFrameOnAnyActive(&QueuedFrame{
			Frame:    resetFrame,
			Priority: 0,
			StreamID: st.ID,
		})
	}
	st.session.FinalizeClosedStream(st.ID, CloseEntry{
		StreamID:  st.ID,
		Kind:      CloseKindRESET,
		ResetCode: code,
		ClosedAt:  time.Now(),
	})
}

// Close gracefully closes the stream: flushes pending outbound DATA + FIN via CloseWrite
// (never overtaking in-flight DATA with a P0 RESET), marks the local side closed so future
// Read/Write fail immediately, and lets FIN/FIN_ACK finalize cleanly.
func (st *Stream) Close() error {
	_ = st.CloseWrite()
	st.mu.Lock()
	st.localClosed = true
	signalCh(st.recvNotifyCh)
	signalCh(st.sendNotifyCh)
	shouldDiscardRx := st.rxBuf.Len()
	if shouldDiscardRx > 0 {
		st.rxBuf.Reset()
		st.session.totalRxBufBytes.Add(-int64(shouldDiscardRx))
	}
	if st.remoteFinRecvd && st.rxContiguousOffset == st.remoteFinOffset && !st.remoteFinDelivered {
		st.deliveredOffset = st.remoteFinOffset
		st.remoteFinDelivered = true
		shouldClose := st.sendFinAckLocked()
		st.mu.Unlock()
		if shouldDiscardRx > 0 {
			st.session.wakeTxWriters()
		}
		if shouldClose {
			st.finalizeNormalClose()
		}
		return nil
	}
	shouldClose := st.checkBothClosedLocked()
	st.mu.Unlock()
	if shouldDiscardRx > 0 {
		st.session.wakeTxWriters()
	}
	if shouldClose {
		st.finalizeNormalClose()
	}
	return nil
}

// Read reads delivered bytes from rxBuf (advancing delivered_offset immediately).
func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		st.mu.Lock()
		if st.rxBuf.Len() > 0 {
			n := st.rxBuf.CopyHead(p)
			st.rxBuf.Consume(n)
			st.session.totalRxBufBytes.Add(-int64(n))
			st.deliveredOffset += uint64(n)
			shouldClose := st.afterDeliveryLocked(false)
			st.mu.Unlock()
			st.session.wakeTxWriters()
			if shouldClose {
				st.finalizeNormalClose()
			}
			return n, nil
		}
		if st.remoteFinRecvd && st.deliveredOffset == st.remoteFinOffset {
			shouldClose := false
			if !st.remoteFinDelivered {
				st.remoteFinDelivered = true
				shouldClose = st.sendFinAckLocked()
			}
			st.mu.Unlock()
			if shouldClose {
				st.finalizeNormalClose()
			}
			return 0, io.EOF
		}
		if st.closed || st.localClosed {
			err := st.resetErr
			localClosed := st.localClosed
			st.mu.Unlock()
			if err != nil {
				return 0, err
			}
			if localClosed {
				return 0, ErrStreamClosed
			}
			return 0, io.EOF
		}
		rDead := st.readDeadline.wait()
		st.mu.Unlock()

		select {
		case <-rDead:
			return 0, os.ErrDeadlineExceeded
		case <-st.recvNotifyCh:
		case <-st.closeCh:
		}
	}
}

func (st *Stream) LocalAddr() net.Addr {
	st.mu.Lock()
	t := st.txTunnel
	if t == nil {
		t = st.lastRxTunnel
	}
	st.mu.Unlock()
	if t != nil && t.Conn != nil {
		return t.Conn.LocalAddr()
	}
	return streamAddr("ember-local")
}

func (st *Stream) RemoteAddr() net.Addr {
	st.mu.Lock()
	t := st.txTunnel
	if t == nil {
		t = st.lastRxTunnel
	}
	st.mu.Unlock()
	if t != nil && t.Conn != nil {
		return t.Conn.RemoteAddr()
	}
	return streamAddr("ember-remote")
}

func (st *Stream) SetDeadline(t time.Time) error {
	st.readDeadline.set(t)
	st.writeDeadline.set(t)
	return nil
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.readDeadline.set(t)
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.writeDeadline.set(t)
	return nil
}

// PumpTo writes inbound stream data directly to w (e.g. TCP socket) and ONLY advances
// delivered_offset AFTER w.Write() succeeds, and calls closeWrite() BEFORE sending FIN_ACK (§7.4).
func (st *Stream) PumpTo(w io.Writer, closeWrite func() error) (int64, error) {
	var total int64
	bufPtr := GetIOBuf()
	defer PutIOBuf(bufPtr)
	scratch := *bufPtr
	for {
		st.mu.Lock()
		if st.rxBuf.Len() > 0 {
			n := st.rxBuf.CopyHead(scratch)
			st.mu.Unlock()

			// Write to target/local TCP socket BEFORE advancing delivered_offset (§7.4).
			written := 0
			for written < n {
				m, err := w.Write(scratch[written:n])
				written += m
				total += int64(m)
				if err != nil {
					if written > 0 {
						st.mu.Lock()
						if !st.closed {
							st.rxBuf.Consume(written)
							st.session.totalRxBufBytes.Add(-int64(written))
							st.deliveredOffset += uint64(written)
						}
						st.mu.Unlock()
						st.session.wakeTxWriters()
					}
					return total, err
				}
			}

			st.mu.Lock()
			if st.closed {
				st.mu.Unlock()
				return total, st.resetErr
			}
			st.rxBuf.Consume(n)
			st.session.totalRxBufBytes.Add(-int64(n))
			st.deliveredOffset += uint64(n)
			shouldClose := st.afterDeliveryLocked(false)
			st.mu.Unlock()
			st.session.wakeTxWriters()
			if shouldClose {
				st.finalizeNormalClose()
			}
			continue
		}

		if st.remoteFinRecvd && st.deliveredOffset == st.remoteFinOffset {
			alreadyDelivered := st.remoteFinDelivered
			st.mu.Unlock()
			if !alreadyDelivered {
				if closeWrite != nil {
					_ = closeWrite()
				}
				st.mu.Lock()
				shouldClose := false
				if !st.closed && !st.remoteFinDelivered {
					st.remoteFinDelivered = true
					shouldClose = st.sendFinAckLocked()
				}
				st.mu.Unlock()
				if shouldClose {
					st.finalizeNormalClose()
				}
			}
			return total, nil
		}

		if st.closed {
			err := st.resetErr
			st.mu.Unlock()
			return total, err
		}
		rDead := st.readDeadline.wait()
		st.mu.Unlock()

		select {
		case <-rDead:
			return total, os.ErrDeadlineExceeded
		case <-st.recvNotifyCh:
		case <-st.closeCh:
		}
	}
}

// flushSendLocked notifies txTunnel when unsent bytes in sendBuf[nextTxOffset - peerAckOffset :]
// are ready up to peerReceiveLimit (pull-based TX: zero eager DATA frame duplication!).
// Caller MUST hold st.mu.
func (st *Stream) flushSendLocked() {
	if st.closed || st.txTunnel == nil || !st.txTunnel.IsActive() {
		return
	}
	writeEnd := st.peerAckOffset + uint64(st.sendBuf.Len())
	limit := minVal(writeEnd, st.peerReceiveLimit)
	if st.nextTxOffset >= limit {
		return
	}
	pending := int64(limit - st.nextTxOffset)
	st.txTunnel.NotifyStreamReady(st, pending)
}

// PullTxFrames pulls up to maxBytes of contiguous unsent DATA (and trailing FIN if drained)
// directly from st.sendBuf into writeLoop's scratch buffer, returning any s_i stream rule,
// whether more data remains, and the remaining pending byte estimate.
func (st *Stream) PullTxFrames(t *Tunnel, maxBytes int, scratch []byte, slots []Frame, out *[]*Frame) (*PaddingRule, bool, int64) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.closed || st.txTunnel != t {
		return nil, false, 0
	}
	writeEnd := st.peerAckOffset + uint64(st.sendBuf.Len())
	limit := minVal(writeEnd, st.peerReceiveLimit)

	var streamRule *PaddingRule
	rules := st.session.PaddingRules()
	pastConnStop := t.PastConnStop()
	needBurstCheck := pastConnStop && rules != nil && st.streamBurstIdx < rules.StreamStop
	now := time.Now()

	// Track bytes already placed in *out (e.g., coalesced OPEN).
	existingWire := 0
	for _, f := range *out {
		existingWire += f.WireSize()
	}

	usedScratch := 0
	slotIdx := 0
	totalPulled := 0

	for st.nextTxOffset < limit && slotIdx < len(slots) && usedScratch < len(scratch) {
		startIdx := int(st.nextTxOffset - st.peerAckOffset)
		avail := int(limit - st.nextTxOffset)
		chunk := minVal(avail, DefaultDataChunkSize)
		if chunk > len(scratch)-usedScratch {
			chunk = len(scratch) - usedScratch
		}
		if maxBytes > 0 {
			remWire := maxBytes - (existingWire + FrameHeaderSize)
			if remWire <= 0 {
				break
			}
			if chunk > remWire {
				chunk = remWire
			}
		}
		if chunk <= 0 {
			break
		}

		dst := scratch[usedScratch : usedScratch+chunk]
		copied := st.sendBuf.CopyAt(startIdx, dst)
		if copied <= 0 {
			break
		}
		chunk = copied

		if needBurstCheck {
			win := time.Duration(rules.IdleBurstMs) * time.Millisecond
			if st.session.dataActivity.OtherStreamsBytes(st.ID, win, now) < DefaultIdleBurstBytes {
				streamRule = rules.StreamRules[st.streamBurstIdx]
				st.streamBurstIdx++
				if st.streamBurstIdx >= rules.StreamStop {
					needBurstCheck = false
				}
			} else {
				st.streamBurstIdx = rules.StreamStop
				needBurstCheck = false
			}
		}

		slots[slotIdx] = Frame{
			Type:     FrameData,
			StreamID: st.ID,
			Offset:   st.nextTxOffset,
			Body:     dst[:chunk],
		}
		*out = append(*out, &slots[slotIdx])
		slotIdx++
		usedScratch += chunk
		existingWire += FrameHeaderSize + chunk
		totalPulled += chunk
		st.nextTxOffset += uint64(chunk)
		if st.nextTxOffset > st.sentHighWater {
			st.sentHighWater = st.nextTxOffset
			if st.sentHighWater >= 128*1024 {
				st.isBulk.Store(true)
			}
		}

		if streamRule != nil {
			// Shape this s_i idle-burst chunk individually.
			break
		}
	}

	if totalPulled > 0 {
		st.session.dataActivity.Record(st.ID, totalPulled, now)
	}

	// Emit trailing FIN right after the final DATA byte in the same batch when drained!
	if st.localFinSent && !st.localFinFrameEmitted && st.nextTxOffset == st.localFinOffset && slotIdx < len(slots) {
		if maxBytes <= 0 || existingWire+FrameHeaderSize <= maxBytes {
			slots[slotIdx] = Frame{
				Type:     FrameFin,
				StreamID: st.ID,
				Offset:   st.localFinOffset,
			}
			*out = append(*out, &slots[slotIdx])
			st.localFinFrameEmitted = true
			slotIdx++
		}
	}

	var remPending int64
	if limit > st.nextTxOffset {
		remPending = int64(limit - st.nextTxOffset)
	}
	hasMore := remPending > 0 || (st.localFinSent && !st.localFinFrameEmitted && st.nextTxOffset == st.localFinOffset)
	if hasMore && remPending == 0 {
		remPending = FrameHeaderSize
	}
	return streamRule, hasMore, remPending
}

// afterDeliveryLocked handles RTT-clocked BDP window growth, WINDOW_UPDATE, and ACK scheduling (§7.3, §7.4).
// Caller MUST hold st.mu. Returns true if stream completed both FINs and should finalize close.
func (st *Stream) afterDeliveryLocked(forceImmediateAck bool) bool {
	return st.afterDeliveryAtLocked(forceImmediateAck, time.Now())
}

func (st *Stream) afterDeliveryAtLocked(forceImmediateAck bool, now time.Time) bool {
	if st.deliveredOffset > st.stallCheckOffset {
		st.stallSince = time.Time{}
	}

	budget := uint64(st.session.cfg.SessionSoftBudget)
	curRxMem := st.session.totalRxBufBytes.Load()
	curTxMem := st.session.totalTxBufBytes.Load()
	curMem := uint64(maxVal(0, curRxMem+curTxMem))
	maxWin := st.session.cfg.MaxStreamWindow
	if maxWin < MinInitialWindow {
		maxWin = MinInitialWindow
	}

	var perStreamCap uint64 = MinInitialWindow
	if curMem < budget/2 {
		perStreamCap = minVal(maxWin, budget/2)
	} else if curMem < budget {
		perStreamCap = minVal(maxWin, maxVal(MinInitialWindow, (budget-curMem)/2))
	}
	if perStreamCap < MinInitialWindow {
		perStreamCap = MinInitialWindow
	}

	// Immediate memory clamp when concurrent load surges (rxReceiveLimit remains monotonic).
	if st.rxTargetWindow > perStreamCap {
		st.rxTargetWindow = perStreamCap
	}

	// RTT-clocked receiver-side BDP auto-tuning (§7.3):
	// NEVER feed outbound tcpi_delivery_rate into RX rxTargetWindow,
	// because on receive-heavy streams the receiver's TX socket is app_limited.
	srtt := DefaultSRTT
	tRef := st.lastRxTunnel
	if tRef == nil || !tRef.IsActive() {
		tRef = st.txTunnel
	}
	if tRef != nil {
		snap := tRef.TelemetrySnapshot(now)
		if snap.SRTT > 0 {
			srtt = snap.SRTT
		}
	}
	effSRTT := srtt
	if effSRTT < 2*time.Millisecond {
		effSRTT = 2 * time.Millisecond
	}

	if st.drsStartTime.IsZero() {
		// First delivery records baseline without unconditional doubling.
		st.drsStartTime = now
		st.drsStartOffset = st.deliveredOffset
	} else if dt := now.Sub(st.drsStartTime); dt >= maxVal(effSRTT, 10*time.Millisecond) {
		var delta uint64
		if st.deliveredOffset > st.drsStartOffset {
			delta = st.deliveredOffset - st.drsStartOffset
		}
		st.drsStartTime = now
		st.drsStartOffset = st.deliveredOffset

		rxRateBps := float64(delta) / dt.Seconds()
		if delta >= 16*1024 {
			if st.session != nil {
				st.session.recordSessionRxRate(rxRateBps, now)
			}
			if tRef != nil {
				tRef.RecordRxRateSample(rxRateBps, now)
			}
		}

		// 3.0 * BDP eliminates stop-and-wait deadlocks and absorbs SACK reordering + WINDOW_UPDATE RTT.
		bdpTarget := uint64(3.0 * rxRateBps * effSRTT.Seconds())
		if curMem < budget && bdpTarget > st.rxTargetWindow && st.rxBuf.Len() <= int(st.rxTargetWindow/2) {
			nextWin := minVal(st.rxTargetWindow*2, bdpTarget)
			if nextWin > perStreamCap {
				nextWin = perStreamCap
			}
			if nextWin > st.rxTargetWindow {
				st.rxTargetWindow = nextWin
			}
		} else if bdpTarget < st.rxTargetWindow/2 {
			decayed := (3*st.rxTargetWindow + bdpTarget) / 4
			if decayed < MinInitialWindow {
				decayed = MinInitialWindow
			}
			if decayed > perStreamCap {
				decayed = perStreamCap
			}
			st.rxTargetWindow = decayed
		}
	}

	// Determine whether to emit WINDOW_UPDATE (which carries delivered_offset atomically).
	sentControl := false
	if curMem < budget {
		desiredLimit := st.deliveredOffset + st.rxTargetWindow
		if desiredLimit > st.rxReceiveLimit {
			gain := desiredLimit - st.rxReceiveLimit
			rem := uint64(0)
			if st.rxReceiveLimit > st.deliveredOffset {
				rem = st.rxReceiveLimit - st.deliveredOffset
			}
			urgent := rem < st.rxTargetWindow/4
			thresh := minVal(uint64(128*1024), maxVal(uint64(32*1024), st.rxTargetWindow/8))
			if gain >= thresh || rem <= (st.rxTargetWindow*3)/4 {
				st.rxReceiveLimit = desiredLimit
				st.lastAckedDelivered = st.deliveredOffset
				st.lastAckSentAt = now
				qf := &QueuedFrame{
					Frame: &Frame{
						Type:     FrameWindowUpdate,
						StreamID: st.ID,
						Offset:   st.rxReceiveLimit,
						Body:     WindowUpdate{DeliveredOffset: st.deliveredOffset}.Encode(),
					},
					Priority: 1,
					StreamID: st.ID,
				}
				if urgent {
					// Urgent WINDOW_UPDATE (<25% remaining): route on lowest-retransmit active tunnel.
					st.enqueueUrgentControlLocked(qf)
				} else {
					st.enqueueAckTunnelLocked(qf)
				}
				sentControl = true
			}
		}
	}

	// Regular ACK: every 64 KiB delivered, or idle drain, or forced (10ms tick / migration) (§7.4).
	if !sentControl && st.deliveredOffset > st.lastAckedDelivered {
		delta := st.deliveredOffset - st.lastAckedDelivered
		idleDrain := st.rxBuf.Len() == 0
		if forceImmediateAck || delta >= 64*1024 || idleDrain || now.Sub(st.lastAckSentAt) >= 10*time.Millisecond {
			st.lastAckedDelivered = st.deliveredOffset
			st.lastAckSentAt = now
			st.enqueueAckTunnelLocked(&QueuedFrame{
				Frame: &Frame{
					Type:     FrameAck,
					StreamID: st.ID,
					Offset:   st.deliveredOffset,
					Body:     Ack{Flags: 0}.Encode(),
				},
				Priority: 1,
				StreamID: st.ID,
			})
		}
	}
	return false
}

// sendFinAckLocked sends ACK(final_size, FIN_ACK) after delivering remote FIN.
// Caller MUST hold st.mu. Returns true if stream is now fully closed.
func (st *Stream) sendFinAckLocked() bool {
	if st.state == StreamOpenActive {
		st.setStateLocked(StreamHalfClosedRemote)
	}
	st.lastAckedDelivered = st.remoteFinOffset
	st.lastAckSentAt = time.Now()
	st.enqueueAckTunnelLocked(&QueuedFrame{
		Frame: &Frame{
			Type:     FrameAck,
			StreamID: st.ID,
			Offset:   st.remoteFinOffset,
			Body:     Ack{Flags: AckFlagFin}.Encode(),
		},
		Priority: 1,
		StreamID: st.ID,
	})
	return st.checkBothClosedLocked()
}

func (st *Stream) checkBothClosedLocked() bool {
	if st.closed {
		return false
	}
	if st.localFinSent && st.localFinAcked && st.remoteFinRecvd && st.remoteFinDelivered {
		st.markClosedLocked(CloseEntry{
			StreamID:    st.ID,
			Kind:        CloseKindFIN,
			RxFinalSize: st.remoteFinOffset,
			ClosedAt:    time.Now(),
		}, nil, ErrNoError)
		return true
	}
	return false
}

func (st *Stream) finalizeNormalClose() {
	st.mu.Lock()
	finalSize := st.remoteFinOffset
	st.mu.Unlock()
	st.session.FinalizeClosedStream(st.ID, CloseEntry{
		StreamID:    st.ID,
		Kind:        CloseKindFIN,
		RxFinalSize: finalSize,
		ClosedAt:    time.Now(),
	})
}

// enqueueAckTunnelLocked prefers the most recent tunnel carrying inbound DATA (§6.2).
// Caller MUST hold st.mu.
func (st *Stream) enqueueAckTunnelLocked(qf *QueuedFrame) {
	if st.lastRxTunnel != nil && st.lastRxTunnel.IsActive() {
		if st.lastRxTunnel.Enqueue(qf) {
			return
		}
	}
	if st.txTunnel != nil && st.txTunnel.IsActive() {
		if st.txTunnel.Enqueue(qf) {
			return
		}
	}
	go st.session.SendControlFrameOnAnyActive(qf)
}

// enqueueUrgentControlLocked sends urgent WINDOW_UPDATE (<25% remaining), only rerouting
// during InRTO or consecMiss > 0 to avoid goroutine churn during normal SACK recovery.
// Caller MUST hold st.mu.
func (st *Stream) enqueueUrgentControlLocked(qf *QueuedFrame) {
	preferred := st.lastRxTunnel
	if preferred == nil || !preferred.IsActive() {
		preferred = st.txTunnel
	}
	if preferred != nil && preferred.IsActive() {
		snap := preferred.TelemetrySnapshot(time.Now())
		if !snap.InRTO && snap.ConsecPingMiss == 0 {
			if preferred.Enqueue(qf) {
				return
			}
		}
	}
	go st.session.SendControlFrameOnBestActive(qf, preferred)
}

func (st *Stream) markClosedLocked(entry CloseEntry, err error, code ErrorCode) {
	if st.closed {
		return
	}
	st.closed = true
	st.setStateLocked(StreamClosed)
	st.resetErr = err
	st.resetCode = code
	rxRem := st.rxBuf.Len()
	if rxRem > 0 {
		st.session.totalRxBufBytes.Add(-int64(rxRem))
	}
	txRem := st.sendBuf.Len()
	st.rxBuf.Reset()
	st.sendBuf.Reset()
	if txRem > 0 {
		st.session.releaseTxBufBytes(int64(txRem))
	}
	st.session.wakeTxWriters()
	close(st.closeCh)
}

// hasUnackedOutboundLocked reports whether this stream has unacknowledged outbound state on its txTunnel.
func (st *Stream) hasUnackedOutboundLocked() bool {
	if st.closed {
		return false
	}
	if !st.isServer && st.state == StreamOpenSent {
		return true
	}
	if st.sentHighWater > st.peerAckOffset {
		return true
	}
	if st.localFinSent && !st.localFinAcked {
		return true
	}
	return false
}

// migrateToTunnelLocked executes §8.3 steps 2-4 serially onto newTunnel (T_old is already DEAD & frozen).
// Caller MUST hold st.mu.
func (st *Stream) migrateToTunnelLocked(newTunnel *Tunnel) {
	if st.closed {
		return
	}
	st.setTxTunnelLocked(newTunnel)
	if newTunnel == nil || !newTunnel.IsActive() {
		return
	}

	// Step 2: Re-establish control state (§8.3).
	var openQF *QueuedFrame
	if !st.isServer && st.state == StreamOpenSent {
		body, err := st.openReq.Encode()
		if err == nil {
			openQF = &QueuedFrame{
				Frame: &Frame{
					Type:     FrameOpen,
					StreamID: st.ID,
					Body:     body,
				},
				Priority: 1,
				StreamID: st.ID,
			}
		}
	}
	if st.isServer && (st.state == StreamOpenActive || st.state == StreamHalfClosedLocal || st.state == StreamHalfClosedRemote) && !st.peerAckSeen {
		newTunnel.Enqueue(&QueuedFrame{
			Frame:    st.buildOpenOkFrameLocked(),
			Priority: 1,
			StreamID: st.ID,
		})
	}

	// Step 3: Replay unacknowledged bytes from peer_ack_offset via pull (§8.3 Zero-Gap invariant).
	st.nextTxOffset = st.peerAckOffset
	if !st.localFinAcked {
		st.localFinFrameEmitted = false
	}
	writeEnd := st.peerAckOffset + uint64(st.sendBuf.Len())
	limit := minVal(writeEnd, st.peerReceiveLimit)
	pending := int64(0)
	if limit > st.nextTxOffset {
		pending = int64(limit - st.nextTxOffset)
	}

	if openQF != nil {
		if pending > 0 {
			newTunnel.EnqueueOpenAndReady(openQF, st, pending)
		} else {
			newTunnel.Enqueue(openQF)
		}
	} else if pending > 0 {
		newTunnel.NotifyStreamReady(st, pending)
	}

	// Step 4: If all bytes already sent/empty and FIN is still unacked, enqueue FIN now.
	if st.localFinSent && !st.localFinAcked && !st.localFinFrameEmitted && st.nextTxOffset == st.localFinOffset {
		st.localFinFrameEmitted = true
		newTunnel.Enqueue(&QueuedFrame{
			Frame: &Frame{
				Type:     FrameFin,
				StreamID: st.ID,
				Offset:   st.localFinOffset,
			},
			Priority: 1,
			StreamID: st.ID,
		})
	}

	// Also flush any pending ACK immediately on migration (§7.4).
	if st.deliveredOffset > st.lastAckedDelivered {
		st.lastAckTunnelMigrateLocked(newTunnel)
	}
}

func (st *Stream) lastAckTunnelMigrateLocked(t *Tunnel) {
	st.lastAckedDelivered = st.deliveredOffset
	st.lastAckSentAt = time.Now()
	t.Enqueue(&QueuedFrame{
		Frame: &Frame{
			Type:     FrameAck,
			StreamID: st.ID,
			Offset:   st.deliveredOffset,
			Body:     Ack{Flags: 0}.Encode(),
		},
		Priority: 1,
		StreamID: st.ID,
	})
}
