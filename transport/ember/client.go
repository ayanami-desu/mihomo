package ember

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ClientConfig configures an Ember L2 Client.
//
// DialOuter supplies the L1 Outer Authenticated Transport satisfying the Ember
// L1 Capability Contract:
//  1. Confidentiality & ordered integrity (AEAD byte stream; no downgrade, no 0-RTT).
//  2. Handshake mutual authentication & identity binding (peer verified before L2).
//  3. Active-probe resistance (unauthenticated connections rejected/relayed at L1).
//  4. Record-boundary preservation (each L2 Write maps cleanly to encrypted record(s)).
//  5. Optional underlying *net.TCPConn exposure via Unwrap()/NetConn()/Upstream() for
//     cross-OS TCPMetrics and adaptive TCP_NOTSENT_LOWAT (safely degrades to pure
//     user-space liveness when unavailable).
type ClientConfig struct {
	DialOuter         func(ctx context.Context) (net.Conn, error)
	Tunnels           int // >0 pins fixed pool size (min=max); 0 uses elastic MinTunnels..MaxTunnels
	MinTunnels        int // elastic floor (default 2)
	MaxTunnels        int // elastic ceiling (default 8)
	MemoryProfile     MemoryProfile
	MaxStreamWindow   uint64
	SessionSoftBudget int64
	MinDetect         time.Duration
	MaxDetect         time.Duration
	InitTimeout       time.Duration
	DetachedGrace     time.Duration
	StallEvict        time.Duration
	NotsentLowat      int
	PaddingRules      *PaddingRuleSet
	Logger            *slog.Logger
}

func (c *ClientConfig) normalize() {
	if c.Tunnels > 0 {
		c.MinTunnels = c.Tunnels
		c.MaxTunnels = c.Tunnels
	} else {
		if c.MaxTunnels <= 0 {
			c.MaxTunnels = DefaultMaxTunnels
		}
		if c.MinTunnels <= 0 {
			c.MinTunnels = minVal(DefaultMinTunnels, c.MaxTunnels)
		}
		if c.MinTunnels > c.MaxTunnels {
			c.MinTunnels = c.MaxTunnels
		}
	}
	profBudget, profMaxWin, _ := ComputeMemoryDefaults(c.MemoryProfile)
	if c.SessionSoftBudget <= 0 {
		c.SessionSoftBudget = profBudget
	}
	if c.MaxStreamWindow == 0 {
		c.MaxStreamWindow = profMaxWin
	}
	if c.MaxStreamWindow > MaxConfigurableWin {
		c.MaxStreamWindow = MaxConfigurableWin
	}
	if c.MinDetect <= 0 {
		c.MinDetect = DefaultMinDetect
	}
	if c.MaxDetect <= 0 {
		c.MaxDetect = DefaultMaxDetect
	}
	if c.InitTimeout <= 0 {
		c.InitTimeout = DefaultInitTimeout
	}
	if c.DetachedGrace <= 0 {
		c.DetachedGrace = time.Duration(DefaultDetachedGraceMs) * time.Millisecond
	}
	if c.StallEvict <= 0 {
		c.StallEvict = DefaultStallEvictDuration
	}
	if c.NotsentLowat <= 0 {
		c.NotsentLowat = DefaultNotsentLowat
	}
	if c.PaddingRules == nil {
		c.PaddingRules = DefaultPaddingRuleSet()
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
}

// Client manages a persistent multi-tunnel Ember Session over an L1-authenticated outer dialer.
type Client struct {
	cfg ClientConfig

	connectMu    sync.Mutex
	mu           sync.Mutex
	sess         *Session
	dialingCount int
	closed       bool
	replenishCh  chan struct{}
	stopCh       chan struct{}
	stopOnce     sync.Once
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.DialOuter == nil {
		return nil, errors.New("ember: DialOuter is required")
	}
	cfg.normalize()
	c := &Client{
		cfg:         cfg,
		replenishCh: make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}
	go c.replenishLoop()
	return c, nil
}

func (c *Client) Session() *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess
}

// Close terminates the active Session and stops background tunnel replenishment.
func (c *Client) Close() error {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	c.mu.Lock()
	c.closed = true
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if sess != nil {
		sess.CloseWithCode(ErrNoError, "client closed", true)
	}
	return nil
}

// DialStream opens a new multiplexed stream to req, establishing or reusing the persistent Session.
func (c *Client) DialStream(ctx context.Context, req Open) (*Stream, error) {
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	if req.InitialReceiveLimit == 0 {
		req.InitialReceiveLimit = sess.ChooseInitialStreamWindow()
	}
	st, err := sess.OpenStream(req, nil, false)
	if err != nil && (errors.Is(err, ErrClosedSession) || errors.Is(err, ErrSessionDetached)) {
		sess, err = c.ensureSession(ctx)
		if err != nil {
			return nil, err
		}
		if req.InitialReceiveLimit == 0 {
			req.InitialReceiveLimit = sess.ChooseInitialStreamWindow()
		}
		st, err = sess.OpenStream(req, nil, false)
	}
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (c *Client) ensureSession(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosedSession
	}
	if c.sess != nil && c.sess.State() == SessionActive && c.sess.ActiveTunnelCount() > 0 {
		s := c.sess
		c.mu.Unlock()
		return s, nil
	}
	c.mu.Unlock()

	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosedSession
	}
	if c.sess != nil && c.sess.State() == SessionActive && c.sess.ActiveTunnelCount() > 0 {
		s := c.sess
		c.mu.Unlock()
		return s, nil
	}
	if c.sess != nil && c.sess.State() == SessionDetached {
		s := c.sess
		c.mu.Unlock()
		var zero [SessionIDSize]byte
		if s.SessionID() != zero {
			if err := c.bindOneTunnel(ctx, s); err == nil {
				c.triggerReplenish()
				return s, nil
			}
		}
		if s.State() == SessionActive && s.ActiveTunnelCount() > 0 {
			return s, nil
		}
	} else {
		c.mu.Unlock()
	}

	var attemptID [AttemptIDSize]byte
	_, _ = rand.Read(attemptID[:])

	var zeroID [SessionIDSize]byte
	var zeroKID [KeyIDSize]byte
	sess := NewSession(zeroID, zeroKID, attemptID, false, Config{
		MinTunnels:         c.cfg.MinTunnels,
		MaxTunnels:         c.cfg.MaxTunnels,
		MemoryProfile:      c.cfg.MemoryProfile,
		MaxStreamWindow:    c.cfg.MaxStreamWindow,
		SessionSoftBudget:  c.cfg.SessionSoftBudget,
		MinDetect:          c.cfg.MinDetect,
		MaxDetect:          c.cfg.MaxDetect,
		InitTimeout:        c.cfg.InitTimeout,
		DetachedGrace:      c.cfg.DetachedGrace,
		StallEvictDuration: c.cfg.StallEvict,
		PaddingRules:       c.cfg.PaddingRules,
		Logger:             c.cfg.Logger,
		OnTunnelPoolLow: func(*Session) {
			c.triggerReplenish()
		},
		OnSessionDetached: func(*Session) {
			c.triggerReplenish()
		},
	})

	dialTimeout := maxVal(5*time.Second, c.cfg.InitTimeout)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), dialTimeout)
	go func() {
		select {
		case <-c.stopCh:
			dialCancel()
		case <-dialCtx.Done():
		}
	}()

	m := c.cfg.MinTunnels
	c.mu.Lock()
	c.dialingCount += m
	c.mu.Unlock()

	decDialing := func() {
		c.mu.Lock()
		c.dialingCount--
		c.mu.Unlock()
	}

	type dialRes struct {
		err error
	}
	resCh := make(chan dialRes, m)
	var pendingNew atomic.Int32
	pendingNew.Store(int32(m))
	var handshakeDone atomic.Bool
	var wg sync.WaitGroup

	for i := 0; i < m; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var once sync.Once
			releaseDial := func() {
				once.Do(decDialing)
			}
			defer releaseDial()
			err := c.dialNewTunnelDeferred(dialCtx, sess, attemptID, &pendingNew, &handshakeDone, releaseDial)
			resCh <- dialRes{err: err}
		}()
	}

	var firstErr error
	for i := 0; i < m; i++ {
		select {
		case r := <-resCh:
			if r.err == nil {
				c.mu.Lock()
				if c.closed {
					c.mu.Unlock()
					dialCancel()
					sess.CloseWithCode(ErrNoError, "client closed", false)
					return nil, ErrClosedSession
				}
				c.sess = sess
				c.mu.Unlock()
				go func() {
					wg.Wait()
					dialCancel()
					c.triggerReplenish()
				}()
				return sess, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		case <-ctx.Done():
			dialCancel()
			sess.CloseWithCode(ErrCancelled, "connect canceled", false)
			return nil, ctx.Err()
		}
	}
	dialCancel()
	sess.CloseWithCode(ErrInternalError, "all NEW tunnels failed", false)
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, errors.New("ember: failed to establish session")
}

func (c *Client) dialNewTunnelDeferred(
	ctx context.Context,
	sess *Session,
	attemptID [AttemptIDSize]byte,
	pendingNew *atomic.Int32,
	handshakeDone *atomic.Bool,
	releaseDial func(),
) error {
	tid := sess.AllocTunnelID()
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.InitTimeout)
	defer cancel()

	conn, err := c.cfg.DialOuter(dialCtx)
	if err != nil {
		rem := pendingNew.Add(-1)
		if rem == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, "all NEW tunnels failed", false)
		}
		return err
	}
	_ = TuneTCPConn(conn, c.cfg.NotsentLowat)

	t := NewTunnel(tid, conn, sess, TunnelInitWait)
	if err := sess.RegisterInitWaitTunnel(t); err != nil {
		_ = conn.Close()
		rem := pendingNew.Add(-1)
		if rem == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, err.Error(), false)
		}
		return err
	}

	rules := sess.PaddingRules()
	initBody := (&TunnelInit{
		Mode:            TunnelModeNew,
		TunnelID:        tid,
		AttemptID:       attemptID,
		PaddingSchemeID: rules.SchemeID,
		MaxTunnelsHint:  uint16(c.cfg.MaxTunnels),
	}).Encode()
	initFrame := &Frame{
		Type: FrameTunnelInit,
		Body: initBody,
	}
	if rules != nil && rules.ConnStop > 0 && rules.ConnRules[0] != nil {
		target := rules.ConnRules[0].Segments[0].PickTarget()
		wire := FrameHeaderSize + len(initBody)
		if target > wire {
			pad := target - wire
			if maxPad := MaxFrameSize - wire; pad > maxPad {
				pad = maxPad
			}
			initFrame.PaddingLen = uint16(pad)
		}
	}

	_ = conn.SetWriteDeadline(time.Now().Add(c.cfg.InitTimeout))
	wire, err := initFrame.Encode(nil)
	if err != nil {
		rem := pendingNew.Add(-1)
		sess.OnTunnelDead(t, false, "encode_init_frame_error")
		if rem == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, err.Error(), false)
		}
		return err
	}
	initSentAt := time.Now()
	if _, err := conn.Write(wire); err != nil {
		rem := pendingNew.Add(-1)
		sess.OnTunnelDead(t, false, "write_init_error")
		if rem == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, err.Error(), false)
		}
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	if _, _, actErr := sess.ActivateTunnelDeferredRead(t); actErr != nil {
		rem := pendingNew.Add(-1)
		sess.OnTunnelDead(t, false, "activate_deferred_failed")
		if rem == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, actErr.Error(), false)
		}
		return actErr
	}
	releaseDial()
	go c.finishNewHandshakeRead(sess, t, conn, tid, initSentAt, pendingNew, handshakeDone)
	return nil
}

func (c *Client) finishNewHandshakeRead(
	sess *Session,
	t *Tunnel,
	conn net.Conn,
	tid uint64,
	initSentAt time.Time,
	pendingNew *atomic.Int32,
	handshakeDone *atomic.Bool,
) {
	_ = conn.SetReadDeadline(time.Now().Add(c.cfg.InitTimeout))
	resp, err := ReadFrame(conn, DirServerToClient, nil)
	_ = conn.SetReadDeadline(time.Time{})
	handshakeRTT := time.Since(initSentAt)

	if t.State() == TunnelDead {
		if pendingNew.Add(-1) == 0 && !handshakeDone.Load() {
			sess.CloseWithCode(ErrProtocolError, "all NEW tunnels closed before TUNNEL_READY", false)
		}
		return
	}

	failAndMaybeClose := func(notifyPeer bool, reason string, forceClose bool, code ErrorCode, closeReason string) {
		rem := pendingNew.Add(-1)
		sess.OnTunnelDead(t, notifyPeer, reason)
		if forceClose || (rem == 0 && !handshakeDone.Load()) {
			sess.CloseWithCode(code, closeReason, false)
		}
	}

	if err != nil {
		failAndMaybeClose(handshakeDone.Load(), "read_ready_error", false, ErrProtocolError, err.Error())
		return
	}

	switch resp.Type {
	case FrameTunnelReady:
		ready, err := DecodeTunnelReady(resp.Body)
		if err != nil {
			failAndMaybeClose(handshakeDone.Load(), "decode_ready_error", false, ErrProtocolError, err.Error())
			return
		}
		if ready.TunnelID != tid {
			failAndMaybeClose(handshakeDone.Load(), "tunnel_id_mismatch", false, ErrProtocolError, fmt.Sprintf("TUNNEL_READY tunnel_id %d != %d", ready.TunnelID, tid))
			return
		}
		if ready.DetachedGraceMs >= 5000 {
			sess.SetDetachedGrace(time.Duration(ready.DetachedGraceMs) * time.Millisecond)
		}
		sess.SetPeerPreopenSendLimit(ready.EffectivePreopenLimit())
		if err := sess.AssignSessionID(ready.SessionID); err != nil {
			failAndMaybeClose(false, "session_id_conflict", false, ErrProtocolError, err.Error())
			return
		}
		handshakeDone.Store(true)
		pendingNew.Add(-1)
		t.SeedInitialRTT(handshakeRTT)
		t.RecordAuthenticatedRx(time.Now())
		c.triggerReplenish()
		t.StartReadLoop()

	case FrameTunnelReject:
		eb, _ := DecodeErrorBody(resp.Body)
		forceClose := eb.Code == ErrSessionClosed || eb.Code == ErrResourceLimit
		failAndMaybeClose(false, "tunnel_rejected", forceClose, eb.Code, eb.Reason)

	default:
		failAndMaybeClose(handshakeDone.Load(), "unexpected_first_frame", false, ErrProtocolError, fmt.Sprintf("unexpected first response frame 0x%02x", uint8(resp.Type)))
	}
}

func (c *Client) bindOneTunnel(ctx context.Context, sess *Session) error {
	sessID := sess.SessionID()
	var zero [SessionIDSize]byte
	if sessID == zero {
		return errors.New("ember: session_id not yet assigned")
	}
	tid := sess.AllocTunnelID()
	return c.dialAndHandshakeTunnel(ctx, sess, tid, TunnelModeBind, [AttemptIDSize]byte{}, sessID)
}

func (c *Client) dialAndHandshakeTunnel(
	ctx context.Context,
	sess *Session,
	tid uint64,
	mode uint8,
	attemptID [AttemptIDSize]byte,
	sessionID [SessionIDSize]byte,
) error {
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.InitTimeout)
	defer cancel()

	conn, err := c.cfg.DialOuter(dialCtx)
	if err != nil {
		return err
	}
	_ = TuneTCPConn(conn, c.cfg.NotsentLowat)

	t := NewTunnel(tid, conn, sess, TunnelInitWait)
	if err := sess.RegisterInitWaitTunnel(t); err != nil {
		_ = conn.Close()
		return err
	}

	rules := sess.PaddingRules()
	initBody := (&TunnelInit{
		Mode:            mode,
		TunnelID:        tid,
		AttemptID:       attemptID,
		SessionID:       sessionID,
		PaddingSchemeID: rules.SchemeID,
		MaxTunnelsHint:  uint16(c.cfg.MaxTunnels),
	}).Encode()
	initFrame := &Frame{
		Type: FrameTunnelInit,
		Body: initBody,
	}
	if rules != nil && rules.ConnStop > 0 && rules.ConnRules[0] != nil {
		target := rules.ConnRules[0].Segments[0].PickTarget()
		wire := FrameHeaderSize + len(initBody)
		if target > wire {
			pad := target - wire
			if maxPad := MaxFrameSize - wire; pad > maxPad {
				pad = maxPad
			}
			initFrame.PaddingLen = uint16(pad)
		}
	}

	_ = conn.SetWriteDeadline(time.Now().Add(c.cfg.InitTimeout))
	wire, err := initFrame.Encode(nil)
	if err != nil {
		sess.OnTunnelDead(t, true, "encode_init_frame_error")
		return err
	}
	initSentAt := time.Now()
	if _, err := conn.Write(wire); err != nil {
		sess.OnTunnelDead(t, true, "write_init_error")
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	_ = conn.SetReadDeadline(time.Now().Add(c.cfg.InitTimeout))
	resp, err := ReadFrame(conn, DirServerToClient, nil)
	_ = conn.SetReadDeadline(time.Time{})
	handshakeRTT := time.Since(initSentAt)
	if err != nil {
		sess.OnTunnelDead(t, true, "read_ready_error")
		return err
	}

	switch resp.Type {
	case FrameTunnelReady:
		ready, err := DecodeTunnelReady(resp.Body)
		if err != nil {
			sess.OnTunnelDead(t, true, "decode_ready_error")
			return err
		}
		if ready.TunnelID != tid {
			sess.OnTunnelDead(t, true, "tunnel_id_mismatch")
			return fmt.Errorf("ember: TUNNEL_READY tunnel_id %d != %d", ready.TunnelID, tid)
		}
		if mode == TunnelModeNew {
			if err := sess.AssignSessionID(ready.SessionID); err != nil {
				sess.OnTunnelDead(t, true, "session_id_conflict")
				return err
			}
		} else if ready.SessionID != sessionID {
			sess.OnTunnelDead(t, true, "session_id_mismatch")
			return errors.New("ember: TUNNEL_READY session_id mismatch on BIND")
		}
		if ready.DetachedGraceMs >= 5000 {
			sess.SetDetachedGrace(time.Duration(ready.DetachedGraceMs) * time.Millisecond)
		}
		sess.SetPeerPreopenSendLimit(ready.EffectivePreopenLimit())
		t.SeedInitialRTT(handshakeRTT)
		t.RecordAuthenticatedRx(time.Now())
		if _, _, actErr := sess.ActivateTunnel(t); actErr != nil {
			return actErr
		}
		return nil

	case FrameTunnelReject:
		eb, _ := DecodeErrorBody(resp.Body)
		sess.OnTunnelDead(t, false, "tunnel_rejected")
		if (eb.Code == ErrSessionNotFound || eb.Code == ErrSessionClosed) && sess.ActiveTunnelCount() == 0 {
			sess.CloseWithCode(eb.Code, eb.Reason, false)
		}
		return fmt.Errorf("ember: tunnel rejected (%s): %s", eb.Code.String(), eb.Reason)

	default:
		sess.OnTunnelDead(t, true, "unexpected_first_frame")
		return fmt.Errorf("ember: unexpected first response frame 0x%02x", uint8(resp.Type))
	}
}

func (c *Client) triggerReplenish() {
	select {
	case c.replenishCh <- struct{}{}:
	default:
	}
}

func (c *Client) replenishLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	backoff := 200 * time.Millisecond

	for {
		select {
		case <-c.stopCh:
			return
		case <-c.replenishCh:
		case <-ticker.C:
		}

		c.mu.Lock()
		sess := c.sess
		dialing := c.dialingCount
		closed := c.closed
		c.mu.Unlock()
		if closed || sess == nil {
			continue
		}
		if sess.State() == SessionClosed {
			continue
		}

		var zero [SessionIDSize]byte
		if sess.SessionID() == zero {
			backoff = 200 * time.Millisecond
			continue
		}

		need := sess.DesiredTunnels() - (sess.ActiveTunnelCount() + dialing)
		if need <= 0 {
			backoff = 200 * time.Millisecond
			continue
		}

		c.mu.Lock()
		c.dialingCount++
		c.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), c.cfg.InitTimeout)
		err := c.bindOneTunnel(ctx, sess)
		cancel()

		c.mu.Lock()
		c.dialingCount--
		c.mu.Unlock()
		if err != nil {
			select {
			case <-time.After(backoff):
			case <-c.stopCh:
				return
			}
			backoff = minVal(backoff*2, 5*time.Second)
		} else {
			backoff = 200 * time.Millisecond
			if sess.ActiveTunnelCount() < sess.DesiredTunnels() {
				c.triggerReplenish()
			}
		}
	}
}
