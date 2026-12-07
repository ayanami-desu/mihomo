package ember

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// ServerConfig configures an Ember L2 Server.
//
// Outer encryption, handshake mutual authentication, active-probe resistance
// (fallback/rejection), and owner identity extraction are provided by any L1
// transport satisfying the Ember L1 Capability Contract before HandleTunnel is invoked.
type ServerConfig struct {
	MaxTunnelsPerSession int
	MemoryProfile        MemoryProfile
	MaxStreamWindow      uint64
	SessionSoftBudget    int64
	PreopenSendLimit     int
	DetachedGrace        time.Duration
	MinDetect            time.Duration
	MaxDetect            time.Duration
	InitTimeout          time.Duration
	StallEvict           time.Duration
	NotsentLowat         int
	PaddingRules         *PaddingRuleSet
	OnStream             func(ctx context.Context, user string, remoteAddr net.Addr, st *Stream)
	Logger               *slog.Logger
}

func (c *ServerConfig) normalize() {
	if c.MaxTunnelsPerSession <= 0 {
		c.MaxTunnelsPerSession = MaxServerTunnelsDefault
	}
	profBudget, profMaxWin, profPreopen := ComputeMemoryDefaults(c.MemoryProfile)
	if c.SessionSoftBudget <= 0 {
		c.SessionSoftBudget = profBudget
	}
	if c.MaxStreamWindow == 0 {
		c.MaxStreamWindow = profMaxWin
	}
	if c.MaxStreamWindow > MaxConfigurableWin {
		c.MaxStreamWindow = MaxConfigurableWin
	}
	if c.PreopenSendLimit <= 0 {
		c.PreopenSendLimit = profPreopen
	}
	if c.PreopenSendLimit < PreopenSendLimit {
		c.PreopenSendLimit = PreopenSendLimit
	}
	if c.PreopenSendLimit > MaxPreopenSendLimit {
		c.PreopenSendLimit = MaxPreopenSendLimit
	}
	budgetPreopenCap := int(maxVal(int64(PreopenSendLimit), c.SessionSoftBudget/8))
	if c.PreopenSendLimit > budgetPreopenCap {
		c.PreopenSendLimit = budgetPreopenCap
	}
	if uint64(c.PreopenSendLimit) > c.MaxStreamWindow {
		c.PreopenSendLimit = int(c.MaxStreamWindow)
	}
	if c.DetachedGrace <= 0 {
		c.DetachedGrace = time.Duration(DefaultDetachedGraceMs) * time.Millisecond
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

type attemptKey struct {
	KeyID     [KeyIDSize]byte
	AttemptID [AttemptIDSize]byte
}

type attemptEntry struct {
	SessionID  [SessionIDSize]byte
	Terminated bool
	ExpiresAt  time.Time
}

// Server manages multi-user Ember sessions over L1-authenticated tunnel connections.
type Server struct {
	cfg ServerConfig

	mu          sync.Mutex
	sessions    map[[SessionIDSize]byte]*Session
	sessionUser map[[SessionIDSize]byte]string
	attempts    map[attemptKey]*attemptEntry
	closed      bool

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewServer(cfg ServerConfig) *Server {
	cfg.normalize()
	s := &Server{
		cfg:         cfg,
		sessions:    make(map[[SessionIDSize]byte]*Session),
		sessionUser: make(map[[SessionIDSize]byte]string),
		attempts:    make(map[attemptKey]*attemptEntry),
		stopCh:      make(chan struct{}),
	}
	go s.sweepLoop()
	return s
}

func (s *Server) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.mu.Lock()
	s.closed = true
	toClose := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		toClose = append(toClose, sess)
	}
	s.sessions = make(map[[SessionIDSize]byte]*Session)
	s.sessionUser = make(map[[SessionIDSize]byte]string)
	s.mu.Unlock()
	for _, sess := range toClose {
		sess.CloseWithCode(ErrNoError, "server shutdown", true)
	}
	return nil
}

func (s *Server) sweepLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for k, ent := range s.attempts {
				if now.After(ent.ExpiresAt) {
					delete(s.attempts, k)
				}
			}
			for sid, sess := range s.sessions {
				if sess.State() == SessionClosed {
					delete(s.sessions, sid)
					delete(s.sessionUser, sid)
					ak := attemptKey{KeyID: sess.OwnerKeyID, AttemptID: sess.AttemptID}
					if ent, ok := s.attempts[ak]; ok {
						ent.Terminated = true
					}
				}
			}
			s.mu.Unlock()
		}
	}
}

// DeriveOwnerKeyID maps an L1-verified ownerIdentity to the 8-byte session isolation owner_key_id.
func DeriveOwnerKeyID(ownerIdentity string) [KeyIDSize]byte {
	sum := sha256.Sum256([]byte(ownerIdentity))
	var kid [KeyIDSize]byte
	copy(kid[:], sum[:KeyIDSize])
	return kid
}

// HandleTunnel serves one L1-authenticated connection as an Ember tunnel until closed.
//
// Callers must only invoke HandleTunnel after the L1 outer transport has completed
// mutual authentication and established ownerIdentity in accordance with the Ember
// L1 Capability Contract. ownerIdentity is hashed via DeriveOwnerKeyID for per-user
// session isolation and forwarded to ServerConfig.OnStream.
func (s *Server) HandleTunnel(ctx context.Context, ownerIdentity string, conn net.Conn) error {
	defer conn.Close()
	_ = TuneTCPConn(conn, s.cfg.NotsentLowat)

	ownerKeyID := DeriveOwnerKeyID(ownerIdentity)

	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.InitTimeout))
	frame, err := ReadFrame(conn, DirClientToServer, nil)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return err
	}
	if frame.Type != FrameTunnelInit {
		return fmt.Errorf("ember: expected TUNNEL_INIT, got 0x%02x", uint8(frame.Type))
	}
	ti, err := DecodeTunnelInit(frame.Body)
	if err != nil {
		return err
	}

	var sess *Session
	var rejectCode ErrorCode
	var rejectReason string

	maxTunnels := s.cfg.MaxTunnelsPerSession
	if int(ti.MaxTunnelsHint) > 0 && int(ti.MaxTunnelsHint) < maxTunnels {
		// Allow at least +2 overlap headroom on server for seamless failover/rotation.
		hintCap := int(ti.MaxTunnelsHint) + 2
		if hintCap < maxTunnels {
			maxTunnels = hintCap
		}
	}

	remoteAddr := conn.RemoteAddr()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.sendTunnelReject(conn, ErrSessionClosed, "server closing")
		return errors.New("ember: server closed")
	}

	now := time.Now()
	if ti.Mode == TunnelModeNew {
		ak := attemptKey{KeyID: ownerKeyID, AttemptID: ti.AttemptID}
		if ent, ok := s.attempts[ak]; ok && now.Before(ent.ExpiresAt) {
			if ent.Terminated {
				rejectCode = ErrSessionClosed
				rejectReason = "attempt terminated"
			} else if existing, ok := s.sessions[ent.SessionID]; ok && existing.State() != SessionClosed {
				sess = existing
			} else {
				ent.Terminated = true
				rejectCode = ErrSessionClosed
				rejectReason = "session closed"
			}
		} else {
			var sid [SessionIDSize]byte
			_, _ = rand.Read(sid[:])
			sess = NewSession(sid, ownerKeyID, ti.AttemptID, true, Config{
				MaxTunnels:             maxTunnels,
				MemoryProfile:          s.cfg.MemoryProfile,
				MaxStreamWindow:        s.cfg.MaxStreamWindow,
				SessionSoftBudget:      s.cfg.SessionSoftBudget,
				ServerPreopenSendLimit: s.cfg.PreopenSendLimit,
				DetachedGrace:          s.cfg.DetachedGrace,
				MinDetect:              s.cfg.MinDetect,
				MaxDetect:              s.cfg.MaxDetect,
				InitTimeout:            s.cfg.InitTimeout,
				StallEvictDuration:     s.cfg.StallEvict,
				PaddingRules:           s.cfg.PaddingRules,
				Logger:                 s.cfg.Logger,
				OnOpenStream: func(sess *Session, st *Stream) {
					if s.cfg.OnStream != nil {
						s.cfg.OnStream(ctx, ownerIdentity, remoteAddr, st)
					} else {
						st.Reset(ErrInternalError, "no stream handler")
					}
				},
			})
			s.sessions[sid] = sess
			s.sessionUser[sid] = ownerIdentity
			s.attempts[ak] = &attemptEntry{
				SessionID: sid,
				ExpiresAt: now.Add(30 * time.Second),
			}
		}
	} else {
		existing, ok := s.sessions[ti.SessionID]
		if !ok || existing.State() == SessionClosed || existing.OwnerKeyID != ownerKeyID {
			rejectCode = ErrSessionNotFound
			rejectReason = "session not found"
		} else {
			sess = existing
		}
	}
	s.mu.Unlock()

	if rejectCode != 0 {
		s.sendTunnelReject(conn, rejectCode, rejectReason)
		return fmt.Errorf("ember: tunnel rejected (%s): %s", rejectCode.String(), rejectReason)
	}

	t := NewTunnel(ti.TunnelID, conn, sess, TunnelInitWait)
	if code, err := sess.ReserveServerTunnel(t); err != nil {
		s.sendTunnelReject(conn, code, err.Error())
		return err
	}

	rules := sess.PaddingRules()
	readyBody := (&TunnelReady{
		SessionID:        sess.SessionID(),
		TunnelID:         ti.TunnelID,
		DetachedGraceMs:  uint32(s.cfg.DetachedGrace / time.Millisecond),
		PreopenSendLimit: uint32(s.cfg.PreopenSendLimit),
	}).Encode()
	readyFrame := &Frame{
		Type: FrameTunnelReady,
		Body: readyBody,
	}
	if rules != nil && rules.ConnStop > 0 && rules.ConnRules[0] != nil {
		target := rules.ConnRules[0].Segments[0].PickTarget()
		wire := FrameHeaderSize + len(readyBody)
		if target > wire {
			pad := target - wire
			if maxPad := MaxFrameSize - wire; pad > maxPad {
				pad = maxPad
			}
			readyFrame.PaddingLen = uint16(pad)
		}
	}

	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.InitTimeout))
	wire, err := readyFrame.Encode(nil)
	if err != nil {
		sess.OnTunnelDead(t, false, "encode_ready_error")
		return err
	}
	if _, err := conn.Write(wire); err != nil {
		sess.OnTunnelDead(t, false, "write_ready_error")
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	t.RecordAuthenticatedRx(time.Now())
	if _, _, actErr := sess.ActivateTunnel(t); actErr != nil {
		return actErr
	}

	if rules != nil && ti.PaddingSchemeID != rules.SchemeID {
		t.Enqueue(&QueuedFrame{
			Frame: &Frame{
				Type: FramePaddingScheme,
				Body: rules.Encode(),
			},
			Priority: 1,
		})
	}

	select {
	case <-t.Done():
	case <-ctx.Done():
		sess.OnTunnelDead(t, true, "context_canceled")
	}
	return nil
}

func (s *Server) sendTunnelReject(conn net.Conn, code ErrorCode, reason string) {
	frame := &Frame{
		Type: FrameTunnelReject,
		Body: ErrorBody{Code: code, Reason: reason}.Encode(),
	}
	if wire, err := frame.Encode(nil); err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(wire)
	}
}
