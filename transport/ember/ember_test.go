package ember

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// upstreamWrapper mimics Mihomo's common/net Upstream() wrapping chain.
type upstreamWrapper struct {
	net.Conn
}

func (u *upstreamWrapper) Upstream() any {
	return u.Conn
}

func TestEmberTunnelReadyAndUOTOpenValidation(t *testing.T) {
	var sid [SessionIDSize]byte
	sid[0] = 0x42
	tr := TunnelReady{
		SessionID:        sid,
		TunnelID:         7,
		DetachedGraceMs:  30000,
		PreopenSendLimit: 512 * 1024,
	}
	raw := tr.Encode()
	if len(raw) != 32 {
		t.Fatalf("Ember TunnelReady encoded len = %d, want 32", len(raw))
	}
	got, err := DecodeTunnelReady(raw)
	if err != nil {
		t.Fatalf("DecodeTunnelReady: %v", err)
	}
	if got != tr || got.EffectivePreopenLimit() != 512*1024 {
		t.Fatalf("decoded mismatch: got=%+v want=%+v", got, tr)
	}

	// Standard UoT v2 magic destination with Port == 0 must validate; normal Port == 0 must fail.
	uotOpen := OpenFromHostPort("sp.v2.udp-over-tcp.arpa", 0)
	uotOpen.InitialReceiveLimit = MinInitialWindow
	if err := uotOpen.Validate(); err != nil {
		t.Fatalf("UoT v2 Open.Validate failed: %v", err)
	}
	badOpen := OpenFromHostPort("example.com", 0)
	badOpen.InitialReceiveLimit = MinInitialWindow
	if err := badOpen.Validate(); err == nil {
		t.Fatalf("expected normal Port==0 Open.Validate to fail")
	}
}

func TestUpstreamUnwrapTCPMetrics(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [4]byte
		_, _ = io.ReadFull(c, buf[:])
		_, _ = c.Write(buf[:])
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()

	wrapped := &upstreamWrapper{Conn: &upstreamWrapper{Conn: raw}}
	if _, err := wrapped.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(wrapped, reply[:]); err != nil {
		t.Fatalf("read: %v", err)
	}
	if tc := unwrapTCPConn(wrapped); tc == nil {
		t.Fatalf("unwrapTCPConn failed to pierce Mihomo Upstream() chain")
	}
	if runtime.GOOS == "linux" {
		m := ReadTCPMetrics(wrapped)
		if !m.Supported || m.BytesAcked == 0 || m.BytesReceived == 0 || m.SendCwndBytes == 0 {
			t.Fatalf("ReadTCPMetrics over Upstream() wrapper failed: %+v", m)
		}
	}
	if MinNotsentLowat != 16*1024 || DefaultNotsentLowat != 256*1024 || MaxNotsentLowat != 1024*1024 {
		t.Fatalf("unexpected LOWAT bounds: min=%d def=%d max=%d", MinNotsentLowat, DefaultNotsentLowat, MaxNotsentLowat)
	}
	<-done
}

func TestClientServerMultiStreamDeadlinesAndFailover(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := NewServer(ServerConfig{Logger: slog.Default(),
		MaxTunnelsPerSession: 16,
		OnStream: func(ctx context.Context, user string, remoteAddr net.Addr, st *Stream) {
			defer st.Close()
			if user != "alice" {
				st.Reset(ErrCancelled, "bad user")
				return
			}
			if err := st.ServerAcceptDial(); err != nil {
				return
			}
			// Echo server over stream
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
	})
	defer srv.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = srv.HandleTunnel(context.Background(), "alice", conn)
			}(c)
		}
	}()

	cli, err := NewClient(ClientConfig{Logger: slog.Default(),
		DialOuter: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
		MinTunnels: 2,
		MaxTunnels: 8,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// 1. Concurrent multi-stream echo + elastic pool scale-up check.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := cli.DialStream(context.Background(), OpenFromHostPort("example.com", 443))
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			payload := bytes.Repeat([]byte{byte('a' + idx)}, 64*1024)
			go func() {
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stream failed: %v", err)
	}

	// 2. Verify net.Conn ReadDeadline returns os.ErrDeadlineExceeded cleanly.
	st, err := cli.DialStream(context.Background(), OpenFromHostPort("example.com", 80))
	if err != nil {
		t.Fatalf("DialStream deadline test: %v", err)
	}
	defer st.Close()
	_ = st.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	var b [16]byte
	if _, err := st.Read(b[:]); !os.IsTimeout(err) {
		t.Fatalf("expected timeout error from SetReadDeadline, got %v", err)
	}
	_ = st.SetReadDeadline(time.Time{})

	// 3. Kill 1 active tunnel mid-stream and verify seamless cross-tunnel failover.
	sess := cli.Session()
	if sess == nil || sess.ActiveTunnelCount() < 2 {
		t.Fatalf("expected >= 2 active tunnels")
	}
	msg1 := []byte("before-failover-payload")
	if _, err := st.Write(msg1); err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(st, got1); err != nil {
		t.Fatalf("read msg1: %v", err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("msg1 mismatch")
	}

	// Force-close the stream's active tunnel mid-flight.
	tid := st.TxTunnelID()
	sess.mu.Lock()
	deadT := sess.tunnels[tid]
	sess.mu.Unlock()
	if deadT != nil && deadT.Conn != nil {
		_ = deadT.Conn.Close()
	}

	msg2 := []byte("after-failover-seamless-continuation")
	if _, err := st.Write(msg2); err != nil {
		t.Fatalf("write msg2 after failover: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st, got2); err != nil {
		t.Fatalf("read msg2 after failover: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("msg2 mismatch after failover")
	}
}

type testPipeAddr string

func (d testPipeAddr) Network() string { return "pipe" }
func (d testPipeAddr) String() string  { return string(d) }

type testBufferedPipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newTestBufferedPipe() (net.Conn, net.Conn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &testBufferedPipeConn{r: r1, w: w2}, &testBufferedPipeConn{r: r2, w: w1}
}

func (c *testBufferedPipeConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *testBufferedPipeConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *testBufferedPipeConn) Close() error                       { _ = c.w.Close(); return c.r.Close() }
func (c *testBufferedPipeConn) LocalAddr() net.Addr                { return testPipeAddr("local") }
func (c *testBufferedPipeConn) RemoteAddr() net.Addr               { return testPipeAddr("remote") }
func (c *testBufferedPipeConn) SetDeadline(t time.Time) error      { return nil }
func (c *testBufferedPipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *testBufferedPipeConn) SetWriteDeadline(t time.Time) error { return nil }

func newTestActiveSessionAndTunnel(t *testing.T, isServer bool, minTunnels, maxTunnels int) (*Session, *Tunnel) {
	t.Helper()
	var sid [SessionIDSize]byte
	sid[0] = 0xa1
	var kid [KeyIDSize]byte
	var aid [AttemptIDSize]byte

	sess := NewSession(sid, kid, aid, isServer, Config{
		MinTunnels:        minTunnels,
		MaxTunnels:        maxTunnels,
		SessionSoftBudget: 64 * 1024 * 1024,
		MaxStreamWindow:   16 * 1024 * 1024,
	})
	t.Cleanup(func() {
		sess.CloseWithCode(ErrNoError, "done", false)
	})
	c, s := newTestBufferedPipe()
	go func() { _, _ = io.Copy(io.Discard, c) }()
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	tun := NewTunnel(1, s, sess, TunnelInitWait)
	sess.ActivateTunnel(tun)
	return sess, tun
}

func TestRolling5sWindowLinuxRisingEdgeAndWindowsDeltaRTO(t *testing.T) {
	_, tun := newTestActiveSessionAndTunnel(t, false, 1, 4)

	// 1. Linux RTO rising-edge counting: baseline -> InRTO -> ConsecRTO=2 -> clear -> 10s rotate.
	t0 := time.Now()
	tun.applyMetrics(t0, false, TCPMetrics{
		Supported:     true,
		BytesAcked:    100 * 1024,
		BytesRetrans:  2 * 1024,
		SendCwndBytes: 128 * 1024,
		SRTT:          50 * time.Millisecond,
	})
	tun.applyMetrics(t0.Add(250*time.Millisecond), false, TCPMetrics{
		Supported:     true,
		BytesAcked:    100 * 1024,
		BytesRetrans:  4 * 1024,
		SendCwndBytes: 64 * 1024,
		SRTT:          50 * time.Millisecond,
		ConsecRTO:     1,
		InRTO:         true,
	})
	snap := tun.TelemetrySnapshot(t0.Add(250 * time.Millisecond))
	if snap.WinRTOs != 1 || !snap.InRTO {
		t.Fatalf("after 1st Linux RTO edge: WinRTOs=%d InRTO=%v, want 1/true", snap.WinRTOs, snap.InRTO)
	}

	// Steady InRTO (ConsecRTO unchanged) must NOT double-count.
	tun.applyMetrics(t0.Add(500*time.Millisecond), false, TCPMetrics{
		Supported:  true,
		BytesAcked: 100 * 1024,
		ConsecRTO:  1,
		InRTO:      true,
	})
	snap = tun.TelemetrySnapshot(t0.Add(500 * time.Millisecond))
	if snap.WinRTOs != 1 {
		t.Fatalf("steady InRTO double-counted: WinRTOs=%d, want 1", snap.WinRTOs)
	}

	// ConsecRTO increments 1 -> 2: counts 2nd RTO edge.
	tun.applyMetrics(t0.Add(750*time.Millisecond), false, TCPMetrics{
		Supported:  true,
		BytesAcked: 100 * 1024,
		ConsecRTO:  2,
		InRTO:      true,
	})
	snap = tun.TelemetrySnapshot(t0.Add(750 * time.Millisecond))
	if snap.WinRTOs != 2 {
		t.Fatalf("after ConsecRTO 1->2: WinRTOs=%d, want 2", snap.WinRTOs)
	}

	// Recovery clears InRTO, while InFastRecovery must NOT mark InRTO or add RTOs.
	tun.applyMetrics(t0.Add(time.Second), false, TCPMetrics{
		Supported:      true,
		BytesAcked:     150 * 1024,
		InFastRecovery: true,
	})
	snap = tun.TelemetrySnapshot(t0.Add(time.Second))
	if snap.InRTO || snap.WinRTOs != 2 {
		t.Fatalf("during InFastRecovery: InRTO=%v WinRTOs=%d, want false/2", snap.InRTO, snap.WinRTOs)
	}

	// Rotate 5s -> moves to prev bucket; rotate +10s -> clears completely.
	tun.applyMetrics(t0.Add(6*time.Second), false, TCPMetrics{
		Supported:  true,
		BytesAcked: 200 * 1024,
	})
	snap = tun.TelemetrySnapshot(t0.Add(6 * time.Second))
	if snap.WinRTOs != 2 || snap.WinAckedBytes != 100*1024 {
		t.Fatalf("at +6s (prev+cur): WinRTOs=%d WinAcked=%d, want 2/%d", snap.WinRTOs, snap.WinAckedBytes, 100*1024)
	}
	tun.applyMetrics(t0.Add(16*time.Second), false, TCPMetrics{
		Supported:  true,
		BytesAcked: 250 * 1024,
	})
	snap = tun.TelemetrySnapshot(t0.Add(16 * time.Second))
	if snap.WinRTOs != 0 {
		t.Fatalf("after 10s window expiry: WinRTOs=%d, want 0", snap.WinRTOs)
	}

	// 2. Windows delta TotalRTO: 1 RTO triggers InRTO only on delta tick, then clears (no permanent degradation).
	_, winTun := newTestActiveSessionAndTunnel(t, false, 1, 4)
	w0 := time.Now()
	winTun.applyMetrics(w0, false, TCPMetrics{Supported: true, BytesAcked: 100 * 1024, TotalRTO: 0})
	winTun.applyMetrics(w0.Add(250*time.Millisecond), false, TCPMetrics{Supported: true, BytesAcked: 120 * 1024, TotalRTO: 1})
	wsnap := winTun.TelemetrySnapshot(w0.Add(250 * time.Millisecond))
	if !wsnap.InRTO || wsnap.WinRTOs != 1 {
		t.Fatalf("Windows delta RTO tick: InRTO=%v WinRTOs=%d, want true/1", wsnap.InRTO, wsnap.WinRTOs)
	}
	winTun.applyMetrics(w0.Add(500*time.Millisecond), false, TCPMetrics{Supported: true, BytesAcked: 200 * 1024, TotalRTO: 1})
	wsnap = winTun.TelemetrySnapshot(w0.Add(500 * time.Millisecond))
	if wsnap.ConsecPingMiss > 0 || wsnap.InRTO || wsnap.WinRTOs >= 2 {
		t.Fatalf("Windows tunnel permanently degraded after 1 historical RTO: %+v", wsnap)
	}
}

func TestRelativeIdleHygieneKeepsLossyAndRetiresCollapsedOrRTOStorm(t *testing.T) {
	setupTwo := func(t *testing.T) (*Session, *Tunnel, *Tunnel, *TCPMetrics, *TCPMetrics) {
		t.Helper()
		var sid [SessionIDSize]byte
		sid[0] = 0xa2
		var kid [KeyIDSize]byte
		var aid [AttemptIDSize]byte

		sess := NewSession(sid, kid, aid, false, Config{
			MinTunnels: 2,
			MaxTunnels: 4,
		})
		t.Cleanup(func() { sess.CloseWithCode(ErrNoError, "done", false) })

		var m1, m2 TCPMetrics
		c1, s1 := newTestBufferedPipe()
		c2, s2 := newTestBufferedPipe()
		go func() { _, _ = io.Copy(io.Discard, c1) }()
		go func() { _, _ = io.Copy(io.Discard, c2) }()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close(); _ = s1.Close(); _ = s2.Close() })

		t1 := NewTunnel(1, s1, sess, TunnelInitWait)
		t2 := NewTunnel(2, s2, sess, TunnelInitWait)
		t1.metricsReader = func(net.Conn) TCPMetrics { return m1 }
		t2.metricsReader = func(net.Conn) TCPMetrics { return m2 }
		sess.ActivateTunnel(t1)
		sess.ActivateTunnel(t2)
		return sess, t1, t2, &m1, &m2
	}

	t.Run("healthy_high_volume_loss_kept", func(t *testing.T) {
		sess, t1, t2, m1, m2 := setupTwo(t)
		t0 := time.Now()
		*m1 = TCPMetrics{Supported: true, SRTT: 80 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, SRTT: 80 * time.Millisecond}
		t1.applyMetrics(t0, false, *m1)
		t2.applyMetrics(t0, false, *m2)

		*m1 = TCPMetrics{Supported: true, BytesAcked: 1024 * 1024, BytesRetrans: 50 * 1024, SRTT: 80 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, BytesAcked: 1024 * 1024, BytesRetrans: 50 * 1024, SRTT: 80 * time.Millisecond}
		t1.applyMetrics(t0.Add(time.Second), false, *m1)
		t2.applyMetrics(t0.Add(time.Second), false, *m2)

		idleAt := t0.Add(5 * time.Second)
		t1.RecordAuthenticatedRx(idleAt)
		t2.RecordAuthenticatedRx(idleAt)
		t1.mu.Lock()
		t1.lastTrafficAt = t0
		t1.mu.Unlock()
		t2.mu.Lock()
		t2.lastTrafficAt = t0
		t2.mu.Unlock()

		sess.runLivenessAndMaintenance(idleAt)
		if sess.ActiveTunnelCount() != 2 {
			t.Fatalf("healthy 5%% loss tunnels should both stay active, got %d", sess.ActiveTunnelCount())
		}
	})

	t.Run("relative_rto_storm_retired", func(t *testing.T) {
		sess, t1, t2, m1, m2 := setupTwo(t)
		t0 := time.Now()
		*m1 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		t1.applyMetrics(t0, false, *m1)
		t2.applyMetrics(t0, false, *m2)

		*m1 = TCPMetrics{Supported: true, TotalRTO: 3, SRTT: 50 * time.Millisecond}
		t1.applyMetrics(t0.Add(time.Second), false, *m1)

		idleAt := t0.Add(5 * time.Second)
		t1.RecordAuthenticatedRx(idleAt)
		t2.RecordAuthenticatedRx(idleAt)
		t1.mu.Lock()
		t1.lastTrafficAt = t0
		t1.mu.Unlock()
		t2.mu.Lock()
		t2.lastTrafficAt = t0
		t2.mu.Unlock()

		sess.runLivenessAndMaintenance(idleAt)
		if sess.ActiveTunnelCount() != 1 || t1.IsActive() || !t2.IsActive() {
			t.Fatalf("expected t1 retired on relative RTO storm and t2 kept; active=%d t1=%v t2=%v",
				sess.ActiveTunnelCount(), t1.IsActive(), t2.IsActive())
		}
	})

	t.Run("peer_collapsed_tunnel_retired", func(t *testing.T) {
		sess, t1, t2, m1, m2 := setupTwo(t)
		t0 := time.Now()
		*m1 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		t1.applyMetrics(t0, false, *m1)
		t2.applyMetrics(t0, false, *m2)

		*m1 = TCPMetrics{Supported: true, KernelQueueBytes: 128 * 1024, DeliveryRateBps: 100 * 1024, SRTT: 50 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, BytesAcked: 256 * 1024, DeliveryRateBps: 2 * 1024 * 1024, SRTT: 50 * time.Millisecond}
		t1.RecordAuthenticatedRx(t0.Add(1 * time.Second))
		t2.RecordAuthenticatedRx(t0.Add(1 * time.Second))
		sess.runLivenessAndMaintenance(t0.Add(1 * time.Second))

		t1.RecordAuthenticatedRx(t0.Add(4500 * time.Millisecond))
		t2.RecordAuthenticatedRx(t0.Add(4500 * time.Millisecond))
		sess.runLivenessAndMaintenance(t0.Add(4500 * time.Millisecond))

		*m1 = TCPMetrics{Supported: true, KernelQueueBytes: 0, DeliveryRateBps: 100 * 1024, SRTT: 50 * time.Millisecond}
		idleAt := t0.Add(8 * time.Second)
		t1.RecordAuthenticatedRx(idleAt)
		t2.RecordAuthenticatedRx(idleAt)
		t1.mu.Lock()
		t1.lastTrafficAt = t0.Add(4500 * time.Millisecond)
		t1.mu.Unlock()
		sess.runLivenessAndMaintenance(idleAt)

		if sess.ActiveTunnelCount() != 1 || t1.IsActive() || !t2.IsActive() {
			t.Fatalf("expected peer-collapsed t1 retired and t2 kept; active=%d t1=%v t2=%v",
				sess.ActiveTunnelCount(), t1.IsActive(), t2.IsActive())
		}
	})

	t.Run("dsack_kept_vs_real_high_loss_retired", func(t *testing.T) {
		sess, t1, t2, m1, m2 := setupTwo(t)
		t0 := time.Now()
		*m1 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, SRTT: 50 * time.Millisecond}
		t1.applyMetrics(t0, false, *m1)
		t2.applyMetrics(t0, false, *m2)

		*m1 = TCPMetrics{Supported: true, BytesAcked: 60 * 1024, BytesRetrans: 40 * 1024, DSackBytes: 40 * 1024, SRTT: 50 * time.Millisecond}
		*m2 = TCPMetrics{Supported: true, BytesAcked: 100 * 1024, BytesRetrans: 2 * 1024, SRTT: 50 * time.Millisecond}
		t1.applyMetrics(t0.Add(time.Second), false, *m1)
		t2.applyMetrics(t0.Add(time.Second), false, *m2)

		at1 := t0.Add(5 * time.Second)
		t1.RecordAuthenticatedRx(at1)
		t2.RecordAuthenticatedRx(at1)
		t1.mu.Lock()
		t1.lastTrafficAt = t0
		t1.mu.Unlock()
		t2.mu.Lock()
		t2.lastTrafficAt = t0
		t2.mu.Unlock()
		sess.runLivenessAndMaintenance(at1)
		if sess.ActiveTunnelCount() != 2 {
			t.Fatalf("D-SACK spurious retransmits must NOT retire tunnel, active=%d", sess.ActiveTunnelCount())
		}

		*m1 = TCPMetrics{Supported: true, BytesAcked: 60 * 1024, BytesRetrans: 100 * 1024, DSackBytes: 40 * 1024, SRTT: 50 * time.Millisecond}
		at2 := t0.Add(6 * time.Second)
		t1.RecordAuthenticatedRx(at2)
		t2.RecordAuthenticatedRx(at2)
		sess.runLivenessAndMaintenance(at2)
		if sess.ActiveTunnelCount() != 1 || t1.IsActive() || !t2.IsActive() {
			t.Fatalf("expected >35%% real-loss t1 retired and t2 kept; active=%d t1=%v t2=%v",
				sess.ActiveTunnelCount(), t1.IsActive(), t2.IsActive())
		}
	})
}

func TestBufferbloatVetoBlocksScaleUp(t *testing.T) {
	var sid [SessionIDSize]byte
	sid[0] = 0xa3
	var kid [KeyIDSize]byte
	var aid [AttemptIDSize]byte

	sess := NewSession(sid, kid, aid, false, Config{
		MinTunnels: 2,
		MaxTunnels: 8,
	})
	defer sess.CloseWithCode(ErrNoError, "done", false)

	var m1, m2 TCPMetrics
	c1, s1 := newTestBufferedPipe()
	c2, s2 := newTestBufferedPipe()
	go func() { _, _ = io.Copy(io.Discard, c1) }()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	defer c1.Close()
	defer c2.Close()

	t1 := NewTunnel(1, s1, sess, TunnelInitWait)
	t2 := NewTunnel(2, s2, sess, TunnelInitWait)
	t1.metricsReader = func(net.Conn) TCPMetrics { return m1 }
	t2.metricsReader = func(net.Conn) TCPMetrics { return m2 }
	sess.ActivateTunnel(t1)
	sess.ActivateTunnel(t2)

	req := Open{
		AddrType:            AddrTypeIPv4,
		Port:                80,
		InitialReceiveLimit: DefaultInitialWindow,
		Addr:                []byte{127, 0, 0, 1},
	}
	for i := 0; i < 4; i++ {
		st, err := sess.OpenStream(req, nil, false)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		st.isBulk.Store(true)
	}

	t0 := time.Now()
	m1 = TCPMetrics{Supported: true, MinRTT: 20 * time.Millisecond, SRTT: 55 * time.Millisecond}
	m2 = TCPMetrics{Supported: true, MinRTT: 20 * time.Millisecond, SRTT: 25 * time.Millisecond}
	sess.runLivenessAndMaintenance(t0)
	if sess.DesiredTunnels() != 2 {
		t.Fatalf("bufferbloat VETO failed (kernel MinRTT): DesiredTunnels=%d, want 2", sess.DesiredTunnels())
	}

	m1 = TCPMetrics{Supported: true, MinRTT: 0, SRTT: 55 * time.Millisecond}
	m2 = TCPMetrics{Supported: true, MinRTT: 0, SRTT: 20 * time.Millisecond}
	sess.runLivenessAndMaintenance(t0.Add(500 * time.Millisecond))
	if sess.DesiredTunnels() != 2 {
		t.Fatalf("bufferbloat VETO failed (sessionMinSRTT fallback): DesiredTunnels=%d, want 2", sess.DesiredTunnels())
	}

	m1 = TCPMetrics{Supported: true, MinRTT: 20 * time.Millisecond, SRTT: 35 * time.Millisecond}
	m2 = TCPMetrics{Supported: true, MinRTT: 20 * time.Millisecond, SRTT: 25 * time.Millisecond}
	sess.runLivenessAndMaintenance(t0.Add(1500 * time.Millisecond))
	if sess.DesiredTunnels() != 3 {
		t.Fatalf("expected scale-up after bloat cleared: DesiredTunnels=%d, want 3", sess.DesiredTunnels())
	}
}

func TestWarmTunnelReuseVsColdSpreadAndHoLIsolation(t *testing.T) {
	var sid [SessionIDSize]byte
	sid[0] = 0xa4
	var kid [KeyIDSize]byte
	var aid [AttemptIDSize]byte

	sess := NewSession(sid, kid, aid, false, Config{
		MinTunnels: 2,
		MaxTunnels: 4,
	})
	defer sess.CloseWithCode(ErrNoError, "done", false)

	c1, s1 := newTestBufferedPipe()
	c2, s2 := newTestBufferedPipe()
	go func() { _, _ = io.Copy(io.Discard, c1) }()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	defer c1.Close()
	defer c2.Close()

	t1 := NewTunnel(1, s1, sess, TunnelInitWait)
	t2 := NewTunnel(2, s2, sess, TunnelInitWait)
	sess.ActivateTunnel(t1)
	sess.ActivateTunnel(t2)

	now := time.Now()
	t1.applyMetrics(now, false, TCPMetrics{Supported: true, SendCwndBytes: 256 * 1024, SRTT: 80 * time.Millisecond})
	t2.applyMetrics(now, false, TCPMetrics{Supported: true, SendCwndBytes: 0, SRTT: 80 * time.Millisecond})
	sess.mu.Lock()
	picked := sess.selectTunnelWithPrefLocked(0, nil)
	sess.mu.Unlock()
	if picked != t1 {
		t.Fatalf("WAN warm-tunnel reuse: got tunnel %d, want warm tunnel 1", picked.ID)
	}

	req := Open{AddrType: AddrTypeIPv4, Port: 80, InitialReceiveLimit: DefaultInitialWindow, Addr: []byte{127, 0, 0, 1}}
	bulkSt := newStream(1, false, sess, req, t1, DefaultInitialWindow, DefaultInitialWindow)
	bulkSt.isBulk.Store(true)
	sess.mu.Lock()
	sess.streams[1] = bulkSt
	pickedHoL := sess.selectTunnelWithPrefLocked(0, t1)
	sess.mu.Unlock()
	if pickedHoL != t2 {
		t.Fatalf("HoL isolation failed: picked congested tunnel %d instead of clean tunnel 2", pickedHoL.ID)
	}

	bulkSt.isBulk.Store(false)
	t1.applyMetrics(now, false, TCPMetrics{Supported: true, SendCwndBytes: 256 * 1024, SRTT: 2 * time.Millisecond})
	t2.applyMetrics(now, false, TCPMetrics{Supported: true, SendCwndBytes: 256 * 1024, SRTT: 2 * time.Millisecond})
	sess.mu.Lock()
	pickedLAN := sess.selectTunnelWithPrefLocked(0, nil)
	sess.mu.Unlock()
	if pickedLAN != t2 {
		t.Fatalf("LAN spread: got tunnel %d, want tunnel 2 (fewest streams)", pickedLAN.ID)
	}
}

func TestRTTClockedDRS3xBDPAndMemoryPressureClampAndDecay(t *testing.T) {
	sess, tun := newTestActiveSessionAndTunnel(t, false, 1, 2)
	req := Open{AddrType: AddrTypeIPv4, Port: 80, InitialReceiveLimit: DefaultInitialWindow, Addr: []byte{127, 0, 0, 1}}

	t0 := time.Now()
	curSRTT := 100 * time.Millisecond
	tun.metricsReader = func(net.Conn) TCPMetrics {
		return TCPMetrics{Supported: true, SRTT: curSRTT}
	}
	tun.applyMetrics(t0, false, TCPMetrics{Supported: true, SRTT: curSRTT})
	st := newStream(1, false, sess, req, tun, 256*1024, 256*1024)

	st.mu.Lock()
	st.deliveredOffset = 64 * 1024
	st.afterDeliveryAtLocked(false, t0)
	if st.rxTargetWindow != 256*1024 {
		t.Fatalf("first delivery must not unconditionally double window: got %d", st.rxTargetWindow)
	}
	st.deliveredOffset += 256 * 1024
	st.afterDeliveryAtLocked(false, t0.Add(100*time.Millisecond))
	if st.rxTargetWindow != 512*1024 {
		t.Fatalf("expected 3.0*BDP DRS growth to 512 KiB (no deadlock), got %d", st.rxTargetWindow)
	}

	prevLimit := st.rxReceiveLimit
	st.rxTargetWindow = 4 * 1024 * 1024
	sess.totalRxBufBytes.Store(sess.cfg.SessionSoftBudget - 512*1024)
	st.deliveredOffset += 64 * 1024
	st.afterDeliveryAtLocked(false, t0.Add(200*time.Millisecond))
	if st.rxTargetWindow != 256*1024 {
		t.Fatalf("memory pressure clamp failed: rxTargetWindow=%d, want 256 KiB", st.rxTargetWindow)
	}
	if st.rxReceiveLimit < prevLimit {
		t.Fatalf("rxReceiveLimit regressed: %d < %d", st.rxReceiveLimit, prevLimit)
	}

	sess.totalRxBufBytes.Store(0)
	st.rxTargetWindow = 1024 * 1024
	st.drsStartOffset = st.deliveredOffset
	st.drsStartTime = t0.Add(200 * time.Millisecond)
	st.deliveredOffset += 16 * 1024
	st.afterDeliveryAtLocked(false, t0.Add(300*time.Millisecond))
	if st.rxTargetWindow >= 1024*1024 {
		t.Fatalf("expected smooth decay on rate drop, got %d", st.rxTargetWindow)
	}
	st.mu.Unlock()

	curSRTT = 0
	tun.applyMetrics(t0, false, TCPMetrics{Supported: true, SRTT: 0})
	tun.SeedInitialRTT(500 * time.Microsecond)
	st0 := newStream(3, false, sess, req, tun, 256*1024, 256*1024)
	st0.mu.Lock()
	st0.afterDeliveryAtLocked(false, t0)
	st0.deliveredOffset += 1024 * 1024
	st0.afterDeliveryAtLocked(false, t0.Add(10*time.Millisecond))
	if st0.rxTargetWindow > 600*1024 {
		t.Fatalf("0ms loopback effSRTT cap failed: rxTargetWindow=%d, expected <= 600 KiB", st0.rxTargetWindow)
	}
	st0.mu.Unlock()
}

func TestAdaptiveLowatRecoveryGuardAndSingleTunnelLiveness(t *testing.T) {
	sess, tun := newTestActiveSessionAndTunnel(t, false, 1, 2)
	t0 := time.Now()
	tun.mu.Lock()
	tun.lastLowatAdjust = t0
	tun.mu.Unlock()

	tun.applyMetrics(t0.Add(250*time.Millisecond), true, TCPMetrics{
		Supported:       true,
		SRTT:            100 * time.Millisecond,
		DeliveryRateBps: 50 * 1024 * 1024,
	})
	if got := tun.currentLowatAtomic.Load(); got != MaxNotsentLowat {
		t.Fatalf("expected fast upward LOWAT ramp to 1 MiB, got %d", got)
	}
	if pop := tun.effectiveBulkMaxPop(); pop != 64*1024 {
		t.Fatalf("effectiveBulkMaxPop at 1 MiB LOWAT = %d, want 65536", pop)
	}

	for _, tc := range []struct {
		name string
		m    TCPMetrics
	}{
		{"AppLimited", TCPMetrics{Supported: true, SRTT: 60 * time.Millisecond, DeliveryRateBps: 50 * 1024, AppLimited: true}},
		{"InRTO", TCPMetrics{Supported: true, SRTT: 60 * time.Millisecond, DeliveryRateBps: 50 * 1024, InRTO: true}},
		{"InFastRecovery", TCPMetrics{Supported: true, SRTT: 60 * time.Millisecond, DeliveryRateBps: 50 * 1024, InFastRecovery: true}},
	} {
		tun.applyMetrics(t0.Add(3*time.Second), true, tc.m)
		if got := tun.currentLowatAtomic.Load(); got != MaxNotsentLowat {
			t.Fatalf("%s unexpectedly shrunk LOWAT to %d", tc.name, got)
		}
	}

	tun.applyMetrics(t0.Add(3*time.Second), true, TCPMetrics{
		Supported:  true,
		BytesAcked: 0,
		SRTT:       60 * time.Millisecond,
	})
	tun.applyMetrics(t0.Add(4*time.Second), true, TCPMetrics{
		Supported:  true,
		BytesAcked: 100 * 1024,
		SRTT:       60 * time.Millisecond,
	})
	if got := tun.currentLowatAtomic.Load(); got != MinNotsentLowat {
		t.Fatalf("expected clean slow-link LOWAT drop to 16 KiB via EWMA fallback, got %d", got)
	}
	if pop := tun.effectiveBulkMaxPop(); pop != 16*1024 {
		t.Fatalf("effectiveBulkMaxPop at 16 KiB LOWAT = %d, want 16384", pop)
	}

	tun.RecordAuthenticatedRx(t0)
	tun.mu.Lock()
	tun.consecPingMiss = 2
	tun.lastPingSent = t0
	tun.lastRxAuth = t0.Add(-time.Second)
	tun.mu.Unlock()
	sess.runLivenessAndMaintenance(t0.Add(3 * time.Second))
	if !tun.IsActive() {
		t.Fatalf("single active tunnel must survive consecMiss=2 (needs >=3)")
	}
	tun.mu.Lock()
	tun.consecPingMiss = 3
	tun.lastPingSent = t0.Add(3 * time.Second)
	tun.mu.Unlock()
	sess.runLivenessAndMaintenance(t0.Add(6 * time.Second))
	if tun.IsActive() {
		t.Fatalf("single active tunnel should be declared dead at consecMiss >= 3")
	}
}

func startAsyncDelayProxy(t *testing.T, targetAddr string, oneWayDelay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("delay proxy listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	type delayedChunk struct {
		data      []byte
		deliverAt time.Time
	}
	relay := func(dst net.Conn, src net.Conn) {
		defer dst.Close()
		ch := make(chan delayedChunk, 256)
		go func() {
			defer close(ch)
			buf := make([]byte, 32*1024)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					ch <- delayedChunk{data: cp, deliverAt: time.Now().Add(oneWayDelay)}
				}
				if err != nil {
					return
				}
			}
		}()
		for chunk := range ch {
			if wait := time.Until(chunk.deliverAt); wait > 0 {
				time.Sleep(wait)
			}
			if _, err := dst.Write(chunk.data); err != nil {
				return
			}
		}
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(cli net.Conn) {
				srv, err := net.Dial("tcp", targetAddr)
				if err != nil {
					_ = cli.Close()
					return
				}
				go relay(srv, cli)
				relay(cli, srv)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestColdStartSingleL2RTT(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := NewServer(ServerConfig{
		Logger: slog.Default(),
		OnStream: func(ctx context.Context, user string, remoteAddr net.Addr, st *Stream) {
			defer st.Close()
			if err := st.ServerAcceptDial(); err != nil {
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
	})
	defer srv.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = srv.HandleTunnel(context.Background(), "alice", conn)
			}(c)
		}
	}()

	const oneWay = 50 * time.Millisecond
	proxyAddr := startAsyncDelayProxy(t, ln.Addr().String(), oneWay)

	var l1DoneNs atomic.Int64
	cli, err := NewClient(ClientConfig{
		Logger:  slog.Default(),
		Tunnels: 1,
		DialOuter: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", proxyAddr)
			if err == nil {
				l1DoneNs.CompareAndSwap(0, time.Now().UnixNano())
			}
			return c, err
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	payload := []byte("pipelined-3rtt-cold-start-payload")
	st, err := cli.DialStream(context.Background(), OpenFromHostPort("example.com", 443))
	if err != nil {
		t.Fatalf("DialStream cold start: %v", err)
	}
	defer st.Close()

	go func() {
		_, _ = st.Write(payload)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	l2Elapsed := time.Since(time.Unix(0, l1DoneNs.Load()))
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
	if l2Elapsed < 85*time.Millisecond || l2Elapsed >= 175*time.Millisecond {
		t.Fatalf("cold start L2 elapsed = %v, want ~100ms (1 L2 RTT = 3-RTT total, not 200ms)", l2Elapsed)
	}
}

func TestColdStartSpeculativeMigrationOnT1FailBeforeReady(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := NewServer(ServerConfig{
		Logger: slog.Default(),
		OnStream: func(ctx context.Context, user string, remoteAddr net.Addr, st *Stream) {
			defer st.Close()
			if err := st.ServerAcceptDial(); err != nil {
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
	})
	defer srv.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = srv.HandleTunnel(context.Background(), "alice", conn)
			}(c)
		}
	}()

	// Dropping listener: reads TUNNEL_INIT + pipelined OPEN/DATA and closes WITHOUT sending TUNNEL_READY.
	badLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bad listen: %v", err)
	}
	defer badLn.Close()
	go func() {
		for {
			c, err := badLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				time.Sleep(30 * time.Millisecond)
			}(c)
		}
	}()

	var dialSeq atomic.Int32
	cli, err := NewClient(ClientConfig{
		Logger:  slog.Default(),
		Tunnels: 2,
		DialOuter: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			if dialSeq.Add(1) == 1 {
				return d.DialContext(ctx, "tcp", badLn.Addr().String())
			}
			time.Sleep(50 * time.Millisecond)
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	sess, err := cli.ensureSession(context.Background())
	if err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	payload := bytes.Repeat([]byte("M"), 16*1024)
	req := OpenFromHostPort("example.com", 443)
	req.InitialReceiveLimit = sess.ChooseInitialStreamWindow()
	st, err := sess.OpenStream(req, payload, true)
	if err != nil {
		t.Fatalf("OpenStream speculative: %v", err)
	}
	defer st.Close()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll after T1 failure migration: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("migrated payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestColdStartSingleTunnelRejectDoesNotHangDetached(t *testing.T) {
	rejLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rejLn.Close()

	go func() {
		for {
			c, err := rejLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = ReadFrame(conn, DirClientToServer, nil)
				rej := &Frame{
					Type: FrameTunnelReject,
					Body: ErrorBody{Code: ErrResourceLimit, Reason: "session limit"}.Encode(),
				}
				if wire, err := rej.Encode(nil); err == nil {
					_, _ = conn.Write(wire)
				}
			}(c)
		}
	}()

	cli, err := NewClient(ClientConfig{
		Logger:        slog.Default(),
		Tunnels:       1,
		InitTimeout:   2 * time.Second,
		DetachedGrace: 30 * time.Second,
		DialOuter: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", rejLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	start := time.Now()
	st, err := cli.DialStream(context.Background(), OpenFromHostPort("example.com", 443))
	if err == nil {
		err = st.WaitOpenReady()
		_ = st.Close()
	}
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected rejected single-tunnel DialStream/WaitOpenReady to fail, got nil")
	}
	if elapsed > time.Second {
		t.Fatalf("rejected single-tunnel hung for %v (must fail promptly, not wait DetachedGrace 30s)", elapsed)
	}
	sess := cli.Session()
	if sess == nil || sess.State() != SessionClosed {
		t.Fatalf("expected rejected session to transition to SessionClosed, got %v", sess)
	}
}
