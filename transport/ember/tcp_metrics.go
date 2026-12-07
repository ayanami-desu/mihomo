package ember

import (
	"math"
	"net"
	"time"
)

const (
	// Start at 256 KiB so fresh tunnels never starve BBR STARTUP on high-BDP or lossy links;
	// RefreshMetrics adapts down to 16 KiB on slow links (when neither app-limited nor in loss recovery)
	// and up to 1 MiB on ultra-high-BDP links.
	DefaultNotsentLowat = 256 * 1024
	MinNotsentLowat     = 16 * 1024
	MaxNotsentLowat     = 1024 * 1024
)

// TCPMetrics holds normalized kernel TCP telemetry across supported OSes.
type TCPMetrics struct {
	Supported        bool
	BytesAcked       uint64
	BytesReceived    uint64
	BytesRetrans     uint64 // cumulative retransmitted bytes
	DSackBytes       uint64 // cumulative spurious/reordering D-SACK bytes
	SendCwndBytes    uint64 // current congestion window in bytes
	LastAckRecv      time.Duration
	SRTT             time.Duration
	MinRTT           time.Duration
	DeliveryRateBps  uint64
	AppLimited       bool
	KernelQueueBytes uint64
	UnackedPackets   uint32
	ConsecRTO        uint32 // current packet consecutive RTOs (Linux tcpi_retransmits; 5A earlyProbe only)
	TotalRTO         uint64 // monotonic cumulative RTO episodes (Windows TimeoutEpisodes)
	InRTO            bool   // currently in RTO recovery
	InFastRecovery   bool   // currently in SACK fast recovery
}

// unwrapTCPConn walks through wrapper conns (standard Unwrap/NetConn and Mihomo Upstream)
// to extract the underlying *net.TCPConn, if any.
func unwrapTCPConn(conn net.Conn) *net.TCPConn {
	for depth := 0; conn != nil && depth < 16; depth++ {
		if tc, ok := conn.(*net.TCPConn); ok {
			return tc
		}
		if u, ok := conn.(interface{ Unwrap() net.Conn }); ok {
			next := u.Unwrap()
			if next == conn {
				return nil
			}
			conn = next
			continue
		}
		if nc, ok := conn.(interface{ NetConn() net.Conn }); ok {
			next := nc.NetConn()
			if next == conn {
				return nil
			}
			conn = next
			continue
		}
		if up, ok := conn.(interface{ Upstream() any }); ok {
			next, ok := up.Upstream().(net.Conn)
			if !ok || next == conn {
				return nil
			}
			conn = next
			continue
		}
		return nil
	}
	return nil
}

func clampNotsentLowat(lowat int) int {
	if lowat <= 0 {
		return DefaultNotsentLowat
	}
	if lowat < MinNotsentLowat {
		return MinNotsentLowat
	}
	if lowat > MaxNotsentLowat {
		return MaxNotsentLowat
	}
	return lowat
}

// ReadTCPProgress queries kernel TCP telemetry for backward-compatible liveness checks.
func ReadTCPProgress(conn net.Conn) (bytesAcked, bytesRecv uint64, lastAckRecvMs uint32, ok bool) {
	m := ReadTCPMetrics(conn)
	if !m.Supported {
		return 0, 0, 0, false
	}
	ms := uint64(m.LastAckRecv / time.Millisecond)
	if ms > math.MaxUint32 {
		ms = math.MaxUint32
	}
	return m.BytesAcked, m.BytesReceived, uint32(ms), true
}
