//go:build !linux && !darwin && !windows

package ember

import "net"

// ReadTCPMetrics is a safe no-op fallback on unsupported platforms.
func ReadTCPMetrics(_ net.Conn) TCPMetrics {
	return TCPMetrics{}
}

// SetTCPNotSentLowat is a safe no-op fallback on unsupported platforms.
func SetTCPNotSentLowat(_ net.Conn, _ int) error {
	return nil
}

// TuneTCPConn configures TCP_NODELAY = 1 on unsupported platforms.
func TuneTCPConn(conn net.Conn, _ int) error {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return nil
	}
	return tc.SetNoDelay(true)
}

// SystemTotalRAM returns 0 on unsupported platforms.
func SystemTotalRAM() uint64 {
	return 0
}
