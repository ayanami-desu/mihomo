//go:build darwin

package ember

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const (
	// Darwin XNU <netinet/tcp.h> socket options and flags.
	darwinTCPConnectionInfo  = 0x106      // TCP_CONNECTION_INFO
	darwinTCPNotsentLowat    = 0x201      // TCP_NOTSENT_LOWAT
	darwinTCPCIFlagLossRecov = 0x00000001 // TCPCI_FLAG_LOSSRECOVERY

	// XNU struct tcp_connection_info byte offsets (64-bit Darwin).
	darwinTCPIFlagsOff            = 8  // u_int32_t tcpi_flags
	darwinTCPISndSbbytesOff       = 32 // u_int32_t tcpi_snd_sbbytes
	darwinTCPISRTTOff             = 44 // u_int32_t tcpi_srtt (ms)
	darwinTCPITxBytesOff          = 64 // u_int64_t tcpi_txbytes
	darwinTCPITxRetransBytesOff   = 72 // u_int64_t tcpi_txretransmitbytes
	darwinTCPIRxBytesOff          = 88 // u_int64_t tcpi_rxbytes
	darwinTCPIConnectionInfoMinSz = 52
)

// ReadTCPMetrics queries Darwin TCP_CONNECTION_INFO on the underlying TCP socket.
func ReadTCPMetrics(conn net.Conn) TCPMetrics {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return TCPMetrics{}
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return TCPMetrics{}
	}
	var buf [128]byte
	var sockErr error
	outLen := uint32(len(buf))
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_TCP),
			uintptr(darwinTCPConnectionInfo),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&outLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); ctrlErr != nil || sockErr != nil || outLen < darwinTCPIConnectionInfoMinSz {
		return TCPMetrics{}
	}

	flags := binary.LittleEndian.Uint32(buf[darwinTCPIFlagsOff : darwinTCPIFlagsOff+4])
	sndSbbytes := binary.LittleEndian.Uint32(buf[darwinTCPISndSbbytesOff : darwinTCPISndSbbytesOff+4])
	srttMs := binary.LittleEndian.Uint32(buf[darwinTCPISRTTOff : darwinTCPISRTTOff+4])

	var txBytes, txRetransBytes, rxBytes uint64
	if outLen >= darwinTCPITxBytesOff+8 {
		txBytes = binary.LittleEndian.Uint64(buf[darwinTCPITxBytesOff : darwinTCPITxBytesOff+8])
	}
	if outLen >= darwinTCPITxRetransBytesOff+8 {
		txRetransBytes = binary.LittleEndian.Uint64(buf[darwinTCPITxRetransBytesOff : darwinTCPITxRetransBytesOff+8])
	}
	if outLen >= darwinTCPIRxBytesOff+8 {
		rxBytes = binary.LittleEndian.Uint64(buf[darwinTCPIRxBytesOff : darwinTCPIRxBytesOff+8])
	}

	var bytesAcked uint64
	sub := txRetransBytes + uint64(sndSbbytes)
	if txBytes > sub {
		bytesAcked = txBytes - sub
	}
	if srttMs == 0 {
		srttMs = 1
	}

	return TCPMetrics{
		Supported:        true,
		BytesAcked:       bytesAcked,
		BytesReceived:    rxBytes,
		BytesRetrans:     txRetransBytes,
		SRTT:             time.Duration(srttMs) * time.Millisecond,
		KernelQueueBytes: uint64(sndSbbytes),
		InFastRecovery:   (flags & darwinTCPCIFlagLossRecov) != 0,
	}
}

// SetTCPNotSentLowat sets Darwin TCP_NOTSENT_LOWAT clamped to [MinNotsentLowat, MaxNotsentLowat].
func SetTCPNotSentLowat(conn net.Conn, lowat int) error {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return nil
	}
	lowat = clampNotsentLowat(lowat)
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, darwinTCPNotsentLowat, lowat)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

// TuneTCPConn configures TCP_NODELAY = 1 and optional TCP_NOTSENT_LOWAT.
func TuneTCPConn(conn net.Conn, lowat int) error {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return nil
	}
	if err := tc.SetNoDelay(true); err != nil {
		return err
	}
	if lowat < 0 {
		return nil
	}
	return SetTCPNotSentLowat(tc, lowat)
}

// SystemTotalRAM returns total physical memory in bytes via hw.memsize.
// Note: Go's syscall.Sysctl strips at most one trailing NUL byte (which is always
// buf[7] == 0x00 for <72 PiB little-endian uint64), so 7-byte strings are 0-padded back to 8 bytes.
func SystemTotalRAM() uint64 {
	val, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return 0
	}
	if len(val) == 7 || len(val) == 8 {
		var b [8]byte
		copy(b[:], val)
		return binary.LittleEndian.Uint64(b[:])
	}
	if len(val) == 4 {
		return uint64(binary.LittleEndian.Uint32([]byte(val)))
	}
	return 0
}
