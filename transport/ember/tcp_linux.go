//go:build linux

package ember

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const (
	// Linux TCP_NOTSENT_LOWAT and TCP_INFO socket option values (include/uapi/linux/tcp.h).
	linuxTCPNotsentLowat = 25
	linuxTCPInfo         = 11

	// Linux >= 4.19 struct tcp_info byte offsets (verified against /usr/include/linux/tcp.h).
	linuxTCPICaStateOff        = 1   // __u8  tcpi_ca_state (3 = Recovery, 4 = Loss)
	linuxTCPIRetransmitsOff    = 2   // __u8  tcpi_retransmits
	linuxTCPIAppLimitedByteOff = 7   // __u8  tcpi_delivery_rate_app_limited:1 (LSB on LE, MSB on BE)
	linuxTCPISndMSSOff         = 16  // __u32 tcpi_snd_mss
	linuxTCPIUnackedOff        = 24  // __u32 tcpi_unacked
	linuxTCPILastAckRecvOff    = 56  // __u32 tcpi_last_ack_recv (ms)
	linuxTCPIRTTOff            = 68  // __u32 tcpi_rtt (us)
	linuxTCPISndCwndOff        = 80  // __u32 tcpi_snd_cwnd
	linuxTCPITotalRetransOff   = 100 // __u32 tcpi_total_retrans
	linuxTCPIBytesAckedOff     = 120 // __u64 tcpi_bytes_acked
	linuxTCPIBytesReceivedOff  = 128 // __u64 tcpi_bytes_received
	linuxTCPINotsentBytesOff   = 144 // __u32 tcpi_notsent_bytes
	linuxTCPIMinRTTOff         = 148 // __u32 tcpi_min_rtt (us)
	linuxTCPIDeliveryRateOff   = 160 // __u64 tcpi_delivery_rate (B/s)
	linuxTCPIBytesRetransOff   = 208 // __u64 tcpi_bytes_retrans
	linuxTCPIDSackDupsOff      = 216 // __u32 tcpi_dsack_dups
)

func isLittleEndianHost() bool {
	var v uint16 = 1
	return *(*byte)(unsafe.Pointer(&v)) == 1
}

// ReadTCPMetrics queries Linux TCP_INFO (Linux >= 4.19) on the underlying TCP socket.
func ReadTCPMetrics(conn net.Conn) TCPMetrics {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return TCPMetrics{}
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return TCPMetrics{}
	}
	var buf [320]byte
	var sockErr error
	outLen := uint32(len(buf))
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_TCP),
			uintptr(linuxTCPInfo),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&outLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); ctrlErr != nil || sockErr != nil || outLen < linuxTCPITotalRetransOff+4 {
		return TCPMetrics{}
	}

	caState := buf[linuxTCPICaStateOff]
	retransmits := buf[linuxTCPIRetransmitsOff]
	var appLimited bool
	if isLittleEndianHost() {
		appLimited = (buf[linuxTCPIAppLimitedByteOff] & 0x01) != 0
	} else {
		appLimited = (buf[linuxTCPIAppLimitedByteOff] & 0x80) != 0
	}

	sndMSS := binary.NativeEndian.Uint32(buf[linuxTCPISndMSSOff : linuxTCPISndMSSOff+4])
	unacked := binary.NativeEndian.Uint32(buf[linuxTCPIUnackedOff : linuxTCPIUnackedOff+4])
	lastAckRecvMs := binary.NativeEndian.Uint32(buf[linuxTCPILastAckRecvOff : linuxTCPILastAckRecvOff+4])
	rttUs := binary.NativeEndian.Uint32(buf[linuxTCPIRTTOff : linuxTCPIRTTOff+4])
	sndCwnd := binary.NativeEndian.Uint32(buf[linuxTCPISndCwndOff : linuxTCPISndCwndOff+4])
	totalRetrans := binary.NativeEndian.Uint32(buf[linuxTCPITotalRetransOff : linuxTCPITotalRetransOff+4])

	var bytesAcked, bytesRecv, deliveryRate, bytesRetrans, dsackBytes uint64
	var notsentBytes, minRttUs uint32
	if outLen >= linuxTCPIBytesReceivedOff+8 {
		bytesAcked = binary.NativeEndian.Uint64(buf[linuxTCPIBytesAckedOff : linuxTCPIBytesAckedOff+8])
		bytesRecv = binary.NativeEndian.Uint64(buf[linuxTCPIBytesReceivedOff : linuxTCPIBytesReceivedOff+8])
	}
	if outLen >= linuxTCPINotsentBytesOff+4 {
		notsentBytes = binary.NativeEndian.Uint32(buf[linuxTCPINotsentBytesOff : linuxTCPINotsentBytesOff+4])
	}
	if outLen >= linuxTCPIMinRTTOff+4 {
		minRttUs = binary.NativeEndian.Uint32(buf[linuxTCPIMinRTTOff : linuxTCPIMinRTTOff+4])
	}
	if outLen >= linuxTCPIDeliveryRateOff+8 {
		deliveryRate = binary.NativeEndian.Uint64(buf[linuxTCPIDeliveryRateOff : linuxTCPIDeliveryRateOff+8])
	}
	if outLen >= linuxTCPIBytesRetransOff+8 {
		bytesRetrans = binary.NativeEndian.Uint64(buf[linuxTCPIBytesRetransOff : linuxTCPIBytesRetransOff+8])
	} else {
		bytesRetrans = uint64(totalRetrans) * uint64(sndMSS)
	}
	if outLen >= linuxTCPIDSackDupsOff+4 {
		dsackDups := binary.NativeEndian.Uint32(buf[linuxTCPIDSackDupsOff : linuxTCPIDSackDupsOff+4])
		dsackBytes = uint64(dsackDups) * uint64(sndMSS)
	}

	var minRTT time.Duration
	if minRttUs != ^uint32(0) {
		minRTT = time.Duration(minRttUs) * time.Microsecond
	}

	return TCPMetrics{
		Supported:        true,
		BytesAcked:       bytesAcked,
		BytesReceived:    bytesRecv,
		BytesRetrans:     bytesRetrans,
		DSackBytes:       dsackBytes,
		SendCwndBytes:    uint64(sndCwnd) * uint64(sndMSS),
		LastAckRecv:      time.Duration(lastAckRecvMs) * time.Millisecond,
		SRTT:             time.Duration(rttUs) * time.Microsecond,
		MinRTT:           minRTT,
		DeliveryRateBps:  deliveryRate,
		AppLimited:       appLimited,
		KernelQueueBytes: uint64(notsentBytes) + uint64(unacked)*uint64(sndMSS),
		UnackedPackets:   unacked,
		ConsecRTO:        uint32(retransmits),
		TotalRTO:         0, // tracked by Tunnel rising-edge state machine for <6.7 kernel compat
		InRTO:            retransmits > 0 || caState == 4,
		InFastRecovery:   caState == 3,
	}
}

// SetTCPNotSentLowat sets TCP_NOTSENT_LOWAT clamped to [MinNotsentLowat, MaxNotsentLowat].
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
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat, lowat)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

// TuneTCPConn configures TCP_NODELAY = 1 and optional TCP_NOTSENT_LOWAT.
// Pass lowat < 0 to skip TCP_NOTSENT_LOWAT (e.g. for local loopback/target sockets).
// Pass lowat == 0 to use DefaultNotsentLowat.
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

// SystemTotalRAM returns total physical memory in bytes via sysinfo(2).
func SystemTotalRAM() uint64 {
	var si syscall.Sysinfo_t
	if err := syscall.Sysinfo(&si); err != nil {
		return 0
	}
	return uint64(si.Totalram) * uint64(si.Unit)
}
