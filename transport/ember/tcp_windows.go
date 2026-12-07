//go:build windows

package ember

import (
	"net"
	"syscall"
	"time"
	"unsafe"
)

const sioTCPInfo = 0xD8000027 // SIO_TCP_INFO = IOC_INOUT | IOC_VENDOR | 39

// tcpInfoV0 mirrors Windows mstcpip.h TCP_INFO_v0 (88 bytes).
type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled byte
	_                 [3]byte
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        byte
	_                 [3]byte
}

// tcpInfoV1 mirrors Windows mstcpip.h TCP_INFO_v1 (136 bytes, Win11 / Server 2022+).
type tcpInfoV1 struct {
	tcpInfoV0
	SndLimTransRwin uint32
	SndLimTimeRwin  uint32
	SndLimBytesRwin uint64
	SndLimTransCwnd uint32
	SndLimTimeCwnd  uint32
	SndLimBytesCwnd uint64
	SndLimTransSnd  uint32
	SndLimTimeSnd   uint32
	SndLimBytesSnd  uint64
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var (
	kernel32DLL              = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32DLL.NewProc("GlobalMemoryStatusEx")
)

// ReadTCPMetrics queries Windows SIO_TCP_INFO (preferring TCP_INFO_v1 with runtime fallback to v0).
func ReadTCPMetrics(conn net.Conn) TCPMetrics {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return TCPMetrics{}
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return TCPMetrics{}
	}

	var info tcpInfoV1
	var bytesReturned uint32
	var sockErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		ver := uint32(1)
		sockErr = syscall.WSAIoctl(
			syscall.Handle(fd),
			sioTCPInfo,
			(*byte)(unsafe.Pointer(&ver)),
			uint32(unsafe.Sizeof(ver)),
			(*byte)(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
			&bytesReturned,
			nil,
			0,
		)
		if sockErr != nil {
			ver = 0
			bytesReturned = 0
			sockErr = syscall.WSAIoctl(
				syscall.Handle(fd),
				sioTCPInfo,
				(*byte)(unsafe.Pointer(&ver)),
				uint32(unsafe.Sizeof(ver)),
				(*byte)(unsafe.Pointer(&info)),
				uint32(unsafe.Sizeof(tcpInfoV0{})),
				&bytesReturned,
				nil,
				0,
			)
		}
	}); ctrlErr != nil || sockErr != nil || bytesReturned < uint32(unsafe.Sizeof(tcpInfoV0{})) {
		return TCPMetrics{}
	}

	var bytesAcked uint64
	sub := uint64(info.BytesRetrans) + uint64(info.BytesInFlight)
	if info.BytesOut > sub {
		bytesAcked = info.BytesOut - sub
	}

	var minRTT time.Duration
	if info.MinRttUs != ^uint32(0) {
		minRTT = time.Duration(info.MinRttUs) * time.Microsecond
	}

	return TCPMetrics{
		Supported:        true,
		BytesAcked:       bytesAcked,
		BytesReceived:    info.BytesIn,
		BytesRetrans:     uint64(info.BytesRetrans),
		SendCwndBytes:    uint64(info.Cwnd),
		SRTT:             time.Duration(info.RttUs) * time.Microsecond,
		MinRTT:           minRTT,
		KernelQueueBytes: uint64(info.BytesInFlight),
		TotalRTO:         uint64(info.TimeoutEpisodes),
	}
}

// SetTCPNotSentLowat is a no-op on Windows.
func SetTCPNotSentLowat(_ net.Conn, _ int) error {
	return nil
}

// TuneTCPConn configures TCP_NODELAY = 1 on Windows.
func TuneTCPConn(conn net.Conn, _ int) error {
	tc := unwrapTCPConn(conn)
	if tc == nil {
		return nil
	}
	return tc.SetNoDelay(true)
}

// SystemTotalRAM returns total physical memory in bytes via GlobalMemoryStatusEx.
func SystemTotalRAM() uint64 {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 == 0 {
		return 0
	}
	return ms.TotalPhys
}
