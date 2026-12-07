package ember

import "time"

const (
	FrameHeaderSize = 24
	MaxFrameSize    = 16384
	MaxDataBodySize = MaxFrameSize - FrameHeaderSize // 16360
	MaxReasonLen    = 256
	MaxRuleTextLen  = 2048

	DefaultDataChunkSize = MaxDataBodySize // 16360B (24 + 16360 = 16384B = 1 full encrypted record)

	KeyIDSize     = 8
	SessionIDSize = 16
	AttemptIDSize = 16

	PreopenSendLimit             = 65536           // 64 KiB default floor
	MaxPreopenSendLimit          = 4 * 1024 * 1024 // 4 MiB max negotiable preopen limit
	DefaultServerPreopenLimit    = 512 * 1024      // 512 KiB (auto profile)
	ServerProfilePreopenLimit    = 1024 * 1024     // 1 MiB (server profile)
	MinInitialWindow             = 65536           // 64 KiB
	DefaultInitialWindow         = 65536           // 64 KiB
	DefaultMaxWindow             = 4 * 1024 * 1024
	MaxConfigurableWin           = 16 * 1024 * 1024

	DefaultSessionSoftBudget = 24 * 1024 * 1024
	DefaultSessionHardBudget = 32 * 1024 * 1024

	DefaultMinTunnels       = 2
	DefaultMaxTunnels       = 8
	DefaultTunnels          = 4
	MinTunnels              = 1
	MaxServerTunnelsDefault = 16
	DefaultMaxStreams         = 256
	DefaultDetachedGraceMs    = 30000
	DefaultInitTimeout        = 5 * time.Second
	DefaultDialTimeout        = 10 * time.Second
	DefaultRecentCloseEntries = 2048
	DefaultIdleBurstBytes     = 2048
	DefaultSRTT               = 500 * time.Millisecond
	DefaultRTTVAR             = 250 * time.Millisecond
	DefaultMinDetect          = 4 * time.Second
	DefaultMaxDetect          = 15 * time.Second
	DefaultStallEvictDuration = 15 * time.Second
	StallMinRateBytesPerSec   = 1024
)

// FrameType identifies the 16 Ember L2 frame types (0x00..0x0f).
type FrameType uint8

const (
	FrameWaste         FrameType = 0x00
	FrameTunnelInit    FrameType = 0x01
	FrameTunnelReady   FrameType = 0x02
	FramePaddingScheme FrameType = 0x03
	FrameOpen          FrameType = 0x04
	FrameOpenOk        FrameType = 0x05
	FrameData          FrameType = 0x06
	FrameAck           FrameType = 0x07
	FrameWindowUpdate  FrameType = 0x08
	FrameFin           FrameType = 0x09
	FrameReset         FrameType = 0x0a
	FramePing          FrameType = 0x0b
	FramePong          FrameType = 0x0c
	FrameTunnelGone    FrameType = 0x0d
	FrameTunnelReject  FrameType = 0x0e
	FrameSessionClose  FrameType = 0x0f
)

func (t FrameType) String() string {
	switch t {
	case FrameWaste:
		return "WASTE"
	case FrameTunnelInit:
		return "TUNNEL_INIT"
	case FrameTunnelReady:
		return "TUNNEL_READY"
	case FramePaddingScheme:
		return "PADDING_SCHEME"
	case FrameOpen:
		return "OPEN"
	case FrameOpenOk:
		return "OPEN_OK"
	case FrameData:
		return "DATA"
	case FrameAck:
		return "ACK"
	case FrameWindowUpdate:
		return "WINDOW_UPDATE"
	case FrameFin:
		return "FIN"
	case FrameReset:
		return "RESET"
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameTunnelGone:
		return "TUNNEL_GONE"
	case FrameTunnelReject:
		return "TUNNEL_REJECT"
	case FrameSessionClose:
		return "SESSION_CLOSE"
	default:
		return "UNKNOWN"
	}
}

// Priority returns the strict 3-tier write queue priority (0=P0, 1=P1, 2=P2).
func (t FrameType) Priority() uint8 {
	switch t {
	case FrameTunnelGone, FramePing, FramePong, FrameReset, FrameSessionClose, FrameTunnelReject:
		return 0
	case FrameAck, FrameWindowUpdate, FrameOpen, FrameOpenOk, FrameFin, FramePaddingScheme, FrameTunnelInit, FrameTunnelReady:
		return 1
	default: // FrameData, FrameWaste
		return 2
	}
}

// Direction indicates whether a frame is received on the server (C->S) or client (S->C).
type Direction uint8

const (
	DirClientToServer Direction = 1
	DirServerToClient Direction = 2
)

// ErrorCode defines standard Ember error codes (§5.3).
type ErrorCode uint16

const (
	ErrNoError           ErrorCode = 0x0000
	ErrProtocolError     ErrorCode = 0x0001
	ErrFlowControlError  ErrorCode = 0x0002
	ErrResourceLimit     ErrorCode = 0x0003
	ErrConnectRefused    ErrorCode = 0x0004
	ErrHostUnreachable   ErrorCode = 0x0005
	ErrConnectTimeout    ErrorCode = 0x0006
	ErrCancelled         ErrorCode = 0x0007
	ErrSessionNotFound   ErrorCode = 0x0008
	ErrSessionClosed     ErrorCode = 0x0009
	ErrTooManyTunnels    ErrorCode = 0x000a
	ErrDuplicateTunnelID ErrorCode = 0x000b
	ErrInternalError     ErrorCode = 0x000c
)

func (e ErrorCode) String() string {
	switch e {
	case ErrNoError:
		return "NO_ERROR"
	case ErrProtocolError:
		return "PROTOCOL_ERROR"
	case ErrFlowControlError:
		return "FLOW_CONTROL_ERROR"
	case ErrResourceLimit:
		return "RESOURCE_LIMIT"
	case ErrConnectRefused:
		return "CONNECT_REFUSED"
	case ErrHostUnreachable:
		return "HOST_UNREACHABLE"
	case ErrConnectTimeout:
		return "CONNECT_TIMEOUT"
	case ErrCancelled:
		return "CANCELLED"
	case ErrSessionNotFound:
		return "SESSION_NOT_FOUND"
	case ErrSessionClosed:
		return "SESSION_CLOSED"
	case ErrTooManyTunnels:
		return "TOO_MANY_TUNNELS"
	case ErrDuplicateTunnelID:
		return "DUPLICATE_TUNNEL_ID"
	case ErrInternalError:
		return "INTERNAL_ERROR"
	default:
		return "UNKNOWN_ERROR"
	}
}

// TunnelInitMode values.
const (
	TunnelModeNew  uint8 = 0x00
	TunnelModeBind uint8 = 0x01
)

// Open address types.
const (
	AddrTypeIPv4   uint8 = 0x01
	AddrTypeIPv6   uint8 = 0x02
	AddrTypeDomain uint8 = 0x03
)

// Ack flags.
const (
	AckFlagFin uint8 = 0x01
)
