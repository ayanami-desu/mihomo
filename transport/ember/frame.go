package ember

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode/utf8"
)

var (
	ErrFrameHeaderInvalid = errors.New("ember: invalid frame header")
	ErrFrameDirection     = errors.New("ember: invalid frame direction")
	ErrFrameBodyInvalid   = errors.New("ember: invalid frame body")
	ErrOpenSemantic       = errors.New("ember: invalid OPEN semantic fields")
)

// Frame represents a single Ember L2 wire frame (§5.1).
type Frame struct {
	Type       FrameType
	Flags      uint8
	Reserved   uint16
	StreamID   uint64
	Offset     uint64
	Body       []byte
	PaddingLen uint16
	PooledBody *[]byte // optional backing pool pointer for zero-alloc DATA frame recycling
}

// Release returns any pooled Body buffer back to the sync.Pool. Safe to call multiple times.
func (f *Frame) Release() {
	if f != nil && f.PooledBody != nil {
		PutDataBuf(f.PooledBody)
		f.PooledBody = nil
		f.Body = nil
	}
}

// WireSize returns the total encoded byte length of the frame.
func (f *Frame) WireSize() int {
	return FrameHeaderSize + len(f.Body) + int(f.PaddingLen)
}

// Encode appends the encoded frame bytes to dst and returns the extended slice.
// Padding bytes are zero-filled (receiver MUST ignore padding content per §4.1).
func (f *Frame) Encode(dst []byte) ([]byte, error) {
	if len(f.Body) > MaxDataBodySize {
		return nil, fmt.Errorf("%w: body too large (%d)", ErrFrameHeaderInvalid, len(f.Body))
	}
	total := FrameHeaderSize + len(f.Body) + int(f.PaddingLen)
	if total < FrameHeaderSize || total > MaxFrameSize {
		return nil, fmt.Errorf("%w: total frame size %d out of range", ErrFrameHeaderInvalid, total)
	}
	start := len(dst)
	if cap(dst)-start < total {
		grown := make([]byte, start+total)
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:start+total]
	}
	b := dst[start : start+total]
	b[0] = uint8(f.Type)
	b[1] = 0 // flags MUST be 0
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint64(b[4:12], f.StreamID)
	binary.BigEndian.PutUint64(b[12:20], f.Offset)
	binary.BigEndian.PutUint16(b[20:22], uint16(len(f.Body)))
	binary.BigEndian.PutUint16(b[22:24], f.PaddingLen)
	copy(b[24:24+len(f.Body)], f.Body)
	if f.PaddingLen > 0 {
		clearBytes(b[24+len(f.Body):])
	}
	return dst, nil
}

// ValidateHeader checks all header invariants BEFORE allocating body/padding memory (§1.1, §5.1, §5.2).
func ValidateHeader(hdr [FrameHeaderSize]byte, dir Direction) (ft FrameType, streamID, offset uint64, bodyLen, padLen uint16, err error) {
	ft = FrameType(hdr[0])
	flags := hdr[1]
	reserved := binary.BigEndian.Uint16(hdr[2:4])
	streamID = binary.BigEndian.Uint64(hdr[4:12])
	offset = binary.BigEndian.Uint64(hdr[12:20])
	bodyLen = binary.BigEndian.Uint16(hdr[20:22])
	padLen = binary.BigEndian.Uint16(hdr[22:24])

	if flags != 0 || reserved != 0 {
		return 0, 0, 0, 0, 0, fmt.Errorf("%w: non-zero flags(%d) or reserved(%d)", ErrFrameHeaderInvalid, flags, reserved)
	}
	total := int(FrameHeaderSize) + int(bodyLen) + int(padLen)
	if total < FrameHeaderSize || total > MaxFrameSize {
		return 0, 0, 0, 0, 0, fmt.Errorf("%w: total frame length %d > %d", ErrFrameHeaderInvalid, total, MaxFrameSize)
	}

	isOddStream := streamID != 0 && (streamID&1) == 1

	switch ft {
	case FrameWaste:
		if streamID != 0 || offset != 0 || bodyLen != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid WASTE header", ErrFrameHeaderInvalid)
		}
	case FrameTunnelInit:
		if dir != DirClientToServer {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: TUNNEL_INIT must be C->S", ErrFrameDirection)
		}
		if streamID != 0 || offset != 0 || bodyLen != 56 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid TUNNEL_INIT header", ErrFrameHeaderInvalid)
		}
	case FrameTunnelReady:
		if dir != DirServerToClient {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: TUNNEL_READY must be S->C", ErrFrameDirection)
		}
		if streamID != 0 || offset != 0 || bodyLen != 32 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid TUNNEL_READY header", ErrFrameHeaderInvalid)
		}
	case FramePaddingScheme:
		if dir != DirServerToClient {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: PADDING_SCHEME must be S->C", ErrFrameDirection)
		}
		if streamID != 0 || offset != 0 || bodyLen < 15 || bodyLen > 2062 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid PADDING_SCHEME header", ErrFrameHeaderInvalid)
		}
	case FrameOpen:
		if dir != DirClientToServer {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: OPEN must be C->S", ErrFrameDirection)
		}
		if !isOddStream || offset != 0 || bodyLen < 15 || bodyLen > 267 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid OPEN header", ErrFrameHeaderInvalid)
		}
	case FrameOpenOk:
		if dir != DirServerToClient {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: OPEN_OK must be S->C", ErrFrameDirection)
		}
		if !isOddStream || offset != 0 || bodyLen != 8 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid OPEN_OK header", ErrFrameHeaderInvalid)
		}
	case FrameData:
		if !isOddStream || bodyLen < 1 || bodyLen > MaxDataBodySize {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid DATA header", ErrFrameHeaderInvalid)
		}
	case FrameAck:
		if !isOddStream || bodyLen != 4 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid ACK header", ErrFrameHeaderInvalid)
		}
	case FrameWindowUpdate:
		if !isOddStream || bodyLen != 8 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid WINDOW_UPDATE header", ErrFrameHeaderInvalid)
		}
	case FrameFin:
		if !isOddStream || bodyLen != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid FIN header", ErrFrameHeaderInvalid)
		}
	case FrameReset:
		if !isOddStream || offset != 0 || bodyLen < 4 || bodyLen > 260 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid RESET header", ErrFrameHeaderInvalid)
		}
	case FramePing, FramePong:
		if streamID != 0 || bodyLen != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid %s header", ErrFrameHeaderInvalid, ft)
		}
	case FrameTunnelGone:
		if streamID != 0 || bodyLen != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid TUNNEL_GONE header", ErrFrameHeaderInvalid)
		}
	case FrameTunnelReject:
		if dir != DirServerToClient {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: TUNNEL_REJECT must be S->C", ErrFrameDirection)
		}
		if streamID != 0 || offset != 0 || bodyLen < 4 || bodyLen > 260 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid TUNNEL_REJECT header", ErrFrameHeaderInvalid)
		}
	case FrameSessionClose:
		if streamID != 0 || offset != 0 || bodyLen < 4 || bodyLen > 260 {
			return 0, 0, 0, 0, 0, fmt.Errorf("%w: invalid SESSION_CLOSE header", ErrFrameHeaderInvalid)
		}
	default:
		return 0, 0, 0, 0, 0, fmt.Errorf("%w: unknown frame type 0x%02x", ErrFrameHeaderInvalid, uint8(ft))
	}
	return ft, streamID, offset, bodyLen, padLen, nil
}

// ReadFrame reads, validates, and returns the next frame from r.
// Padding bytes are read and discarded without checking their contents (§4.1).
func ReadFrame(r io.Reader, dir Direction, scratch []byte) (*Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	ft, streamID, offset, bodyLen, padLen, err := ValidateHeader(hdr, dir)
	if err != nil {
		return nil, err
	}
	var body []byte
	var pooledBody *[]byte
	if bodyLen > 0 {
		if ft == FrameData {
			pooledBody = GetDataBuf()
			body = (*pooledBody)[:bodyLen]
		} else {
			body = make([]byte, bodyLen)
		}
		if _, err := io.ReadFull(r, body); err != nil {
			if pooledBody != nil {
				PutDataBuf(pooledBody)
			}
			return nil, err
		}
	}
	if padLen > 0 {
		rem := int(padLen)
		buf := scratch
		if len(buf) == 0 {
			buf = make([]byte, minVal(rem, 4096))
		}
		for rem > 0 {
			chunk := minVal(rem, len(buf))
			if _, err := io.ReadFull(r, buf[:chunk]); err != nil {
				if pooledBody != nil {
					PutDataBuf(pooledBody)
				}
				return nil, err
			}
			rem -= chunk
		}
	}
	return &Frame{
		Type:       ft,
		StreamID:   streamID,
		Offset:     offset,
		Body:       body,
		PaddingLen: padLen,
		PooledBody: pooledBody,
	}, nil
}

// TunnelInit represents the 56-byte TUNNEL_INIT body (§6.1).
type TunnelInit struct {
	Mode            uint8
	TunnelID        uint64
	AttemptID       [AttemptIDSize]byte
	SessionID       [SessionIDSize]byte
	PaddingSchemeID uint64
	MaxTunnelsHint  uint16
}

func (ti *TunnelInit) Encode() []byte {
	b := make([]byte, 56)
	b[0] = ti.Mode
	// b[1:4] reserved = 0
	binary.BigEndian.PutUint64(b[4:12], ti.TunnelID)
	copy(b[12:28], ti.AttemptID[:])
	copy(b[28:44], ti.SessionID[:])
	binary.BigEndian.PutUint64(b[44:52], ti.PaddingSchemeID)
	binary.BigEndian.PutUint16(b[52:54], ti.MaxTunnelsHint)
	// b[54:56] reserved2 = 0
	return b
}

func DecodeTunnelInit(b []byte) (TunnelInit, error) {
	var ti TunnelInit
	if len(b) != 56 {
		return ti, fmt.Errorf("%w: TUNNEL_INIT length %d != 56", ErrFrameBodyInvalid, len(b))
	}
	if b[1] != 0 || b[2] != 0 || b[3] != 0 || binary.BigEndian.Uint16(b[54:56]) != 0 {
		return ti, fmt.Errorf("%w: TUNNEL_INIT non-zero reserved field", ErrFrameBodyInvalid)
	}
	ti.Mode = b[0]
	ti.TunnelID = binary.BigEndian.Uint64(b[4:12])
	copy(ti.AttemptID[:], b[12:28])
	copy(ti.SessionID[:], b[28:44])
	ti.PaddingSchemeID = binary.BigEndian.Uint64(b[44:52])
	ti.MaxTunnelsHint = binary.BigEndian.Uint16(b[52:54])

	if ti.TunnelID == 0 {
		return ti, fmt.Errorf("%w: TUNNEL_INIT tunnel_id == 0", ErrFrameBodyInvalid)
	}
	switch ti.Mode {
	case TunnelModeNew:
		if isAllZero(ti.AttemptID[:]) || !isAllZero(ti.SessionID[:]) {
			return ti, fmt.Errorf("%w: NEW mode requires non-zero attempt_id and zero session_id", ErrFrameBodyInvalid)
		}
	case TunnelModeBind:
		if !isAllZero(ti.AttemptID[:]) || isAllZero(ti.SessionID[:]) {
			return ti, fmt.Errorf("%w: BIND mode requires zero attempt_id and non-zero session_id", ErrFrameBodyInvalid)
		}
	default:
		return ti, fmt.Errorf("%w: unknown TUNNEL_INIT mode 0x%02x", ErrFrameBodyInvalid, ti.Mode)
	}
	return ti, nil
}

// TunnelReady represents the 64-byte TUNNEL_READY body (§6.1, §6.3).
// TunnelReady represents the Ember TUNNEL_READY body (32 bytes, §6.1).
type TunnelReady struct {
	SessionID        [SessionIDSize]byte
	TunnelID         uint64
	DetachedGraceMs  uint32
	PreopenSendLimit uint32 // 0 => default 65536; non-zero clamped to [65536, 4 MiB]
}

func (tr *TunnelReady) Encode() []byte {
	b := make([]byte, 32)
	copy(b[0:16], tr.SessionID[:])
	binary.BigEndian.PutUint64(b[16:24], tr.TunnelID)
	binary.BigEndian.PutUint32(b[24:28], tr.DetachedGraceMs)
	binary.BigEndian.PutUint32(b[28:32], tr.PreopenSendLimit)
	return b
}

// EffectivePreopenLimit returns the clamped negotiable preopen send limit in [65536, 4 MiB].
func (tr TunnelReady) EffectivePreopenLimit() int {
	if tr.PreopenSendLimit == 0 || tr.PreopenSendLimit < PreopenSendLimit {
		return PreopenSendLimit
	}
	if tr.PreopenSendLimit > MaxPreopenSendLimit {
		return MaxPreopenSendLimit
	}
	return int(tr.PreopenSendLimit)
}

func DecodeTunnelReady(b []byte) (TunnelReady, error) {
	var tr TunnelReady
	if len(b) != 32 {
		return tr, fmt.Errorf("%w: TUNNEL_READY length %d != 32", ErrFrameBodyInvalid, len(b))
	}
	copy(tr.SessionID[:], b[0:16])
	tr.TunnelID = binary.BigEndian.Uint64(b[16:24])
	tr.DetachedGraceMs = binary.BigEndian.Uint32(b[24:28])
	tr.PreopenSendLimit = binary.BigEndian.Uint32(b[28:32])
	if isAllZero(tr.SessionID[:]) || tr.TunnelID == 0 {
		return tr, fmt.Errorf("%w: TUNNEL_READY zero session_id or tunnel_id", ErrFrameBodyInvalid)
	}
	return tr, nil
}

// Open represents the OPEN body (§7.2).
type Open struct {
	AddrType            uint8
	Port                uint16
	InitialReceiveLimit uint64
	Addr                []byte
}

func (o *Open) Equal(other Open) bool {
	if o.AddrType != other.AddrType || o.Port != other.Port || o.InitialReceiveLimit != other.InitialReceiveLimit || len(o.Addr) != len(other.Addr) {
		return false
	}
	for i := range o.Addr {
		if o.Addr[i] != other.Addr[i] {
			return false
		}
	}
	return true
}

func (o *Open) TargetHostPort() string {
	switch o.AddrType {
	case AddrTypeIPv4:
		return net.JoinHostPort(net.IP(o.Addr).String(), fmt.Sprintf("%d", o.Port))
	case AddrTypeIPv6:
		return net.JoinHostPort(net.IP(o.Addr).String(), fmt.Sprintf("%d", o.Port))
	case AddrTypeDomain:
		return net.JoinHostPort(string(o.Addr), fmt.Sprintf("%d", o.Port))
	default:
		return ""
	}
}

func (o *Open) Encode() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 14+len(o.Addr))
	b[0] = o.AddrType
	b[1] = 0 // reserved
	binary.BigEndian.PutUint16(b[2:4], o.Port)
	binary.BigEndian.PutUint64(b[4:12], o.InitialReceiveLimit)
	binary.BigEndian.PutUint16(b[12:14], uint16(len(o.Addr)))
	copy(b[14:], o.Addr)
	return b, nil
}

// TargetHost returns the host/IP string without port.
func (o *Open) TargetHost() string {
	switch o.AddrType {
	case AddrTypeIPv4, AddrTypeIPv6:
		return net.IP(o.Addr).String()
	case AddrTypeDomain:
		return string(o.Addr)
	default:
		return ""
	}
}

// OpenFromHostPort constructs an Open request from a host/IP string and port.
func OpenFromHostPort(host string, port uint16) Open {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return Open{AddrType: AddrTypeIPv4, Port: port, Addr: append([]byte(nil), ip4...)}
		}
		return Open{AddrType: AddrTypeIPv6, Port: port, Addr: append([]byte(nil), ip.To16()...)}
	}
	return Open{AddrType: AddrTypeDomain, Port: port, Addr: []byte(host)}
}

func isUOTMagicDomain(addr []byte) bool {
	s := string(addr)
	return s == "sp.v2.udp-over-tcp.arpa" || s == "sp.udp-over-tcp.arpa"
}

func (o *Open) Validate() error {
	if o.Port == 0 && !(o.AddrType == AddrTypeDomain && isUOTMagicDomain(o.Addr)) {
		return fmt.Errorf("%w: port == 0", ErrOpenSemantic)
	}
	if o.InitialReceiveLimit < MinInitialWindow {
		return fmt.Errorf("%w: initial_receive_limit %d < %d", ErrOpenSemantic, o.InitialReceiveLimit, MinInitialWindow)
	}
	switch o.AddrType {
	case AddrTypeIPv4:
		if len(o.Addr) != 4 {
			return fmt.Errorf("%w: IPv4 addr_len %d != 4", ErrOpenSemantic, len(o.Addr))
		}
	case AddrTypeIPv6:
		if len(o.Addr) != 16 {
			return fmt.Errorf("%w: IPv6 addr_len %d != 16", ErrOpenSemantic, len(o.Addr))
		}
	case AddrTypeDomain:
		if err := ValidateDomainALabel(o.Addr); err != nil {
			return fmt.Errorf("%w: %v", ErrOpenSemantic, err)
		}
	default:
		return fmt.Errorf("%w: unknown addr_type 0x%02x", ErrOpenSemantic, o.AddrType)
	}
	return nil
}

// DecodeOpen parses an OPEN body. Returns ErrFrameBodyInvalid if structural length
// doesn't match body_len, or ErrOpenSemantic if semantic fields violate §7.2 (so
// server responds with Stream RESET(PROTOCOL_ERROR)).
func DecodeOpen(b []byte) (Open, error) {
	var o Open
	if len(b) < 15 || len(b) > 267 {
		return o, fmt.Errorf("%w: OPEN body length %d out of range", ErrFrameBodyInvalid, len(b))
	}
	addrLen := int(binary.BigEndian.Uint16(b[12:14]))
	if 14+addrLen != len(b) {
		return o, fmt.Errorf("%w: OPEN addr_len mismatch (%d vs %d)", ErrOpenSemantic, 14+addrLen, len(b))
	}
	if b[1] != 0 {
		return o, fmt.Errorf("%w: OPEN reserved != 0", ErrOpenSemantic)
	}
	o.AddrType = b[0]
	o.Port = binary.BigEndian.Uint16(b[2:4])
	o.InitialReceiveLimit = binary.BigEndian.Uint64(b[4:12])
	o.Addr = make([]byte, addrLen)
	copy(o.Addr, b[14:])
	if err := o.Validate(); err != nil {
		return o, err
	}
	return o, nil
}

// ValidateDomainALabel enforces §7.2: pure lowercase ASCII IDNA A-label, no trailing dot,
// no NUL, no whitespace, no IP literal, length 1..253.
func ValidateDomainALabel(addr []byte) error {
	if len(addr) < 1 || len(addr) > 253 {
		return errors.New("domain length must be 1..253")
	}
	s := string(addr)
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return errors.New("domain must not start or end with dot")
	}
	if net.ParseIP(s) != nil {
		return errors.New("domain must not be an IP literal")
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) < 1 || len(lbl) > 63 {
			return errors.New("invalid domain label length")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return errors.New("domain label must not start or end with hyphen")
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("invalid domain character 0x%02x", c)
			}
		}
	}
	// Reject all-numeric last label (e.g. IPv4-like / RFC 1123 TLD rule).
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return errors.New("domain TLD must not be all numeric")
	}
	return nil
}

// OpenOk represents the 8-byte OPEN_OK body (§7.2).
type OpenOk struct {
	InitialReceiveLimit uint64
}

func (ok OpenOk) Encode() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, ok.InitialReceiveLimit)
	return b
}

func DecodeOpenOk(b []byte) (OpenOk, error) {
	if len(b) != 8 {
		return OpenOk{}, fmt.Errorf("%w: OPEN_OK length %d != 8", ErrFrameBodyInvalid, len(b))
	}
	lim := binary.BigEndian.Uint64(b)
	if lim < MinInitialWindow {
		return OpenOk{}, fmt.Errorf("%w: OPEN_OK initial_receive_limit %d < %d", ErrFrameBodyInvalid, lim, MinInitialWindow)
	}
	return OpenOk{InitialReceiveLimit: lim}, nil
}

// Ack represents the 4-byte ACK body (§7.3).
type Ack struct {
	Flags uint8
}

func (a Ack) IsFinAck() bool {
	return (a.Flags & AckFlagFin) != 0
}

func (a Ack) Encode() []byte {
	return []byte{a.Flags, 0, 0, 0}
}

func DecodeAck(b []byte) (Ack, error) {
	if len(b) != 4 {
		return Ack{}, fmt.Errorf("%w: ACK length %d != 4", ErrFrameBodyInvalid, len(b))
	}
	if (b[0]&^AckFlagFin) != 0 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return Ack{}, fmt.Errorf("%w: ACK non-zero reserved flags/bytes", ErrFrameBodyInvalid)
	}
	return Ack{Flags: b[0]}, nil
}

// WindowUpdate represents the 8-byte WINDOW_UPDATE body (§7.3).
type WindowUpdate struct {
	DeliveredOffset uint64
}

func (w WindowUpdate) Encode() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, w.DeliveredOffset)
	return b
}

func DecodeWindowUpdate(b []byte) (WindowUpdate, error) {
	if len(b) != 8 {
		return WindowUpdate{}, fmt.Errorf("%w: WINDOW_UPDATE length %d != 8", ErrFrameBodyInvalid, len(b))
	}
	return WindowUpdate{DeliveredOffset: binary.BigEndian.Uint64(b)}, nil
}

// ErrorBody represents the shared error payload for RESET, TUNNEL_REJECT, and SESSION_CLOSE (§5.3).
type ErrorBody struct {
	Code   ErrorCode
	Reason string
}

func (e ErrorBody) Encode() []byte {
	r := []byte(e.Reason)
	if len(r) > MaxReasonLen {
		r = r[:MaxReasonLen]
	}
	b := make([]byte, 4+len(r))
	binary.BigEndian.PutUint16(b[0:2], uint16(e.Code))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r)))
	copy(b[4:], r)
	return b
}

func DecodeErrorBody(b []byte) (ErrorBody, error) {
	if len(b) < 4 || len(b) > 4+MaxReasonLen {
		return ErrorBody{}, fmt.Errorf("%w: ErrorBody length %d out of range", ErrFrameBodyInvalid, len(b))
	}
	code := ErrorCode(binary.BigEndian.Uint16(b[0:2]))
	rlen := int(binary.BigEndian.Uint16(b[2:4]))
	if rlen > MaxReasonLen || 4+rlen != len(b) {
		return ErrorBody{}, fmt.Errorf("%w: ErrorBody reason_len mismatch (%d vs %d)", ErrFrameBodyInvalid, rlen, len(b)-4)
	}
	// §5.3: Invalid UTF-8 bytes MUST be replaced with U+FFFD for logging, never treated as protocol error.
	reason := strings.ToValidUTF8(string(b[4:]), string(utf8.RuneError))
	return ErrorBody{Code: code, Reason: reason}, nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
