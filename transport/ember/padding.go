package ember

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	MaxConnStop        = 16
	MaxStreamStop      = 8
	MaxSegmentsPerRule = 8
	MinIdleBurstMs     = 100
	MaxIdleBurstMs     = 10000
	MinRangeLen        = 24
	MaxRangeLen        = 4096
	MinC0RangeLen      = 140
)

const DefaultRuleText = "c0=220-480\n" +
	"c1=180-520,c,300-900,c,400-1100\n" +
	"c2=300-700,c,500-1200\n" +
	"c3=200-600,c,500-1200\n" +
	"c4=150-500,c,400-1000\n" +
	"c5=100-400,c,300-900\n" +
	"s0=260-640,c,400-1000\n" +
	"s1=300-900,c,500-1300\n" +
	"s2=200-700,c,400-1100"

const DefaultSchemeID uint64 = 0x99d141645b612c0e

var ErrInvalidPaddingRule = errors.New("ember: invalid padding rule set")

// PaddingSegment is either a length range [Min, Max] or an early-stop marker ("c").
type PaddingSegment struct {
	IsStop bool
	Min    uint16
	Max    uint16
}

// PickTarget chooses a uniform random length in [Min, Max].
func (s PaddingSegment) PickTarget() int {
	if s.IsStop {
		return 0
	}
	if s.Min >= s.Max {
		return int(s.Min)
	}
	span := uint32(s.Max-s.Min) + 1
	return int(s.Min) + int(CryptoRandUint32n(span))
}

// PaddingRule is an ordered list of segments for one c_i or s_i step.
type PaddingRule struct {
	Segments []PaddingSegment
}

// PaddingRuleSet represents the double-layer dynamic padding configuration (§4.2).
type PaddingRuleSet struct {
	SchemeID    uint64
	ConnStop    uint8
	StreamStop  uint8
	IdleBurstMs uint16
	RuleText    string

	ConnRules   [MaxConnStop]*PaddingRule
	StreamRules [MaxStreamStop]*PaddingRule
}

// DefaultPaddingRuleSet returns the built-in default rule set (scheme_id = 0x99d141645b612c0e).
func DefaultPaddingRuleSet() *PaddingRuleSet {
	rs, err := NewPaddingRuleSet(6, 3, 500, DefaultRuleText)
	if err != nil {
		panic("built-in default padding rule set invalid: " + err.Error())
	}
	return rs
}

// ComputeSchemeID computes the canonical 64-bit scheme_id per §4.2:
// u64_be(SHA-256(conn_stop[1B] || stream_stop[1B] || idle_burst_ms[2B BE] || rule_text)[0..8]).
func ComputeSchemeID(connStop, streamStop uint8, idleBurstMs uint16, ruleText string) uint64 {
	h := sha256.New()
	var hdr [4]byte
	hdr[0] = connStop
	hdr[1] = streamStop
	binary.BigEndian.PutUint16(hdr[2:4], idleBurstMs)
	h.Write(hdr[:])
	h.Write([]byte(ruleText))
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}

// NewPaddingRuleSet parses, validates, and builds a PaddingRuleSet with canonical scheme_id.
func NewPaddingRuleSet(connStop, streamStop uint8, idleBurstMs uint16, ruleText string) (*PaddingRuleSet, error) {
	rs := &PaddingRuleSet{
		ConnStop:    connStop,
		StreamStop:  streamStop,
		IdleBurstMs: idleBurstMs,
		RuleText:    ruleText,
	}
	if err := rs.parseAndValidate(); err != nil {
		return nil, err
	}
	rs.SchemeID = ComputeSchemeID(connStop, streamStop, idleBurstMs, ruleText)
	return rs, nil
}

// Encode serializes PaddingRuleSet into the PADDING_SCHEME frame body (15..2062 bytes).
func (rs *PaddingRuleSet) Encode() []byte {
	b := make([]byte, 14+len(rs.RuleText))
	binary.BigEndian.PutUint64(b[0:8], rs.SchemeID)
	b[8] = rs.ConnStop
	b[9] = rs.StreamStop
	binary.BigEndian.PutUint16(b[10:12], rs.IdleBurstMs)
	binary.BigEndian.PutUint16(b[12:14], uint16(len(rs.RuleText)))
	copy(b[14:], rs.RuleText)
	return b
}

// DecodePaddingRuleSet decodes and strictly validates a PADDING_SCHEME frame body.
func DecodePaddingRuleSet(b []byte) (*PaddingRuleSet, error) {
	if len(b) < 15 || len(b) > 14+MaxRuleTextLen {
		return nil, fmt.Errorf("%w: body length %d out of range", ErrInvalidPaddingRule, len(b))
	}
	schemeID := binary.BigEndian.Uint64(b[0:8])
	connStop := b[8]
	streamStop := b[9]
	idleBurstMs := binary.BigEndian.Uint16(b[10:12])
	textLen := int(binary.BigEndian.Uint16(b[12:14]))
	if textLen < 1 || textLen > MaxRuleTextLen || 14+textLen != len(b) {
		return nil, fmt.Errorf("%w: rule_text_len mismatch (%d vs %d)", ErrInvalidPaddingRule, textLen, len(b)-14)
	}
	ruleText := string(b[14:])
	rs, err := NewPaddingRuleSet(connStop, streamStop, idleBurstMs, ruleText)
	if err != nil {
		return nil, err
	}
	if rs.SchemeID != schemeID {
		return nil, fmt.Errorf("%w: scheme_id mismatch (got 0x%016x, computed 0x%016x)", ErrInvalidPaddingRule, schemeID, rs.SchemeID)
	}
	return rs, nil
}

func (rs *PaddingRuleSet) parseAndValidate() error {
	if rs.ConnStop > MaxConnStop {
		return fmt.Errorf("%w: conn_stop %d > %d", ErrInvalidPaddingRule, rs.ConnStop, MaxConnStop)
	}
	if rs.StreamStop > MaxStreamStop {
		return fmt.Errorf("%w: stream_stop %d > %d", ErrInvalidPaddingRule, rs.StreamStop, MaxStreamStop)
	}
	if rs.IdleBurstMs < MinIdleBurstMs || rs.IdleBurstMs > MaxIdleBurstMs {
		return fmt.Errorf("%w: idle_burst_ms %d out of [%d,%d]", ErrInvalidPaddingRule, rs.IdleBurstMs, MinIdleBurstMs, MaxIdleBurstMs)
	}
	if len(rs.RuleText) < 1 || len(rs.RuleText) > MaxRuleTextLen {
		return fmt.Errorf("%w: rule_text_len %d out of [1,%d]", ErrInvalidPaddingRule, len(rs.RuleText), MaxRuleTextLen)
	}
	if strings.ContainsRune(rs.RuleText, '\r') {
		return fmt.Errorf("%w: CR not allowed in rule_text", ErrInvalidPaddingRule)
	}
	if strings.HasPrefix(rs.RuleText, "\n") || strings.HasSuffix(rs.RuleText, "\n") {
		return fmt.Errorf("%w: leading or trailing newline not allowed", ErrInvalidPaddingRule)
	}

	lines := strings.Split(rs.RuleText, "\n")
	for _, line := range lines {
		if line == "" {
			return fmt.Errorf("%w: empty rule line", ErrInvalidPaddingRule)
		}
		eq := strings.IndexByte(line, '=')
		if eq < 2 || eq == len(line)-1 {
			return fmt.Errorf("%w: malformed rule %q", ErrInvalidPaddingRule, line)
		}
		lhs := line[:eq]
		rhs := line[eq+1:]

		prefix := lhs[0]
		if prefix != 'c' && prefix != 's' {
			return fmt.Errorf("%w: invalid prefix in %q", ErrInvalidPaddingRule, lhs)
		}
		idxStr := lhs[1:]
		idx, err := parseStrictUint(idxStr)
		if err != nil {
			return fmt.Errorf("%w: invalid index %q", ErrInvalidPaddingRule, lhs)
		}

		if prefix == 'c' {
			if idx >= uint64(rs.ConnStop) {
				return fmt.Errorf("%w: c%d >= conn_stop(%d)", ErrInvalidPaddingRule, idx, rs.ConnStop)
			}
			if rs.ConnRules[idx] != nil {
				return fmt.Errorf("%w: duplicate rule c%d", ErrInvalidPaddingRule, idx)
			}
		} else {
			if idx >= uint64(rs.StreamStop) {
				return fmt.Errorf("%w: s%d >= stream_stop(%d)", ErrInvalidPaddingRule, idx, rs.StreamStop)
			}
			if rs.StreamRules[idx] != nil {
				return fmt.Errorf("%w: duplicate rule s%d", ErrInvalidPaddingRule, idx)
			}
		}

		rawSegs := strings.Split(rhs, ",")
		if len(rawSegs) < 1 || len(rawSegs) > MaxSegmentsPerRule {
			return fmt.Errorf("%w: segment count %d out of [1,%d] in %q", ErrInvalidPaddingRule, len(rawSegs), MaxSegmentsPerRule, line)
		}

		isC0 := prefix == 'c' && idx == 0
		if isC0 && len(rawSegs) != 1 {
			return fmt.Errorf("%w: c0 must have exactly 1 range segment", ErrInvalidPaddingRule)
		}

		segs := make([]PaddingSegment, 0, len(rawSegs))
		for _, segStr := range rawSegs {
			if segStr == "c" {
				if isC0 {
					return fmt.Errorf("%w: c0 must not be early-stop 'c'", ErrInvalidPaddingRule)
				}
				segs = append(segs, PaddingSegment{IsStop: true})
				continue
			}
			dash := strings.IndexByte(segStr, '-')
			if dash <= 0 || dash == len(segStr)-1 || strings.IndexByte(segStr[dash+1:], '-') >= 0 {
				return fmt.Errorf("%w: malformed segment %q in %q", ErrInvalidPaddingRule, segStr, line)
			}
			lo, err1 := parseStrictUint(segStr[:dash])
			hi, err2 := parseStrictUint(segStr[dash+1:])
			if err1 != nil || err2 != nil {
				return fmt.Errorf("%w: malformed range %q in %q", ErrInvalidPaddingRule, segStr, line)
			}
			minAllowed := uint64(MinRangeLen)
			if isC0 {
				minAllowed = MinC0RangeLen
			}
			if lo < minAllowed || lo > hi || hi > MaxRangeLen {
				return fmt.Errorf("%w: range %d-%d out of [%d,%d] in %q", ErrInvalidPaddingRule, lo, hi, minAllowed, MaxRangeLen, line)
			}
			segs = append(segs, PaddingSegment{
				Min: uint16(lo),
				Max: uint16(hi),
			})
		}

		rule := &PaddingRule{Segments: segs}
		if prefix == 'c' {
			rs.ConnRules[idx] = rule
		} else {
			rs.StreamRules[idx] = rule
		}
	}

	if rs.ConnStop > 0 && rs.ConnRules[0] == nil {
		return fmt.Errorf("%w: conn_stop > 0 requires c0 rule", ErrInvalidPaddingRule)
	}
	return nil
}

// ComputeC0Padding computes non-underflowing padding_len for the first TLS record (c0).
// If actualLen >= targetLen, returns 0 (never underflows, never splits c0).
func (rs *PaddingRuleSet) ComputeC0Padding(actualLen int) uint16 {
	if rs == nil || rs.ConnStop == 0 || rs.ConnRules[0] == nil || len(rs.ConnRules[0].Segments) == 0 {
		return 0
	}
	target := rs.ConnRules[0].Segments[0].PickTarget()
	if actualLen >= target {
		return 0
	}
	pad := target - actualLen
	if pad > MaxFrameSize-FrameHeaderSize {
		pad = MaxFrameSize - FrameHeaderSize
	}
	return uint16(pad)
}

func parseStrictUint(s string) (uint64, error) {
	if len(s) == 0 {
		return 0, errors.New("empty")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

// CryptoRandUint32n returns a uniform cryptographically random uint32 in [0, n).
func CryptoRandUint32n(n uint32) uint32 {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	// Rejection sampling to avoid modulo bias.
	limit := ^uint32(0) - (^uint32(0) % n)
	for {
		_, _ = rand.Read(b[:])
		v := binary.BigEndian.Uint32(b[:])
		if v < limit {
			return v % n
		}
	}
}

// RandomPadding returns a random padding_len in [minPad, maxPad] inclusive.
func RandomPadding(minPad, maxPad uint16) uint16 {
	if minPad >= maxPad {
		return minPad
	}
	return minPad + uint16(CryptoRandUint32n(uint32(maxPad-minPad)+1))
}
