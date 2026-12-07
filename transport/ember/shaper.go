package ember

import (
	"io"
	"sync"
	"time"
)

type dataActivityEvent struct {
	at       time.Time
	streamID uint64
	bytes    int
}

// DataActivityTracker tracks recent outbound DATA bytes per stream to evaluate the
// stream-level idle-burst trigger (< 2048B by other streams in idle_burst_ms, §4.2).
// Control frames (PING/PONG/WASTE/ACK) are intentionally excluded so heartbeats never bypass s rules.
type DataActivityTracker struct {
	mu     sync.Mutex
	events []dataActivityEvent
	head   int
	count  int
}

func NewDataActivityTracker(capacity int) *DataActivityTracker {
	if capacity <= 0 {
		capacity = 512
	}
	return &DataActivityTracker{
		events: make([]dataActivityEvent, capacity),
	}
}

func (t *DataActivityTracker) Record(streamID uint64, dataBytes int, now time.Time) {
	if streamID == 0 || dataBytes <= 0 {
		return
	}
	t.mu.Lock()
	capLen := len(t.events)
	idx := (t.head + t.count) % capLen
	t.events[idx] = dataActivityEvent{at: now, streamID: streamID, bytes: dataBytes}
	if t.count < capLen {
		t.count++
	} else {
		t.head = (t.head + 1) % capLen
	}
	t.mu.Unlock()
}

// OtherStreamsBytes returns total DATA bytes sent by streams OTHER than streamID within window.
func (t *DataActivityTracker) OtherStreamsBytes(streamID uint64, window time.Duration, now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	capLen := len(t.events)
	cutoff := now.Add(-window)
	total := 0
	for i := 0; i < t.count; i++ {
		ev := t.events[(t.head+i)%capLen]
		if ev.at.Before(cutoff) {
			continue
		}
		if ev.streamID != streamID {
			total += ev.bytes
			if total >= DefaultIdleBurstBytes {
				return total
			}
		}
	}
	return total
}

// WriteShapedBatch writes frames to w following rule's segment plan (range / early-stop 'c').
// Each range segment is written in a separate w.Write() call so TLS record boundaries match the rule (§4.2).
// Anti-underflow: if actualLen >= target, 0 padding is added.
// Zero-delay: any remaining frames after all segments are immediately flushed in <=16 KiB chunks.
func WriteShapedBatch(w io.Writer, frames []*Frame, rule *PaddingRule) error {
	if rule == nil || len(rule.Segments) == 0 {
		return WriteCoalescedFrames(w, frames)
	}

	pending := make([]*Frame, len(frames))
	copy(pending, frames)

	var wireBuf []byte

	for _, seg := range rule.Segments {
		if seg.IsStop {
			if len(pending) == 0 {
				break
			}
			continue
		}

		target := seg.PickTarget()
		var segFrames []*Frame
		segBytes := 0

		for len(pending) > 0 && segBytes < target {
			f := pending[0]
			fw := f.WireSize()

			if segBytes+fw <= target {
				segFrames = append(segFrames, f)
				segBytes += fw
				pending = pending[1:]
				continue
			}

			// Next frame would exceed target.
			// If it's a DATA frame and we have room for header + >=1 byte body, split it cleanly!
			rem := target - segBytes
			if f.Type == FrameData && rem > FrameHeaderSize {
				splitBody := rem - FrameHeaderSize
				if splitBody < len(f.Body) {
					headFrame := &Frame{
						Type:     FrameData,
						StreamID: f.StreamID,
						Offset:   f.Offset,
						Body:     f.Body[:splitBody],
					}
					tailFrame := &Frame{
						Type:       FrameData,
						StreamID:   f.StreamID,
						Offset:     f.Offset + uint64(splitBody),
						Body:       f.Body[splitBody:],
						PaddingLen: f.PaddingLen,
					}
					segFrames = append(segFrames, headFrame)
					segBytes += headFrame.WireSize()
					pending[0] = tailFrame
					break
				}
			}

			// If nothing taken yet for this segment, take the whole frame (anti-underflow: 0 padding).
			if len(segFrames) == 0 {
				segFrames = append(segFrames, f)
				segBytes += fw
				pending = pending[1:]
			}
			break
		}

		// Pad segment up to target if segBytes < target.
		if len(segFrames) == 0 {
			// Emit standalone WASTE frame of size target.
			padLen := 0
			if target > FrameHeaderSize {
				padLen = target - FrameHeaderSize
			}
			if padLen > MaxDataBodySize {
				padLen = MaxDataBodySize
			}
			segFrames = append(segFrames, &Frame{
				Type:       FrameWaste,
				PaddingLen: uint16(padLen),
			})
		} else if segBytes < target {
			need := target - segBytes
			last := segFrames[len(segFrames)-1]
			room := MaxFrameSize - last.WireSize()
			add := minVal(need, room)
			if add > 0 {
				// Copy frame header metadata to avoid mutating caller's frame.
				cloned := *last
				cloned.PaddingLen += uint16(add)
				segFrames[len(segFrames)-1] = &cloned
				need -= add
			}
			for need >= FrameHeaderSize {
				pad := minVal(need-FrameHeaderSize, MaxDataBodySize)
				segFrames = append(segFrames, &Frame{
					Type:       FrameWaste,
					PaddingLen: uint16(pad),
				})
				need -= FrameHeaderSize + pad
			}
		}

		wireBuf = wireBuf[:0]
		for _, f := range segFrames {
			var err error
			wireBuf, err = f.Encode(wireBuf)
			if err != nil {
				return err
			}
		}
		if err := writeFull(w, wireBuf); err != nil {
			return err
		}
	}

	// Flush any remaining frames immediately (zero-delay red line).
	if len(pending) > 0 {
		return WriteCoalescedFrames(w, pending)
	}
	return nil
}

// WriteCoalescedFrames encodes and writes frames to w in coalesced writes.
func WriteCoalescedFrames(w io.Writer, frames []*Frame) error {
	_, err := WriteCoalescedFramesBuf(w, frames, nil)
	return err
}

// WriteCoalescedFramesBuf encodes and writes frames to w reusing wireBuf to eliminate hot-path allocations.
// Go's crypto/tls cleanly splits writes > 16384B into full 16 KiB TLS 1.3 records while feeding larger
// TSO/GSO bursts to the kernel socket buffer.
func WriteCoalescedFramesBuf(w io.Writer, frames []*Frame, wireBuf []byte) ([]byte, error) {
	if len(frames) == 0 {
		return wireBuf, nil
	}
	const maxCoalesceWrite = 64 * 1024
	if cap(wireBuf) < MaxFrameSize {
		wireBuf = make([]byte, 0, maxCoalesceWrite)
	}
	wireBuf = wireBuf[:0]
	for _, f := range frames {
		fw := f.WireSize()
		if len(wireBuf) > 0 && len(wireBuf)+fw > maxCoalesceWrite {
			if err := writeFull(w, wireBuf); err != nil {
				return wireBuf, err
			}
			wireBuf = wireBuf[:0]
		}
		var err error
		wireBuf, err = f.Encode(wireBuf)
		if err != nil {
			return wireBuf, err
		}
	}
	if len(wireBuf) > 0 {
		if err := writeFull(w, wireBuf); err != nil {
			return wireBuf, err
		}
	}
	return wireBuf, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
