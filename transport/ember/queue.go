package ember

import (
	"sync"
	"sync/atomic"
)

// QueuedFrame wraps a wire frame with priority and stream shaping metadata.
type QueuedFrame struct {
	Frame      *Frame
	Priority   uint8 // 0=P0, 1=P1, 2=P2
	StreamID   uint64
	StreamRule *PaddingRule // non-nil if this frame triggers a stream-level s_i rule
	WireBytes  int
}

// PriorityQueue implements the strict 3-tier write queue (P0 > P1 > P2) per Tunnel (§6.2),
// supporting both push-queued control frames (P0/P1) and pull-based zero-duplication P2 Stream
// round-robin scheduling so bulk streams never starve interactive streams or duplicate TX memory.
// Leaf lock: NEVER acquires Session.mu or Stream.mu.
type PriorityQueue struct {
	mu           sync.Mutex
	ctrlQueues   [2][]*QueuedFrame        // P0 and P1 strict FIFO
	p2ByStream   map[uint64][]*QueuedFrame // legacy/unit-test push P2 per-stream FIFO queues
	p2Order      []uint64                  // active stream IDs in push P2 round-robin order
	p2StreamMap  map[uint64]*Stream        // pull-based P2 ready streams (zero TX duplication)
	p2ReadyOrder []uint64                  // active stream IDs in pull P2 round-robin order
	p2Pending    map[uint64]int64          // queued TX bytes estimate per pull stream
	closed       bool
	notifyCh     chan struct{}
	closeCh      chan struct{}
	queuedBytes  atomic.Int64
	pendingBytes atomic.Int64
}

func NewPriorityQueue() *PriorityQueue {
	return &PriorityQueue{
		p2ByStream:  make(map[uint64][]*QueuedFrame),
		p2StreamMap: make(map[uint64]*Stream),
		p2Pending:   make(map[uint64]int64),
		notifyCh:    make(chan struct{}, 1),
		closeCh:     make(chan struct{}),
	}
}

func (pq *PriorityQueue) QueuedBytes() int64 {
	return pq.queuedBytes.Load() + pq.pendingBytes.Load()
}

// Enqueue adds one or more frames atomically to their respective priority tiers.
// Returns false if the queue has been closed/frozen.
func (pq *PriorityQueue) Enqueue(items ...*QueuedFrame) bool {
	if len(items) == 0 {
		return true
	}
	pq.mu.Lock()
	if pq.closed {
		pq.mu.Unlock()
		return false
	}
	pq.enqueueLocked(items...)
	pq.mu.Unlock()

	select {
	case pq.notifyCh <- struct{}{}:
	default:
	}
	return true
}

func (pq *PriorityQueue) enqueueLocked(items ...*QueuedFrame) {
	var added int64
	for _, item := range items {
		p := item.Priority
		if p > 2 {
			p = 2
		}
		item.WireBytes = item.Frame.WireSize()
		if p < 2 {
			pq.ctrlQueues[p] = append(pq.ctrlQueues[p], item)
		} else {
			sid := item.StreamID
			if len(pq.p2ByStream[sid]) == 0 {
				pq.p2Order = append(pq.p2Order, sid)
			}
			pq.p2ByStream[sid] = append(pq.p2ByStream[sid], item)
		}
		added += int64(item.WireBytes)
	}
	pq.queuedBytes.Add(added)
}

// MarkStreamReady registers a stream for pull-based P2 transmission and updates its pending TX estimate.
func (pq *PriorityQueue) MarkStreamReady(st *Stream, pendingBytes int64) bool {
	if st == nil {
		return false
	}
	if pendingBytes < 0 {
		pendingBytes = 0
	}
	pq.mu.Lock()
	if pq.closed {
		pq.mu.Unlock()
		return false
	}
	pq.markStreamReadyLocked(st, pendingBytes)
	pq.mu.Unlock()

	select {
	case pq.notifyCh <- struct{}{}:
	default:
	}
	return true
}

// EnqueueOpenAndReady atomically enqueues OPEN (P1) and marks st ready in P2 under one lock.
func (pq *PriorityQueue) EnqueueOpenAndReady(openQF *QueuedFrame, st *Stream, pendingBytes int64) bool {
	pq.mu.Lock()
	if pq.closed {
		pq.mu.Unlock()
		return false
	}
	if openQF != nil {
		pq.enqueueLocked(openQF)
	}
	if st != nil && pendingBytes > 0 {
		pq.markStreamReadyLocked(st, pendingBytes)
	}
	pq.mu.Unlock()

	select {
	case pq.notifyCh <- struct{}{}:
	default:
	}
	return true
}

func (pq *PriorityQueue) markStreamReadyLocked(st *Stream, pendingBytes int64) {
	sid := st.ID
	if _, exists := pq.p2StreamMap[sid]; !exists {
		pq.p2StreamMap[sid] = st
		pq.p2ReadyOrder = append(pq.p2ReadyOrder, sid)
	}
	old := pq.p2Pending[sid]
	pq.p2Pending[sid] = pendingBytes
	if pendingBytes != old {
		pq.pendingBytes.Add(pendingBytes - old)
	}
}

func (pq *PriorityQueue) removePullStreamLocked(streamID uint64) *Stream {
	st, ok := pq.p2StreamMap[streamID]
	if !ok {
		return nil
	}
	delete(pq.p2StreamMap, streamID)
	if old, hasP := pq.p2Pending[streamID]; hasP {
		if old != 0 {
			pq.pendingBytes.Add(-old)
		}
		delete(pq.p2Pending, streamID)
	}
	dst := pq.p2ReadyOrder[:0]
	for _, sid := range pq.p2ReadyOrder {
		if sid != streamID {
			dst = append(dst, sid)
		}
	}
	pq.p2ReadyOrder = dst
	return st
}

// RemoveStream atomically removes all queued frames and pull entries belonging to streamID.
func (pq *PriorityQueue) RemoveStream(streamID uint64) {
	if streamID == 0 {
		return
	}
	pq.mu.Lock()
	var removed int64
	for p := 0; p < 2; p++ {
		if len(pq.ctrlQueues[p]) == 0 {
			continue
		}
		dst := pq.ctrlQueues[p][:0]
		for _, item := range pq.ctrlQueues[p] {
			if item.StreamID == streamID {
				removed += int64(item.WireBytes)
				continue
			}
			dst = append(dst, item)
		}
		for i := len(dst); i < len(pq.ctrlQueues[p]); i++ {
			pq.ctrlQueues[p][i] = nil
		}
		pq.ctrlQueues[p] = dst
	}
	if q, ok := pq.p2ByStream[streamID]; ok {
		for _, item := range q {
			removed += int64(item.WireBytes)
		}
		delete(pq.p2ByStream, streamID)
		dst := pq.p2Order[:0]
		for _, sid := range pq.p2Order {
			if sid != streamID {
				dst = append(dst, sid)
			}
		}
		pq.p2Order = dst
	}
	pq.removePullStreamLocked(streamID)
	if removed > 0 {
		pq.queuedBytes.Add(-removed)
	}
	pq.mu.Unlock()
}

// CloseAndDrain permanently freezes the queue and discards all remaining items (§8.3 atomic freeze).
func (pq *PriorityQueue) CloseAndDrain() []*QueuedFrame {
	pq.mu.Lock()
	if pq.closed {
		pq.mu.Unlock()
		return nil
	}
	pq.closed = true
	var drained []*QueuedFrame
	for p := 0; p < 2; p++ {
		drained = append(drained, pq.ctrlQueues[p]...)
		pq.ctrlQueues[p] = nil
	}
	for _, sid := range pq.p2Order {
		drained = append(drained, pq.p2ByStream[sid]...)
	}
	clearMap(pq.p2ByStream)
	pq.p2Order = nil
	clearMap(pq.p2StreamMap)
	clearMap(pq.p2Pending)
	pq.p2ReadyOrder = nil
	pq.queuedBytes.Store(0)
	pq.pendingBytes.Store(0)
	close(pq.closeCh)
	pq.mu.Unlock()
	return drained
}

// PopBatch blocks until at least one push-queued frame is available (or queue closed), then pops
// a batch respecting strict P0 > P1 > P2 priority order up to maxBytes.
func (pq *PriorityQueue) PopBatch(maxBytes int) ([]*QueuedFrame, bool) {
	if maxBytes <= 0 {
		maxBytes = MaxFrameSize
	}
	for {
		pq.mu.Lock()
		if pq.closed {
			pq.mu.Unlock()
			return nil, false
		}
		batch := pq.popBatchLocked(maxBytes)
		if len(batch) > 0 {
			pq.mu.Unlock()
			return batch, true
		}
		pq.mu.Unlock()

		select {
		case <-pq.notifyCh:
		case <-pq.closeCh:
			return nil, false
		}
	}
}

// PopWork blocks until either push-queued frames OR a pull-ready stream is available.
// Used by Tunnel.writeLoop for zero-duplication TX pulling.
func (pq *PriorityQueue) PopWork(maxBytes int) (batch []*QueuedFrame, pullStream *Stream, pullBudget int, ok bool) {
	if maxBytes <= 0 {
		maxBytes = MaxFrameSize
	}
	for {
		pq.mu.Lock()
		if pq.closed {
			pq.mu.Unlock()
			return nil, nil, 0, false
		}
		batch, pullStream, pullBudget = pq.popWorkLocked(maxBytes)
		if len(batch) > 0 || pullStream != nil {
			pq.mu.Unlock()
			return batch, pullStream, pullBudget, true
		}
		pq.mu.Unlock()

		select {
		case <-pq.notifyCh:
		case <-pq.closeCh:
			return nil, nil, 0, false
		}
	}
}

func (pq *PriorityQueue) popWorkLocked(maxBytes int) (batch []*QueuedFrame, pullStream *Stream, pullBudget int) {
	// 1. Strict P0 > P1 > legacy push P2 first.
	if len(pq.ctrlQueues[0]) > 0 || len(pq.ctrlQueues[1]) > 0 || len(pq.p2Order) > 0 {
		first := pq.popOneLocked()
		if first == nil {
			return nil, nil, 0
		}
		batch = []*QueuedFrame{first}
		total := first.WireBytes

		// Coalesce OPEN + contiguous PREOPEN DATA when StreamRule != nil, or when single-stream uncontended.
		if first.Frame.Type == FrameOpen {
			sid := first.StreamID
			if st, ready := pq.p2StreamMap[sid]; ready && (first.StreamRule != nil ||
				(len(pq.ctrlQueues[0]) == 0 && len(pq.ctrlQueues[1]) == 0 && len(pq.p2ReadyOrder) == 1)) {
				pq.removePullStreamLocked(sid)
				budget := maxBytes - total
				if budget < 0 {
					budget = 0
				}
				return batch, st, budget
			}
			if first.StreamRule != nil {
				pq.coalesceLegacyOpenDataLocked(sid, maxBytes, &total, &batch)
				return batch, nil, 0
			}
		}

		if first.StreamRule != nil {
			return batch, nil, 0
		}

		effMax := maxBytes
		if (len(pq.p2Order) > 1 || len(pq.p2ReadyOrder) > 1) && effMax > MaxFrameSize {
			effMax = MaxFrameSize
		}

		for {
			next := pq.peekLocked()
			if next == nil || next.StreamRule != nil {
				break
			}
			if total+next.WireBytes > effMax {
				break
			}
			popped := pq.popOneLocked()
			batch = append(batch, popped)
			total += popped.WireBytes
		}
		return batch, nil, 0
	}

	// 2. Pull-based P2 round-robin across ready streams.
	for len(pq.p2ReadyOrder) > 0 {
		sid := pq.p2ReadyOrder[0]
		st := pq.removePullStreamLocked(sid)
		if st == nil {
			continue
		}
		budget := maxBytes
		if len(pq.p2ReadyOrder) > 0 && budget > MaxDataBodySize {
			// Competing streams on this tunnel: yield after 1 TLS DATA frame for fair RR interleaving.
			budget = MaxDataBodySize
		}
		return nil, st, budget
	}
	return nil, nil, 0
}

func (pq *PriorityQueue) coalesceLegacyOpenDataLocked(sid uint64, maxBytes int, total *int, batch *[]*QueuedFrame) {
	q := pq.p2ByStream[sid]
	if len(q) == 0 {
		return
	}
	take := 0
	for take < len(q) {
		item := q[take]
		if item.Frame.Type != FrameData || *total+item.WireBytes > maxBytes {
			break
		}
		*batch = append(*batch, item)
		*total += item.WireBytes
		pq.queuedBytes.Add(-int64(item.WireBytes))
		q[take] = nil
		take++
	}
	if take > 0 {
		remLen := len(q) - take
		if remLen == 0 {
			delete(pq.p2ByStream, sid)
			dst := pq.p2Order[:0]
			for _, id := range pq.p2Order {
				if id != sid {
					dst = append(dst, id)
				}
			}
			pq.p2Order = dst
		} else {
			copy(q[:remLen], q[take:])
			for i := remLen; i < len(q); i++ {
				q[i] = nil
			}
			pq.p2ByStream[sid] = q[:remLen]
		}
	}
}

func (pq *PriorityQueue) popBatchLocked(maxBytes int) []*QueuedFrame {
	first := pq.popOneLocked()
	if first == nil {
		return nil
	}
	batch := []*QueuedFrame{first}
	total := first.WireBytes

	// Special case: if first frame triggers a stream-level rule (e.g. OPEN with s0),
	// coalesce a contiguous FIFO prefix of immediately queued PREOPEN DATA for that same stream
	// so s0 shapes them together without ever reordering DATA offsets.
	if first.StreamRule != nil && first.Frame.Type == FrameOpen {
		pq.coalesceLegacyOpenDataLocked(first.StreamID, maxBytes, &total, &batch)
		return batch
	}

	// If first frame has its own stream shaping rule (s_i on DATA), shape it as its own burst.
	if first.StreamRule != nil {
		return batch
	}

	// When multiple streams are competing in P2 on the same tunnel, cap batch to 16 KiB so
	// interactive small streams interleave immediately; when <=1 stream is active, coalesce up to maxBytes (64 KiB).
	effMax := maxBytes
	if len(pq.p2Order) > 1 && effMax > MaxFrameSize {
		effMax = MaxFrameSize
	}

	for {
		next := pq.peekLocked()
		if next == nil || next.StreamRule != nil {
			break
		}
		if total+next.WireBytes > effMax {
			break
		}
		popped := pq.popOneLocked()
		batch = append(batch, popped)
		total += popped.WireBytes
	}
	return batch
}

func (pq *PriorityQueue) peekLocked() *QueuedFrame {
	for p := 0; p < 2; p++ {
		if len(pq.ctrlQueues[p]) > 0 {
			return pq.ctrlQueues[p][0]
		}
	}
	if len(pq.p2Order) > 0 {
		sid := pq.p2Order[0]
		if q := pq.p2ByStream[sid]; len(q) > 0 {
			return q[0]
		}
	}
	return nil
}

func (pq *PriorityQueue) popOneLocked() *QueuedFrame {
	for p := 0; p < 2; p++ {
		if len(pq.ctrlQueues[p]) > 0 {
			item := pq.ctrlQueues[p][0]
			pq.ctrlQueues[p][0] = nil
			pq.ctrlQueues[p] = pq.ctrlQueues[p][1:]
			if len(pq.ctrlQueues[p]) == 0 {
				pq.ctrlQueues[p] = pq.ctrlQueues[p][:0]
			}
			pq.queuedBytes.Add(-int64(item.WireBytes))
			return item
		}
	}
	for len(pq.p2Order) > 0 {
		sid := pq.p2Order[0]
		pq.p2Order = pq.p2Order[1:]
		q := pq.p2ByStream[sid]
		if len(q) == 0 {
			delete(pq.p2ByStream, sid)
			continue
		}
		item := q[0]
		q[0] = nil
		q = q[1:]
		if len(q) == 0 {
			delete(pq.p2ByStream, sid)
		} else {
			pq.p2ByStream[sid] = q
			// Rotate stream to back of round-robin ring so other streams get next turn!
			pq.p2Order = append(pq.p2Order, sid)
		}
		pq.queuedBytes.Add(-int64(item.WireBytes))
		return item
	}
	return nil
}
