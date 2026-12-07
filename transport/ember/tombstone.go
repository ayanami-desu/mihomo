package ember

import (
	"container/list"
	"math"
	"sort"
	"time"
)

type closedInterval struct {
	start uint64
	end   uint64
}

// ClosedIntervalSet compresses all closed odd stream_ids into disjoint sorted inclusive intervals [start, end] (§7.5).
type ClosedIntervalSet struct {
	intervals []closedInterval
}

// Add inserts an odd non-zero stream_id and merges adjacent odd intervals (a and a+2).
func (s *ClosedIntervalSet) Add(id uint64) {
	if id == 0 || (id&1) == 0 {
		return
	}
	n := len(s.intervals)
	// Find first interval with end >= id (or end + 2 >= id).
	idx := sort.Search(n, func(i int) bool {
		return s.intervals[i].end >= id
	})
	if idx < n && s.intervals[idx].start <= id {
		return // already contained
	}

	mergePrev := idx > 0 && s.intervals[idx-1].end <= math.MaxUint64-2 && s.intervals[idx-1].end+2 == id
	mergeNext := idx < n && id <= math.MaxUint64-2 && id+2 == s.intervals[idx].start

	switch {
	case mergePrev && mergeNext:
		s.intervals[idx-1].end = s.intervals[idx].end
		s.intervals = append(s.intervals[:idx], s.intervals[idx+1:]...)
	case mergePrev:
		s.intervals[idx-1].end = id
	case mergeNext:
		s.intervals[idx].start = id
	default:
		s.intervals = append(s.intervals, closedInterval{})
		copy(s.intervals[idx+1:], s.intervals[idx:])
		s.intervals[idx] = closedInterval{start: id, end: id}
	}
}

// Contains returns true if the odd stream_id is inside any closed interval.
func (s *ClosedIntervalSet) Contains(id uint64) bool {
	if id == 0 || (id&1) == 0 {
		return false
	}
	idx := sort.Search(len(s.intervals), func(i int) bool {
		return s.intervals[i].end >= id
	})
	return idx < len(s.intervals) && s.intervals[idx].start <= id
}

// IntervalCount returns the number of compressed intervals (for testing/metrics).
func (s *ClosedIntervalSet) IntervalCount() int {
	return len(s.intervals)
}

type CloseKind uint8

const (
	CloseKindFIN CloseKind = 1
	CloseKindRESET CloseKind = 2
)

// CloseEntry stores response metadata in RecentCloseCache (§7.5).
type CloseEntry struct {
	StreamID    uint64
	Kind        CloseKind
	RxFinalSize uint64
	ResetCode   ErrorCode
	ClosedAt    time.Time
}

// RecentCloseCache is a bounded LRU + TTL cache (default 2048 entries, TTL = maxVal(30s, detached_grace_ms)).
type RecentCloseCache struct {
	maxEntries int
	ttl        time.Duration
	ll         *list.List
	items      map[uint64]*list.Element
}

func NewRecentCloseCache(maxEntries int, ttl time.Duration) *RecentCloseCache {
	if maxEntries <= 0 {
		maxEntries = DefaultRecentCloseEntries
	}
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	return &RecentCloseCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		ll:         list.New(),
		items:      make(map[uint64]*list.Element, minVal(maxEntries, 256)),
	}
}

func (c *RecentCloseCache) Put(entry CloseEntry) {
	if elem, ok := c.items[entry.StreamID]; ok {
		elem.Value = entry
		c.ll.MoveToFront(elem)
		return
	}
	elem := c.ll.PushFront(entry)
	c.items[entry.StreamID] = elem
	for c.ll.Len() > c.maxEntries {
		back := c.ll.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(CloseEntry)
		delete(c.items, evicted.StreamID)
		c.ll.Remove(back)
	}
}

func (c *RecentCloseCache) Get(id uint64, now time.Time) (CloseEntry, bool) {
	elem, ok := c.items[id]
	if !ok {
		return CloseEntry{}, false
	}
	entry := elem.Value.(CloseEntry)
	if now.Sub(entry.ClosedAt) > c.ttl {
		delete(c.items, id)
		c.ll.Remove(elem)
		return CloseEntry{}, false
	}
	c.ll.MoveToFront(elem)
	return entry, true
}

// CloseTracker combines ClosedIntervalSet + RecentCloseCache + stateless FIN_ACK rate limiting (§7.5).
type CloseTracker struct {
	Intervals ClosedIntervalSet
	Recent    *RecentCloseCache

	// Simple token bucket for stateless FIN_ACK replies when only ClosedIntervalSet matches.
	rlLast   time.Time
	rlTokens float64
}

func NewCloseTracker(maxEntries int, ttl time.Duration) *CloseTracker {
	return &CloseTracker{
		Recent:   NewRecentCloseCache(maxEntries, ttl),
		rlLast:   time.Now(),
		rlTokens: 100,
	}
}

func (ct *CloseTracker) RecordClose(entry CloseEntry) {
	ct.Intervals.Add(entry.StreamID)
	ct.Recent.Put(entry)
}

// Lookup returns (entry, inRecent, inIntervalSet).
func (ct *CloseTracker) Lookup(id uint64, now time.Time) (CloseEntry, bool, bool) {
	if entry, ok := ct.Recent.Get(id, now); ok {
		return entry, true, true
	}
	if ct.Intervals.Contains(id) {
		return CloseEntry{}, false, true
	}
	return CloseEntry{}, false, false
}

// AllowStatelessFinAck enforces a relaxed rate limit (100/s burst 100) for stateless FIN_ACK replies.
func (ct *CloseTracker) AllowStatelessFinAck(now time.Time) bool {
	elapsed := now.Sub(ct.rlLast).Seconds()
	if elapsed > 0 {
		ct.rlTokens += elapsed * 100.0
		if ct.rlTokens > 100.0 {
			ct.rlTokens = 100.0
		}
		ct.rlLast = now
	}
	if ct.rlTokens < 1.0 {
		return false
	}
	ct.rlTokens -= 1.0
	return true
}
