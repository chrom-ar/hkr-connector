// Package tally counts what the toolbox's fence logged, per key, between
// two reports to HKr. It holds at most a fixed number of keys; past the cap,
// it still counts, in one overflow. Items that could not be sent are kept
// for the next report, under the same cap, so nothing goes unreported.
package tally

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// pageBytes keeps a report frame's header, where its items travel, under
// frame.MaxHeader (64 KiB), with room for the rest of the header.
const pageBytes = 60 << 10

// Pages splits items into frames' worth, by their encoded size: the
// toolbox decides how long an address or a run id makes an item.
func Pages(items []map[string]any) [][]map[string]any {
	var pages [][]map[string]any
	var page []map[string]any
	size := 0
	for _, it := range items {
		raw, _ := json.Marshal(it)
		if len(page) > 0 && size+len(raw)+1 > pageBytes {
			pages = append(pages, page)
			page, size = nil, 0
		}
		page = append(page, it)
		size += len(raw) + 1
	}
	if len(page) > 0 {
		pages = append(pages, page)
	}
	return pages
}

// Count is how often, and between when, something was seen.
type Count struct {
	N           int
	First, Last time.Time
}

func (c *Count) bump(at time.Time) { c.Add(Count{N: 1, First: at, Last: at}) }

// Add merges o into c.
func (c *Count) Add(o Count) {
	if o.N <= 0 {
		return
	}
	if c.N == 0 || o.First.Before(c.First) {
		c.First = o.First
	}
	if o.Last.After(c.Last) {
		c.Last = o.Last
	}
	c.N += o.N
}

// countOf reads the count an item carries, as item builders write it; one
// it cannot read counts once, now.
func countOf(it map[string]any) Count {
	n, _ := it["count"].(int)
	first, err1 := time.Parse(time.RFC3339Nano, fmt.Sprint(it["first_seen_at"]))
	last, err2 := time.Parse(time.RFC3339Nano, fmt.Sprint(it["last_seen_at"]))
	if n <= 0 || err1 != nil || err2 != nil {
		now := time.Now()
		return Count{N: max(n, 1), First: now, Last: now}
	}
	return Count{N: n, First: first, Last: last}
}

// Stamps are the count's times as HKr reads them.
func (c Count) Stamps() (first, last string) {
	return c.First.UTC().Format(time.RFC3339Nano), c.Last.UTC().Format(time.RFC3339Nano)
}

// Entry is one key's count, with the first value added under it.
type Entry[K comparable, V any] struct {
	Key    K
	Sample V
	Count
}

// Tally counts per key K, keeping the first V added under each.
type Tally[K comparable, V any] struct {
	max int

	mu       sync.Mutex
	seen     map[K]*Entry[K, V]
	order    []K
	overflow Count
	queued   []map[string]any
}

// New holds at most max keys.
func New[K comparable, V any](max int) *Tally[K, V] {
	return &Tally[K, V]{max: max, seen: map[K]*Entry[K, V]{}}
}

// Add counts k, seen at at.
func (t *Tally[K, V]) Add(k K, sample V, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.seen[k]
	if e == nil {
		if len(t.seen) >= t.max {
			t.overflow.bump(at)
			return
		}
		e = &Entry[K, V]{Key: k, Sample: sample}
		t.seen[k] = e
		t.order = append(t.order, k)
	}
	e.bump(at)
}

// Flush returns the requeued items, then each key's count in the order first
// seen, then the overflow, and starts over.
func (t *Tally[K, V]) Flush() (queued []map[string]any, entries []Entry[K, V], overflow Count) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range t.order {
		entries = append(entries, *t.seen[k])
	}
	queued, overflow = t.queued, t.overflow
	t.seen, t.order, t.overflow, t.queued = map[K]*Entry[K, V]{}, nil, Count{}, nil
	return queued, entries, overflow
}

// Requeue keeps items that could not be sent for the next flush, up to the
// cap; past it their counts and times go to the overflow.
func (t *Tally[K, V]) Requeue(items []map[string]any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, it := range items {
		if len(t.queued) >= t.max {
			t.overflow.Add(countOf(it))
			continue
		}
		t.queued = append(t.queued, it)
	}
}
