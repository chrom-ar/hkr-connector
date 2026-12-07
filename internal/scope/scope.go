// Package scope is what the connector may reach while HKr's exclusions
// change under it. A run in progress is only ever narrowed: an exclusion
// added in HKr reaches its fence at once, while one removed waits for the
// next run, so scope never widens under a running agent.
package scope

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// Discover computes the boundary for a set of exclusions.
type Discover func(exclusions []netip.Prefix) boundary.Boundary

// Scope holds HKr's exclusions and the run in progress, if any.
type Scope struct {
	discover Discover

	mu        sync.Mutex
	requested []string
	inRun     bool
	// running are the exclusions in force on the run in progress: every
	// one requested since it started.
	running []netip.Prefix
	// segments are the run's when it started: the host's addresses come
	// from DHCP and router advertisements, which any LAN host can send, so
	// a run never gains a segment, nor a wider one.
	segments []netip.Prefix
}

// New starts from requested, the exclusions HKr last sent.
func New(requested []string, discover Discover) *Scope {
	return &Scope{discover: discover, requested: slices.Clone(requested)}
}

// Requested is what HKr last sent, verbatim.
func (s *Scope) Requested() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requested)
}

// Next is the boundary a new run gets.
func (s *Scope) Next() boundary.Boundary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.discover(parse(s.requested))
}

// Enforced is the boundary in force now: the run's while one is running.
func (s *Scope) Enforced() boundary.Boundary {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inRun {
		b := s.discover(s.running)
		b.Segments = within(b.Segments, s.segments)
		return b
	}
	return s.discover(parse(s.requested))
}

// within is what of now lies inside the segments a run started with.
func within(now, start []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range now {
		for _, q := range start {
			if !p.Overlaps(q) {
				continue
			}
			narrower := p
			if q.Bits() > p.Bits() {
				narrower = q
			}
			if !slices.Contains(out, narrower) {
				out = append(out, narrower)
			}
		}
	}
	return out
}

// BeginRun fixes the boundary of a run starting now.
func (s *Scope) BeginRun() boundary.Boundary {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inRun = true
	s.running = parse(s.requested)
	b := s.discover(s.running)
	s.segments = slices.Clone(b.Segments)
	return b
}

// EndRun lets exclusions removed during the run go; changed reports whether
// the enforced boundary moved.
func (s *Scope) EndRun() (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.inRun && !samePrefixes(s.running, parse(s.requested))
	s.inRun, s.running, s.segments = false, nil, nil
	return changed
}

// Set takes HKr's exclusions. changed reports whether they differ from the
// last ones; tightened, whether the run in progress gained exclusions,
// which Enforced now includes.
func (s *Scope) Set(requested []string) (changed, tightened bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(s.requested, requested) {
		return false, false
	}
	s.requested = slices.Clone(requested)
	if !s.inRun {
		return true, false
	}
	for _, p := range parse(requested) {
		if !slices.Contains(s.running, p) {
			s.running = append(s.running, p)
			tightened = true
		}
	}
	return true, tightened
}

// parse reads exclusions as masked prefixes, without duplicates. HKr
// validates them on save; one that still does not parse is skipped.
func parse(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range list {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			slog.Warn("skipping an exclusion that is not a CIDR", "exclusion", e)
			continue
		}
		if p = p.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func samePrefixes(a, b []netip.Prefix) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(p netip.Prefix) bool { return !slices.Contains(b, p) })
}
