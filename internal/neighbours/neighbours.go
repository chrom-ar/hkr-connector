// Package neighbours finds the hardware addresses of the hosts a customer
// excluded, so the boundary can refuse them at L2 too. It learns them from
// three places: the host's neighbour table, a single ARP request to each
// address of a small IPv4 exclusion, and frames excluded hosts send onto the
// segment, which the toolbox's fence logs (netplumb.SeenGroup).
package neighbours

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// ParseIPNeigh reads `ip -j neigh show`. Entries without a hardware address
// (FAILED, INCOMPLETE) are skipped.
func ParseIPNeigh(out []byte) ([]boundary.Neighbour, error) {
	var entries []struct {
		Dst    string `json:"dst"`
		LLAddr string `json:"lladdr"`
	}
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	var found []boundary.Neighbour
	for _, e := range entries {
		ip, err := netip.ParseAddr(e.Dst)
		if err != nil {
			continue
		}
		mac, err := net.ParseMAC(e.LLAddr)
		if err != nil || len(mac) != 6 {
			continue
		}
		found = append(found, boundary.Neighbour{IP: ip, MAC: mac})
	}
	return found, nil
}

const (
	etherARP  = 0x0806
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
)

// ParseSeen reads a frame the fence logged to SeenGroup, from its network
// layer, and the source hardware address the kernel logged: whom it came
// from.
func ParseSeen(network []byte, protocol uint16, hwAddr net.HardwareAddr) (boundary.Neighbour, bool) {
	if len(hwAddr) != 6 {
		return boundary.Neighbour{}, false
	}
	ip, ok := sourceOf(network, protocol)
	if !ok {
		return boundary.Neighbour{}, false
	}
	return boundary.Neighbour{IP: ip, MAC: slices.Clone(hwAddr)}, true
}

func sourceOf(p []byte, protocol uint16) (netip.Addr, bool) {
	switch protocol {
	case etherARP:
		if len(p) >= 18 && bytes.HasPrefix(p, []byte{0x00, 0x01, 0x08, 0x00, 6, 4}) {
			return netip.AddrFrom4([4]byte(p[14:18])), true
		}
	case etherIPv4:
		if len(p) >= 20 && p[0]>>4 == 4 {
			return netip.AddrFrom4([4]byte(p[12:16])), true
		}
	case etherIPv6:
		if len(p) >= 40 && p[0]>>4 == 6 {
			return netip.AddrFrom16([16]byte(p[8:24])), true
		}
	}
	return netip.Addr{}, false
}

// minProbedBits makes the largest IPv4 exclusion probed with ARP a /24.
const minProbedBits = 24

// ProbeTargets are the addresses of the IPv4 exclusions small enough to
// probe, inside a segment, without their network and broadcast addresses.
func ProbeTargets(b boundary.Boundary) []netip.Addr {
	var out []netip.Addr
	for _, e := range b.Excluded {
		if !e.Addr().Is4() || e.Bits() < minProbedBits {
			continue
		}
		for a := e.Masked().Addr(); e.Contains(a); a = a.Next() {
			if b.Excludes(a) && inSegment(b, a) && !isEdge(b, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

func inSegment(b boundary.Boundary, a netip.Addr) bool {
	return slices.ContainsFunc(b.Segments, func(s netip.Prefix) bool { return s.Contains(a) })
}

// isEdge is a segment's network or broadcast address.
func isEdge(b boundary.Boundary, a netip.Addr) bool {
	for _, s := range b.Segments {
		if s.Contains(a) && s.Bits() < 31 && (a == s.Masked().Addr() || a.Next().IsValid() && !s.Contains(a.Next())) {
			return true
		}
	}
	return false
}

// Table is what the connector has learned: the latest hardware address seen
// for each address. It is safe for concurrent use.
type Table struct {
	mu    sync.Mutex
	known map[netip.Addr]net.HardwareAddr
}

// NewTable starts empty.
func NewTable() *Table {
	return &Table{known: map[netip.Addr]net.HardwareAddr{}}
}

// Learn records found and reports whether anything changed.
func (t *Table) Learn(found ...boundary.Neighbour) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	for _, n := range found {
		ip := n.IP.Unmap()
		if old, ok := t.known[ip]; ok && bytes.Equal(old, n.MAC) {
			continue
		}
		t.known[ip] = slices.Clone(n.MAC)
		changed = true
	}
	return changed
}

// All is every neighbour learned, sorted by address.
func (t *Table) All() []boundary.Neighbour {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]boundary.Neighbour, 0, len(t.known))
	for ip, mac := range t.known {
		out = append(out, boundary.Neighbour{IP: ip, MAC: mac})
	}
	slices.SortFunc(out, func(x, y boundary.Neighbour) int { return x.IP.Compare(y.IP) })
	return out
}
