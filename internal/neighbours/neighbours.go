// Package neighbours finds the hardware addresses of the hosts a customer
// excluded, so the boundary can refuse them at L2 too. It learns them from
// three places: the host's neighbour table, a single ARP request or
// neighbour solicitation to each address of a small exclusion, and frames excluded hosts send onto the
// segment, which the toolbox's fence logs (netplumb.SeenGroup).
package neighbours

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// ParseIPNeigh reads `ip -j neigh show`, keeping the entries of devs: the
// boundary's interfaces, never the toolbox's link, where the toolbox could
// write. Entries without a hardware address (FAILED, INCOMPLETE) are skipped.
func ParseIPNeigh(out []byte, devs []string) ([]boundary.Neighbour, error) {
	var entries []struct {
		Dst    string `json:"dst"`
		Dev    string `json:"dev"`
		LLAddr string `json:"lladdr"`
	}
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	var found []boundary.Neighbour
	for _, e := range entries {
		if !slices.Contains(devs, e.Dev) {
			continue
		}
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

// maxProbedHostBits makes the largest exclusion probed a /24 or a /120:
// 256 addresses.
const maxProbedHostBits = 8

// ProbeTargets are the addresses of the exclusions small enough to probe,
// inside a segment, without their network and broadcast addresses.
func ProbeTargets(b boundary.Boundary) []netip.Addr {
	var out []netip.Addr
	for _, e := range b.Excluded {
		if e.Addr().BitLen()-e.Bits() > maxProbedHostBits {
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

// isEdge is an IPv4 segment's network or broadcast address.
func isEdge(b boundary.Boundary, a netip.Addr) bool {
	if a.Is6() {
		return false
	}
	for _, s := range b.Segments {
		if s.Contains(a) && s.Bits() < 31 && (a == s.Masked().Addr() || a.Next().IsValid() && !s.Contains(a.Next())) {
			return true
		}
	}
	return false
}

// ReadAgain is whether a probe should keep reading after err: anything
// but its deadline or a closed socket, such as a malformed packet a LAN
// host sent, is skipped.
func ReadAgain(err error) bool {
	return !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed)
}

// maxPerHost caps the hardware addresses kept for one address, and
// maxHosts the addresses, so a flood of forged frames cannot grow the table
// without end.
const (
	maxPerHost = 8
	maxHosts   = 16384
)

// Table is what the connector has learned: every hardware address seen for
// each address, up to maxPerHost, so a forged frame never replaces the real
// device's. It is safe for concurrent use.
type Table struct {
	mu    sync.Mutex
	known map[netip.Addr]*entry
}

type entry struct {
	macs   []net.HardwareAddr
	latest net.HardwareAddr
}

// NewTable starts empty.
func NewTable() *Table {
	return &Table{known: map[netip.Addr]*entry{}}
}

// Usable is a hardware address the fence can refuse without refusing more
// than one device: six bytes, unicast, not zero.
func Usable(mac net.HardwareAddr) bool {
	return len(mac) == 6 && mac[0]&1 == 0 && !bytes.Equal(mac, make(net.HardwareAddr, 6))
}

// Learn records found and reports whether anything changed.
func (t *Table) Learn(found ...boundary.Neighbour) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	for _, n := range found {
		if !Usable(n.MAC) {
			continue
		}
		ip := n.IP.Unmap()
		e := t.known[ip]
		if e == nil {
			if len(t.known) >= maxHosts {
				continue
			}
			e = &entry{}
			t.known[ip] = e
		}
		if !bytes.Equal(e.latest, n.MAC) {
			e.latest = slices.Clone(n.MAC)
			changed = true
		}
		has := slices.ContainsFunc(e.macs, func(m net.HardwareAddr) bool { return bytes.Equal(m, n.MAC) })
		if !has && len(e.macs) < maxPerHost {
			e.macs = append(e.macs, slices.Clone(n.MAC))
			changed = true
		}
	}
	return changed
}

// Latest is the hardware address last seen for ip; nil if none.
func (t *Table) Latest(ip netip.Addr) net.HardwareAddr {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.known[ip.Unmap()]; e != nil {
		return e.latest
	}
	return nil
}

// All is every neighbour learned, sorted by address.
func (t *Table) All() []boundary.Neighbour {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []boundary.Neighbour
	for ip, e := range t.known {
		for _, mac := range e.macs {
			out = append(out, boundary.Neighbour{IP: ip, MAC: mac})
		}
	}
	slices.SortStableFunc(out, func(x, y boundary.Neighbour) int { return x.IP.Compare(y.IP) })
	return out
}
