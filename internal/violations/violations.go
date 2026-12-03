// Package violations turns packets the boundary refused (logged to NFLOG
// group 77 inside the toolbox's namespace) into the `violations` frames HKr
// stores as scope violations: one aggregate per destination, flushed every
// 10 s.
package violations

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/tally"
)

// Event is one refused packet. DstMAC is set when it was refused as an
// Ethernet frame, at the egress hook.
type Event struct {
	Addr     netip.Addr
	Protocol string
	Port     int
	DstMAC   net.HardwareAddr
}

// Reasons HKr shows for a refusal.
const (
	NotInScope = "address_not_in_scope"
	Excluded   = "excluded"
)

// Parse reads a refused packet's destination from its network layer. dst
// is the hardware address it was for, when it was refused as a frame.
func Parse(p []byte, dst net.HardwareAddr) (Event, bool) {
	dst = slices.Clone(dst)
	if len(p) < 1 {
		return Event{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return Event{}, false
		}
		addr := netip.AddrFrom4([4]byte(p[16:20]))
		return Event{addr, proto(p[9]), ipv4Port(p), dst}, true
	case 6:
		if len(p) < 40 {
			return Event{}, false
		}
		addr := netip.AddrFrom16([16]byte(p[24:40]))
		return Event{addr, proto(p[6]), port(p, 40, p[6]), dst}, true
	}
	return Event{}, false
}

func proto(n byte) string {
	switch n {
	case 1, 58:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 132:
		return "sctp"
	}
	return "ip"
}

// ipv4Port is 0 for a malformed header, and for any fragment but the first,
// which carries no ports.
func ipv4Port(p []byte) int {
	headerLen := int(p[0]&0x0f) * 4
	fragmentOffset := binary.BigEndian.Uint16(p[6:8]) & 0x1fff
	if headerLen < 20 || fragmentOffset != 0 {
		return 0
	}
	return port(p, headerLen, p[9])
}

func port(p []byte, at int, n byte) int {
	if (n == 6 || n == 17 || n == 132) && len(p) >= at+4 {
		return int(binary.BigEndian.Uint16(p[at+2 : at+4]))
	}
	return 0
}

type key struct {
	addr     netip.Addr
	protocol string
	port     int
}

// Aggregator counts refused packets per destination, up to a cap.
type Aggregator struct {
	tally *tally.Tally[key, Event]
}

// NewAggregator holds at most max destinations.
func NewAggregator(max int) *Aggregator {
	return &Aggregator{tally: tally.New[key, Event](max)}
}

// Add counts e, refused at at.
func (a *Aggregator) Add(e Event, at time.Time) {
	a.tally.Add(key{e.Addr, e.Protocol, e.Port}, e, at)
}

// Flush returns what was counted, as `violations` items, and starts over.
// reason names why each destination was refused.
func (a *Aggregator) Flush(runID string, reason func(Event) string) []map[string]any {
	items, entries, overflow := a.tally.Flush()
	for _, e := range entries {
		items = append(items, item(runID, e.Key.addr.String(), e.Key.protocol, e.Key.port, reason(e.Sample), e.Count))
	}
	if overflow.N > 0 {
		items = append(items, item(runID, "*", "ip", 0, NotInScope, overflow))
	}
	return items
}

// Requeue keeps items that could not be sent for the next flush.
func (a *Aggregator) Requeue(items []map[string]any) {
	a.tally.Requeue(items)
}

func item(runID, addr, protocol string, port int, reason string, c tally.Count) map[string]any {
	first, last := c.Stamps()
	return map[string]any{
		"run_id": runID, "address": addr, "protocol": protocol, "port": port, "reason": reason,
		"count": c.N, "first_seen_at": first, "last_seen_at": last,
	}
}
