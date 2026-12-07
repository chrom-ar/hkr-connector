// Package l2activity counts the toolbox's non-IP frames on the customer
// segment, ARP above all, which the IP boundary cannot fence. They become
// the `l2_activity` frames HKr shows next to the violations, so the passive
// view a narrow boundary still allows is visible. Frames the fence refused
// are counted too, marked as refused.
package l2activity

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/tally"
)

// Kinds of frame HKr tells apart.
const (
	ARPRequest = "arp_request"
	ARPReply   = "arp_reply"
	LLDP       = "lldp"
	CDP        = "cdp"
	STP        = "stp"
	Other      = "other"
)

// Frame is what one Ethernet frame was: Target is the address an ARP frame
// asks about or announces, and the destination MAC for anything else.
type Frame struct {
	Kind      string
	Target    string
	EtherType string
	// TargetIP is set for ARP.
	TargetIP netip.Addr
}

const (
	etherHeader = 14
	etherIPv4   = 0x0800
	etherARP    = 0x0806
	etherIPv6   = 0x86dd
	etherLLDP   = 0x88cc
	// Below this, the type field is an 802.3 length: an LLC frame follows.
	minEtherType = 0x0600
)

var (
	stpGroup = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}
	cdpSNAP  = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}
)

// Parse reads a whole Ethernet frame. IP frames are not L2 activity.
func Parse(frame []byte) (Frame, bool) {
	if len(frame) < etherHeader {
		return Frame{}, false
	}
	dst := net.HardwareAddr(frame[:6]).String()
	typ := binary.BigEndian.Uint16(frame[12:14])
	body := frame[etherHeader:]
	switch {
	case typ == etherIPv4 || typ == etherIPv6:
		return Frame{}, false
	case typ < minEtherType:
		return Frame{Kind: llcKind(frame[:6], body), Target: dst, EtherType: "llc"}, true
	case typ == etherARP:
		return arp(body)
	case typ == etherLLDP:
		return Frame{Kind: LLDP, Target: dst, EtherType: etherTypeString(typ)}, true
	}
	return Frame{Kind: Other, Target: dst, EtherType: etherTypeString(typ)}, true
}

// Unreadable is a refused frame whose IP ethertype heads something that
// does not parse as IP: still counted, as L2 activity to its MAC.
func Unreadable(frame []byte) Frame {
	if len(frame) < etherHeader {
		return Frame{Kind: Other, Target: "*", EtherType: "0x0000"}
	}
	return Frame{Kind: Other, Target: net.HardwareAddr(frame[:6]).String(), EtherType: etherTypeString(binary.BigEndian.Uint16(frame[12:14]))}
}

func llcKind(dst []byte, llc []byte) string {
	switch {
	case bytes.Equal(dst, stpGroup) || len(llc) > 0 && llc[0] == 0x42:
		return STP
	case bytes.HasPrefix(llc, cdpSNAP):
		return CDP
	}
	return Other
}

// arp reads an ARP packet for IPv4: its operation and target address,
// whatever its hardware type, which hosts answer all the same.
func arp(p []byte) (Frame, bool) {
	if len(p) < 28 || !bytes.Equal(p[2:6], []byte{0x08, 0x00, 6, 4}) {
		return Frame{Kind: Other, Target: "*", EtherType: etherTypeString(etherARP)}, true
	}
	target := netip.AddrFrom4([4]byte(p[24:28]))
	kind := Other
	switch binary.BigEndian.Uint16(p[6:8]) {
	case 1:
		kind = ARPRequest
	case 2:
		kind = ARPReply
	}
	return Frame{Kind: kind, Target: target.String(), EtherType: etherTypeString(etherARP), TargetIP: target}, true
}

func etherTypeString(t uint16) string { return fmt.Sprintf("0x%04x", t) }

type key struct {
	kind, target, etherType string
	refused                 bool
}

// Tally counts frames per kind, target and ethertype, the refused ones
// apart from those let out: each has its own cap and overflow.
type Tally struct {
	sent, refused *tally.Tally[key, Frame]
}

// NewTally counts at most max keys of each; past them, one overflow each.
func NewTally(max int) *Tally {
	return &Tally{sent: tally.New[key, Frame](max), refused: tally.New[key, Frame](max)}
}

func (t *Tally) of(refused bool) *tally.Tally[key, Frame] {
	if refused {
		return t.refused
	}
	return t.sent
}

// Add counts f, seen at at; refused when the fence did not let it out.
func (t *Tally) Add(f Frame, refused bool, at time.Time) {
	t.of(refused).Add(key{f.Kind, f.Target, f.EtherType, refused}, f, at)
}

// Flush returns what was counted, as `l2_activity` items, and starts over.
// allows tells whether an ARP target is inside the boundary.
func (t *Tally) Flush(runID string, allows func(netip.Addr) bool) []map[string]any {
	var items []map[string]any
	for _, refused := range []bool{false, true} {
		queued, entries, overflow := t.of(refused).Flush()
		items = append(items, queued...)
		for _, e := range entries {
			outside := e.Sample.TargetIP.IsValid() && !allows(e.Sample.TargetIP)
			items = append(items, item(runID, e.Key, outside, e.Count))
		}
		if overflow.N > 0 {
			items = append(items, item(runID, key{Other, "*", "0x0000", refused}, false, overflow))
		}
	}
	return items
}

// Requeue keeps items that could not be sent for the next flush.
func (t *Tally) Requeue(items []map[string]any) {
	for _, it := range items {
		t.of(it["refused"] == true).Requeue([]map[string]any{it})
	}
}

func item(runID string, k key, outside bool, c tally.Count) map[string]any {
	first, last := c.Stamps()
	it := map[string]any{
		"run_id": runID, "kind": k.kind, "target": k.target, "ethertype": k.etherType,
		"count": c.N, "first_seen_at": first, "last_seen_at": last, "outside_boundary": outside,
	}
	if k.refused {
		it["refused"] = true
	}
	return it
}
