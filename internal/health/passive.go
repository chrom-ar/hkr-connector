package health

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Sample is what one packet the fence sampled says.
type Sample struct {
	// Host is the far end: the destination of a SYN or echo, the source
	// of a SYN-ACK.
	Host netip.Addr
	// Port is the far end's TCP port; 0 for ICMP.
	Port uint16
	// Handshake is set on a SYN-ACK whose SYN was seen: the time between.
	Handshake time.Duration
}

type flow struct {
	host        netip.Addr
	port, local uint16
}

// pendingFor is how long a SYN waits for its SYN-ACK.
const pendingFor = 5 * time.Second

// maxPending caps the SYNs remembered, against a fast scan.
const maxPending = 65536

// Handshakes reads the toolbox's sampled packets (options-free IPv4 or
// IPv6, from the network header on), and times each sampled SYN to its
// SYN-ACK.
type Handshakes struct {
	mu      sync.Mutex
	pending map[flow]time.Time
}

// NewHandshakes starts with no SYN pending.
func NewHandshakes() *Handshakes {
	return &Handshakes{pending: map[flow]time.Time{}}
}

// Out reads what the toolbox sent that marks a host as worked on: a TCP
// SYN, a UDP datagram or an echo request, over IPv4 or IPv6.
func (h *Handshakes) Out(p []byte, at time.Time) (Sample, bool) {
	proto, _, dst, l4, ok := network(p)
	if !ok {
		return Sample{}, false
	}
	switch proto {
	case 1, 17:
		return Sample{Host: dst}, true
	case 58:
		if len(l4) > 0 && l4[0] == 128 {
			return Sample{Host: dst}, true
		}
	case 6:
		local, port, flags, ok := tcp(l4)
		if !ok || flags&0x12 != 0x02 {
			return Sample{}, false
		}
		h.mu.Lock()
		if len(h.pending) >= maxPending {
			h.expire(at)
		}
		if len(h.pending) < maxPending {
			h.pending[flow{dst, port, local}] = at
		}
		h.mu.Unlock()
		return Sample{Host: dst, Port: port}, true
	}
	return Sample{}, false
}

// In reads a SYN-ACK back. The port answered, so it is open.
func (h *Handshakes) In(p []byte, at time.Time) (Sample, bool) {
	proto, src, _, l4, ok := network(p)
	if !ok || proto != 6 {
		return Sample{}, false
	}
	port, local, flags, ok := tcp(l4)
	if !ok || flags&0x12 != 0x12 {
		return Sample{}, false
	}
	s := Sample{Host: src, Port: port}
	k := flow{src, port, local}
	h.mu.Lock()
	if sent, ok := h.pending[k]; ok {
		delete(h.pending, k)
		if d := at.Sub(sent); d >= 0 && d <= pendingFor {
			s.Handshake = d
		}
	}
	h.mu.Unlock()
	return s, true
}

// expire forgets SYNs no SYN-ACK answered in time.
func (h *Handshakes) expire(now time.Time) {
	for k, sent := range h.pending {
		if now.Sub(sent) > pendingFor {
			delete(h.pending, k)
		}
	}
}

// Expire forgets SYNs no SYN-ACK answered in time.
func (h *Handshakes) Expire(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expire(now)
}

// network reads an options-free IPv4 header, or an IPv6 one with no
// extension header, and what follows it.
func network(p []byte) (proto byte, src, dst netip.Addr, l4 []byte, ok bool) {
	switch {
	case len(p) >= 20 && p[0] == 0x45:
		return p[9], netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), p[20:], true
	case len(p) >= 40 && p[0]>>4 == 6:
		return p[6], netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])), p[40:], true
	}
	return 0, netip.Addr{}, netip.Addr{}, nil, false
}

// tcp reads a TCP header's source port, destination port and flags.
func tcp(l4 []byte) (src, dst uint16, flags byte, ok bool) {
	if len(l4) < 14 {
		return 0, 0, 0, false
	}
	return binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4]), l4[13], true
}

// busyFor is how long a host stays probed after the toolbox last hit it,
// unless damage control holds it.
const busyFor = time.Minute

// Targets are the hosts the toolbox works on: the ones worth probing.
type Targets struct {
	max int

	mu    sync.Mutex
	hosts map[netip.Addr]*target
}

type target struct {
	lastHit time.Time
	open    uint16 // a TCP port seen answering; 0 for none
}

// NewTargets holds at most max hosts.
func NewTargets(max int) *Targets {
	return &Targets{max: max, hosts: map[netip.Addr]*target{}}
}

// Hit records the toolbox working on s.Host; a SYN-ACK marks its port open.
// Past the cap, a new host is not taken on until another goes quiet.
func (t *Targets) Hit(s Sample, opened bool, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tg := t.hosts[s.Host]
	if tg == nil {
		if len(t.hosts) >= t.max {
			return
		}
		tg = &target{}
		t.hosts[s.Host] = tg
	}
	tg.lastHit = at
	if opened && s.Port != 0 {
		tg.open = s.Port
	}
}

// ProbeTarget is one host to probe: a TCP port to connect to, or 0 for an
// ICMP echo.
type ProbeTarget struct {
	Host netip.Addr
	Port uint16
}

// Due drops hosts quiet for a minute, except those keep holds on, and
// lists the rest, sorted.
func (t *Targets) Due(now time.Time, keep func(netip.Addr) bool) []ProbeTarget {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []ProbeTarget
	for a, tg := range t.hosts {
		if now.Sub(tg.lastHit) > busyFor && !keep(a) {
			delete(t.hosts, a)
			continue
		}
		out = append(out, ProbeTarget{a, tg.open})
	}
	slices.SortFunc(out, func(x, y ProbeTarget) int { return x.Host.Compare(y.Host) })
	return out
}
