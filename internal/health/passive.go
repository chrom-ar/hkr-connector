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
		if !ok {
			return Sample{}, false
		}
		if flags&0x02 == 0 {
			// Data on a connection already open: work on the host too.
			return Sample{Host: dst}, true
		}
		if flags&0x12 != 0x02 {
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

// In reads a SYN-ACK back to a SYN the toolbox sent: the port answered, so
// it is open. One nothing asked for, which any LAN host can forge, says
// nothing.
func (h *Handshakes) In(p []byte, at time.Time) (Sample, bool) {
	proto, src, _, l4, ok := network(p)
	if !ok || proto != 6 {
		return Sample{}, false
	}
	port, local, flags, ok := tcp(l4)
	if !ok || flags&0x12 != 0x12 {
		return Sample{}, false
	}
	k := flow{src, port, local}
	h.mu.Lock()
	defer h.mu.Unlock()
	sent, asked := h.pending[k]
	if !asked {
		return Sample{}, false
	}
	delete(h.pending, k)
	s := Sample{Host: src, Port: port}
	if d := at.Sub(sent); d >= 0 && d <= pendingFor {
		s.Handshake = d
	}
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

// maxPorts caps the open ports probed per host.
const maxPorts = 4

// Targets are the hosts the toolbox works on: the ones worth probing.
type Targets struct {
	max  int
	held func(netip.Addr) bool // damage control holds it: never dropped

	mu    sync.Mutex
	hosts map[netip.Addr]*target
}

type target struct {
	lastHit time.Time
	open    []uint16 // TCP ports seen answering, the first few
}

// NewTargets holds at most max hosts; held ones are never dropped.
func NewTargets(max int, held func(netip.Addr) bool) *Targets {
	return &Targets{max: max, held: held, hosts: map[netip.Addr]*target{}}
}

// Hit records the toolbox working on s.Host; a SYN-ACK marks its port open.
// When the list is full, a new host replaces the one quiet the longest
// that is not held, so keeping many hosts barely busy cannot hide another.
func (t *Targets) Hit(s Sample, opened bool, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tg := t.hosts[s.Host]
	if tg == nil {
		if len(t.hosts) >= t.max && !t.evictQuietest() {
			return
		}
		tg = &target{}
		t.hosts[s.Host] = tg
	}
	tg.lastHit = at
	if opened && s.Port != 0 && !slices.Contains(tg.open, s.Port) && len(tg.open) < maxPorts {
		tg.open = append(tg.open, s.Port)
	}
}

func (t *Targets) evictQuietest() bool {
	var quietest netip.Addr
	for a, tg := range t.hosts {
		if t.held(a) {
			continue
		}
		if !quietest.IsValid() || tg.lastHit.Before(t.hosts[quietest].lastHit) {
			quietest = a
		}
	}
	if !quietest.IsValid() {
		return false
	}
	delete(t.hosts, quietest)
	return true
}

// ProbeTarget is one host to probe: the TCP ports seen open, or none for an
// ICMP echo.
type ProbeTarget struct {
	Host  netip.Addr
	Ports []uint16
}

// Due drops hosts quiet for a minute, except held ones, and lists the
// rest, sorted.
func (t *Targets) Due(now time.Time) []ProbeTarget {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []ProbeTarget
	for a, tg := range t.hosts {
		if now.Sub(tg.lastHit) > busyFor && !t.held(a) {
			delete(t.hosts, a)
			continue
		}
		out = append(out, ProbeTarget{a, slices.Clone(tg.open)})
	}
	slices.SortFunc(out, func(x, y ProbeTarget) int { return x.Host.Compare(y.Host) })
	return out
}
