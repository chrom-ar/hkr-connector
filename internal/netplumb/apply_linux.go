//go:build linux

package netplumb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/arp"
	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/neighbours"
)

// Plan is one toolbox's network.
type Plan struct {
	PID     int          // the toolbox's init, whose namespace is filled
	Parent  string       // the host interface on the customer segment
	Address netip.Prefix // the toolbox's address on it, from PickAddress
	Gateway netip.Addr   // the segment's router; zero for none
	Fence   Fence
}

const (
	hostLink  = "hkr0"
	peerLink  = "hkr0p"
	macvlan   = "hkrm0"
	linkHost  = "100.127.255.1/30"
	linkGuest = "100.127.255.2/30"
)

// Apply builds the plan. The rules go in while both interfaces are still
// down, so nothing leaves the namespace unfenced.
func Apply(ctx context.Context, p Plan) error {
	if err := notOurNamespace(p.PID); err != nil {
		return err
	}
	_ = Teardown(ctx)
	pid := strconv.Itoa(p.PID)
	ns := func(args ...string) []string { return append([]string{"nsenter", "-t", pid, "-n"}, args...) }

	steps := [][]string{
		{"ip", "link", "add", hostLink, "type", "veth", "peer", "name", peerLink},
		{"ip", "link", "set", peerLink, "netns", pid},
		{"ip", "link", "add", macvlan, "link", p.Parent, "type", "macvlan", "mode", "bridge"},
		{"ip", "link", "set", macvlan, "netns", pid},
		ns("ip", "link", "set", peerLink, "name", "eth1"),
		ns("ip", "link", "set", macvlan, "name", "eth0"),
	}
	for _, s := range steps {
		if err := run(ctx, nil, s...); err != nil {
			return err
		}
	}
	if err := run(ctx, []byte(Ruleset(p.Fence, "eth0")), ns("nft", "-f", "-")...); err != nil {
		return fmt.Errorf("installing the boundary: %w", err)
	}
	if err := run(ctx, []byte(HostRuleset()), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("fencing the host end of the link: %w", err)
	}
	steps = [][]string{
		// The link is IPv4 only: nothing to discover there, nothing to report.
		ns("sysctl", "-qw", "net.ipv6.conf.eth1.disable_ipv6=1"),
		// The toolbox routes nothing between its two links.
		ns("sysctl", "-qw", "net.ipv4.ip_forward=0"),
		ns("sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"),
		// Each packet passes the fence alone: offload batches would let a
		// paced host get many for one.
		ns("ip", "link", "set", "eth0", "gso_max_segs", "1"),
		ns("ip", "link", "set", "lo", "up"),
		ns("ip", "addr", "add", p.Address.String(), "dev", "eth0"),
		ns("ip", "addr", "add", linkGuest, "dev", "eth1"),
		ns("ip", "link", "set", "eth0", "up"),
		ns("ip", "link", "set", "eth1", "up"),
		// The host answers ARP on the link only for its link address.
		{"sysctl", "-qw", "net.ipv4.conf." + hostLink + ".arp_ignore=1"},
		{"ip", "addr", "add", linkHost, "dev", hostLink},
		{"ip", "link", "set", hostLink, "up"},
	}
	if p.Gateway.IsValid() {
		steps = append(steps, ns("ip", "route", "add", "default", "via", p.Gateway.String(), "dev", "eth0"))
	}
	for _, s := range steps {
		if err := run(ctx, nil, s...); err != nil {
			return err
		}
	}
	return nil
}

// notOurNamespace refuses a process in the connector's own network
// namespace: a toolbox's number, reused by a host process, would have the
// host's network rebuilt as the toolbox's.
func notOurNamespace(pid int) error {
	ours, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return fmt.Errorf("the toolbox's network namespace: %w", err)
	}
	if theirs == ours {
		return fmt.Errorf("process %d is in the host's network namespace, not a toolbox's", pid)
	}
	return nil
}

// Refence replaces the running toolbox's rules with f's.
func Refence(ctx context.Context, pid int, f Fence) error {
	if err := notOurNamespace(pid); err != nil {
		return err
	}
	return run(ctx, []byte(Replacement(f, "eth0")), "nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-f", "-")
}

// UpdateHealth replaces damage control's rules in the toolbox of pid.
func UpdateHealth(ctx context.Context, pid int, h Holds) error {
	if err := notOurNamespace(pid); err != nil {
		return err
	}
	return run(ctx, []byte(HealthUpdate(h)), "nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-f", "-")
}

// UpdateDroppedMACs replaces the hardware addresses the toolbox of pid may
// not reach.
func UpdateDroppedMACs(ctx context.Context, pid int, macs []net.HardwareAddr) error {
	if err := notOurNamespace(pid); err != nil {
		return err
	}
	return run(ctx, []byte(DroppedMACsUpdate(macs)), "nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-f", "-")
}

// SegmentMAC is the hardware address of the toolbox's eth0.
func SegmentMAC(ctx context.Context, pid int) (net.HardwareAddr, error) {
	out, err := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "-j", "link", "show", "eth0").Output()
	if err != nil {
		return nil, err
	}
	var links []struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(out, &links); err != nil || len(links) != 1 {
		return nil, fmt.Errorf("reading eth0's address: %q", out)
	}
	return net.ParseMAC(links[0].Address)
}

// Teardown removes the host end of the link and its fence; the rest goes
// with the namespace.
func Teardown(ctx context.Context) error {
	_ = run(ctx, nil, "nft", "delete", "table", "inet", "hkr_host")
	// What an Apply cut short may have left on the host.
	_ = run(ctx, nil, "ip", "link", "del", macvlan)
	_ = run(ctx, nil, "ip", "link", "del", peerLink)
	return run(ctx, nil, "ip", "link", "del", hostLink)
}

// Ready checks the host has what Apply needs.
func Ready() error {
	for _, bin := range []string{"ip", "nft", "nsenter"} {
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("%s not found: install iproute2, nftables and util-linux", bin)
		}
	}
	return checkKernel()
}

// The netdev egress hook arrived in Linux 5.16.
func checkKernel() error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	parts := strings.SplitN(unix.ByteSliceToString(u.Release[:]), ".", 3)
	if len(parts) < 2 {
		return nil
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if major < 5 || (major == 5 && minor < 16) {
		return errors.New("kernel too old for the L2 boundary (need 5.16)")
	}
	return nil
}

func run(ctx context.Context, stdin []byte, args ...string) error {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ARP probes the segment from the parent interface, RFC 5227 style: three
// requests 200 ms apart; any answer means the address is taken.
type ARP struct{ Iface string }

// Answers is whether anything on the segment claims addr.
func (a ARP) Answers(_ context.Context, addr netip.Addr) (bool, error) {
	ifi, err := net.InterfaceByName(a.Iface)
	if err != nil {
		return false, err
	}
	c, err := arp.Dial(ifi)
	if err != nil {
		return false, err
	}
	defer c.Close()
	for range 3 {
		if err := c.Request(addr); err != nil {
			return false, err
		}
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		for {
			p, _, err := c.Read()
			if err != nil {
				// A malformed packet from a LAN host is not "no answer".
				if neighbours.ReadAgain(err) {
					continue
				}
				break
			}
			if p.Operation == arp.OperationReply && p.SenderIP == addr {
				return true, nil
			}
		}
	}
	return false, nil
}
