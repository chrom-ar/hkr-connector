package runtime

import (
	"encoding/json"
	"slices"
	"testing"
)

type seccompArg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

type seccompProfile struct {
	DefaultAction string `json:"defaultAction"`
	ArchMap       []struct {
		Architecture     string   `json:"architecture"`
		SubArchitectures []string `json:"subArchitectures"`
	} `json:"archMap"`
	Syscalls []struct {
		Names  []string     `json:"names"`
		Action string       `json:"action"`
		Args   []seccompArg `json:"args"`
	} `json:"syscalls"`
}

func loadSeccomp(t *testing.T) seccompProfile {
	t.Helper()
	var p seccompProfile
	if err := json.Unmarshal(Seccomp(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// allows is the kernel's verdict on a call with these raw 64-bit argument
// registers: the rules of one syscall are alternatives, the conditions of a
// rule all hold.
func (p seccompProfile) allows(t *testing.T, name string, args ...uint64) bool {
	t.Helper()
	for _, s := range p.Syscalls {
		if s.Action != "SCMP_ACT_ALLOW" || !slices.Contains(s.Names, name) {
			continue
		}
		if slices.IndexFunc(s.Args, func(a seccompArg) bool { return !holds(t, a, args[a.Index]) }) < 0 {
			return true
		}
	}
	return false
}

func holds(t *testing.T, a seccompArg, v uint64) bool {
	switch a.Op {
	case "SCMP_CMP_EQ":
		return v == a.Value
	case "SCMP_CMP_NE":
		return v != a.Value
	case "SCMP_CMP_LT":
		return v < a.Value
	case "SCMP_CMP_LE":
		return v <= a.Value
	case "SCMP_CMP_GT":
		return v > a.Value
	case "SCMP_CMP_GE":
		return v >= a.Value
	case "SCMP_CMP_MASKED_EQ":
		return v&a.Value == a.ValueTwo
	}
	t.Fatalf("unknown op %s", a.Op)
	return false
}

const high = 1 << 32 // set in the register, dropped by the kernel's int

// The kernel reads socket()'s family as an int, so the high half of the
// register must not change the verdict.
func TestSocketFamiliesThatLeaveTheFenceAreRefused(t *testing.T) {
	p := loadSeccomp(t)
	for _, f := range []uint64{1, 2, 10, 16, 17} { // unix, inet, inet6, netlink, packet
		if !p.allows(t, "socket", f, 3, 0) {
			t.Errorf("family %d refused", f)
		}
	}
	// AF_ALG (38) reaches kernel crypto; 40-44 are AF_VSOCK to AF_XDP, whose
	// sockets transmit past the egress hook.
	for _, f := range []uint64{38, 40, 44} {
		for _, reg := range []uint64{f, f | high, f | 0xffffffff00000000} {
			if p.allows(t, "socket", reg, 3, 0) {
				t.Errorf("family %#x allowed", reg)
			}
		}
	}
}

func TestQdiscBypassIsRefusedWhateverTheHighBits(t *testing.T) {
	p := loadSeccomp(t)
	const solPacket, qdiscBypass, auxdata, solSocket = 263, 20, 8, 1
	for _, c := range [][2]uint64{{solPacket, qdiscBypass}, {solPacket | high, qdiscBypass}, {solPacket, qdiscBypass | high}} {
		if p.allows(t, "setsockopt", 3, c[0], c[1], 0, 4) {
			t.Errorf("setsockopt(level %#x, option %#x) allowed", c[0], c[1])
		}
	}
	for _, c := range [][2]uint64{{solPacket, auxdata}, {solSocket, qdiscBypass}} {
		if !p.allows(t, "setsockopt", 3, c[0], c[1], 0, 4) {
			t.Errorf("setsockopt(level %d, option %d) refused", c[0], c[1])
		}
	}
}

// 32-bit calls reach socket() and setsockopt() through socketcall, whose
// arguments seccomp cannot read; the toolbox runs only native code.
func TestOnlyNativeCallsAreAllowed(t *testing.T) {
	p := loadSeccomp(t)
	for _, m := range p.ArchMap {
		if len(m.SubArchitectures) > 0 {
			t.Errorf("%s keeps %v", m.Architecture, m.SubArchitectures)
		}
	}
	if p.allows(t, "socketcall", 1, 0) {
		t.Error("socketcall allowed")
	}
}
