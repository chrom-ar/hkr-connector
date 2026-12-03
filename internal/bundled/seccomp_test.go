package bundled

import (
	"encoding/json"
	"reflect"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

var toolboxCaps = []string{"NET_RAW", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}

func profile(t *testing.T, syscalls ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1,
		"archMap": []any{
			map[string]any{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": []string{"SCMP_ARCH_X86", "SCMP_ARCH_X32"}},
			map[string]any{"architecture": "SCMP_ARCH_AARCH64", "subArchitectures": []string{"SCMP_ARCH_ARM"}},
		},
		"syscalls": syscalls,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func names(s *specs.LinuxSeccomp) []string {
	var out []string
	for _, c := range s.Syscalls {
		out = append(out, c.Names...)
	}
	return out
}

func TestKeepsOnlyRulesForTheseCapsAndArch(t *testing.T) {
	p := profile(t,
		map[string]any{"names": []string{"always"}, "action": "SCMP_ACT_ALLOW"},
		map[string]any{"names": []string{"admin"}, "action": "SCMP_ACT_ALLOW", "includes": map[string]any{"caps": []string{"CAP_SYS_ADMIN"}}},
		map[string]any{"names": []string{"raw"}, "action": "SCMP_ACT_ALLOW", "includes": map[string]any{"caps": []string{"CAP_NET_RAW"}}},
		map[string]any{"names": []string{"notraw"}, "action": "SCMP_ACT_ALLOW", "excludes": map[string]any{"caps": []string{"CAP_NET_RAW"}}},
		map[string]any{"names": []string{"s390only"}, "action": "SCMP_ACT_ALLOW", "includes": map[string]any{"arches": []string{"s390x"}}},
		map[string]any{"names": []string{"notamd64"}, "action": "SCMP_ACT_ALLOW", "excludes": map[string]any{"arches": []string{"amd64"}}},
	)
	got, err := OCISeccomp(p, toolboxCaps, "amd64", "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names(got), []string{"always", "raw"}) {
		t.Fatalf("kept %v", names(got))
	}
	if got.DefaultAction != specs.ActErrno || got.DefaultErrnoRet == nil || *got.DefaultErrnoRet != 1 {
		t.Fatalf("default %v %v", got.DefaultAction, got.DefaultErrnoRet)
	}
}

func TestArchitecturesFollowTheArchMap(t *testing.T) {
	for arch, want := range map[string][]specs.Arch{
		"amd64": {specs.ArchX86_64, specs.ArchX86, specs.ArchX32},
		"arm64": {specs.ArchAARCH64, specs.ArchARM},
	} {
		got, err := OCISeccomp(profile(t), toolboxCaps, arch, "6.8.0")
		if err != nil || !reflect.DeepEqual(got.Architectures, want) {
			t.Errorf("%s: %v %v", arch, got.Architectures, err)
		}
	}
}

func TestMinKernelRulesFollowTheRunningKernel(t *testing.T) {
	p := profile(t, map[string]any{"names": []string{"ptrace"}, "action": "SCMP_ACT_ALLOW", "includes": map[string]any{"minKernel": "4.8"}})
	for kernel, kept := range map[string]bool{"4.4.0-210-generic": false, "4.8": true, "6.8.0-49-generic": true, "5.15.0": true} {
		got, err := OCISeccomp(p, toolboxCaps, "amd64", kernel)
		if err != nil || (len(got.Syscalls) == 1) != kept {
			t.Errorf("kernel %s: kept %v, want %v (%v)", kernel, len(got.Syscalls) == 1, kept, err)
		}
	}
}

func TestTheBoundaryHolesStayClosed(t *testing.T) {
	got, err := OCISeccomp(runtime.Seccomp(), toolboxCaps, "amd64", "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	var socket, setsockopt []specs.LinuxSyscall
	for _, c := range got.Syscalls {
		for _, n := range c.Names {
			switch n {
			case "socket":
				socket = append(socket, c)
			case "setsockopt":
				setsockopt = append(setsockopt, c)
			}
		}
	}
	for _, c := range append(socket, setsockopt...) {
		if c.Action == specs.ActAllow && len(c.Args) == 0 {
			t.Fatalf("an unconditional allow survived: %+v", c)
		}
	}
	wantSocket := []specs.LinuxSeccompArg{{Index: 0, Value: 40, Op: specs.OpLessThan}, {Index: 0, Value: 44, Op: specs.OpGreaterThan}}
	var gotSocket []specs.LinuxSeccompArg
	for _, c := range socket {
		gotSocket = append(gotSocket, c.Args...)
	}
	if !reflect.DeepEqual(gotSocket, wantSocket) {
		t.Fatalf("socket rules %+v", gotSocket)
	}
	if len(setsockopt) != 2 || setsockopt[0].Args[0].Op != specs.OpNotEqual || setsockopt[1].Args[0].Op != specs.OpNotEqual {
		t.Fatalf("setsockopt rules %+v", setsockopt)
	}
}
