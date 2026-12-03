package bundled

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// dockerProfile is Docker's seccomp profile format, as runtime.Seccomp
// produces it.
type dockerProfile struct {
	DefaultAction   specs.LinuxSeccompAction `json:"defaultAction"`
	DefaultErrnoRet *uint                    `json:"defaultErrnoRet"`
	ArchMap         []struct {
		Architecture     specs.Arch   `json:"architecture"`
		SubArchitectures []specs.Arch `json:"subArchitectures"`
	} `json:"archMap"`
	Syscalls []struct {
		Names    []string                 `json:"names"`
		Action   specs.LinuxSeccompAction `json:"action"`
		ErrnoRet *uint                    `json:"errnoRet"`
		Args     []specs.LinuxSeccompArg  `json:"args"`
		Includes filter                   `json:"includes"`
		Excludes filter                   `json:"excludes"`
	} `json:"syscalls"`
}

type filter struct {
	Caps      []string `json:"caps"`
	Arches    []string `json:"arches"`
	MinKernel string   `json:"minKernel"`
}

// nativeArch is libseccomp's name for each Go architecture.
var nativeArch = map[string]specs.Arch{
	"amd64": specs.ArchX86_64, "arm64": specs.ArchAARCH64, "386": specs.ArchX86, "arm": specs.ArchARM,
	"ppc64le": specs.ArchPPC64LE, "s390x": specs.ArchS390X, "riscv64": specs.ArchRISCV64,
}

// OCISeccomp converts Docker's profile to OCI's for a toolbox with caps
// (with or without "CAP_"), on arch (a Go architecture), under the kernel
// release given, keeping exactly the rules Docker would apply.
func OCISeccomp(profile []byte, caps []string, arch, kernel string) (*specs.LinuxSeccomp, error) {
	var p dockerProfile
	if err := json.Unmarshal(profile, &p); err != nil {
		return nil, fmt.Errorf("seccomp profile: %w", err)
	}
	held := make([]string, len(caps))
	for i, c := range caps {
		held[i] = "CAP_" + strings.TrimPrefix(c, "CAP_")
	}
	out := &specs.LinuxSeccomp{DefaultAction: p.DefaultAction, DefaultErrnoRet: p.DefaultErrnoRet}
	for _, m := range p.ArchMap {
		if m.Architecture == nativeArch[arch] {
			out.Architectures = append([]specs.Arch{m.Architecture}, m.SubArchitectures...)
		}
	}
	for _, rule := range p.Syscalls {
		if !applies(rule.Includes, rule.Excludes, held, arch, kernel) {
			continue
		}
		out.Syscalls = append(out.Syscalls, specs.LinuxSyscall{
			Names: rule.Names, Action: rule.Action, ErrnoRet: rule.ErrnoRet, Args: rule.Args,
		})
	}
	return out, nil
}

// applies is moby's test of whether a rule holds for this toolbox.
func applies(include, exclude filter, caps []string, arch, kernel string) bool {
	if slices.Contains(exclude.Arches, arch) || len(include.Arches) > 0 && !slices.Contains(include.Arches, arch) {
		return false
	}
	if slices.ContainsFunc(exclude.Caps, func(c string) bool { return slices.Contains(caps, c) }) {
		return false
	}
	if slices.ContainsFunc(include.Caps, func(c string) bool { return !slices.Contains(caps, c) }) {
		return false
	}
	return include.MinKernel == "" || kernelAtLeast(kernel, include.MinKernel)
}

// kernelAtLeast compares the major and minor of two kernel releases.
func kernelAtLeast(release, min string) bool {
	have, want := majorMinor(release), majorMinor(min)
	return have[0] > want[0] || have[0] == want[0] && have[1] >= want[1]
}

func majorMinor(release string) [2]int {
	var out [2]int
	parts := strings.SplitN(release, ".", 3)
	for i := 0; i < len(out) && i < len(parts); i++ {
		digits := parts[i]
		if end := strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }); end >= 0 {
			digits = digits[:end]
		}
		out[i], _ = strconv.Atoi(digits)
	}
	return out
}
