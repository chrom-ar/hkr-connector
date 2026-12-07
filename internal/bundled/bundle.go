package bundled

import (
	"errors"
	"fmt"
	"io"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// BundlePaths are the host files a toolbox's bundle mounts.
type BundlePaths struct {
	Init   string // the connector's own binary, as the toolbox's PID 1
	Hosts  string
	Resolv string
}

// initPath is where the connector runs as PID 1 inside the toolbox.
const initPath = "/.hkr/init"

// Caps are the toolbox's capabilities, as runtime.Engine grants them:
// NET_RAW for scanning, none to touch the rules that fence it.
var Caps = []string{"NET_RAW", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}

// moby's defaults (oci/defaults.go, v27.5.1).
var (
	maskedPaths = []string{
		"/proc/asound", "/proc/acpi", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
		"/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware",
		"/sys/devices/virtual/powercap",
	}
	// /proc/dynamic_debug too: Docker leaves it to AppArmor, which the
	// bundled runtime does not apply.
	readonlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger", "/proc/dynamic_debug"}
)

// Config is the OCI configuration of the toolbox id runs from img, with
// the isolation runtime.Engine.Provision asks Docker for.
func Config(img Image, s runtime.Spec, id string, paths BundlePaths, kernel string) (*specs.Spec, error) {
	user, err := imageUser(img)
	if err != nil {
		return nil, err
	}
	seccomp, err := OCISeccomp(runtime.Seccomp(), Caps, goruntime.GOARCH, kernel)
	if err != nil {
		return nil, err
	}
	hostname := id[:min(12, len(id))]
	cwd := s.Workdir
	if cwd == "" {
		cwd = img.Workdir
	}
	if cwd == "" {
		cwd = "/"
	}
	caps := make([]string, len(Caps))
	for i, c := range Caps {
		caps[i] = "CAP_" + c
	}
	return &specs.Spec{
		Version:  specs.Version,
		Root:     &specs.Root{Path: "rootfs"},
		Hostname: hostname,
		Process: &specs.Process{
			Args:            append(append([]string{initPath, "toolbox-init", "--"}, img.Entrypoint...), img.Cmd...),
			Env:             environment(img.Env, s.Env, hostname),
			Cwd:             cwd,
			User:            user,
			NoNewPrivileges: true,
			Capabilities:    &specs.LinuxCapabilities{Bounding: caps, Effective: caps, Permitted: caps},
		},
		Mounts:      mounts(paths),
		Annotations: map[string]string{"hkr.run_id": s.RunID, "hkr.connector": s.ConnectorID},
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace}, {Type: specs.IPCNamespace}, {Type: specs.UTSNamespace},
				{Type: specs.MountNamespace}, {Type: specs.NetworkNamespace}, {Type: specs.CgroupNamespace},
			},
			CgroupsPath:   "hkr-connector/" + id,
			Seccomp:       seccomp,
			MaskedPaths:   maskedPaths,
			ReadonlyPaths: readonlyPaths,
			Resources:     resources(s.Limits),
		},
	}, nil
}

func resources(l runtime.Limits) *specs.LinuxResources {
	r := &specs.LinuxResources{Devices: devices()}
	if m := l.Memory; m > 0 {
		r.Memory = &specs.LinuxMemory{Limit: &m, Swap: &m}
	}
	if p := l.Pids; p > 0 {
		r.Pids = &specs.LinuxPids{Limit: &p}
	}
	return r
}

// environment is the image's, overlaid by the run's, plus HOSTNAME as
// Docker sets it.
func environment(image []string, run [][2]string, hostname string) []string {
	env := slices.Clone(image)
	set := func(k, v string) {
		env = slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, k+"=") })
		env = append(env, k+"="+v)
	}
	for _, kv := range run {
		set(kv[0], kv[1])
	}
	set("HOSTNAME", hostname)
	return env
}

func mounts(paths BundlePaths) []specs.Mount {
	noexec := []string{"nosuid", "noexec", "nodev"}
	return []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: noexec},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: append(slices.Clone(noexec), "ro")},
		{Destination: "/sys/fs/cgroup", Type: "cgroup2", Source: "cgroup", Options: append(slices.Clone(noexec), "relatime", "ro")},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: noexec},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: append(slices.Clone(noexec), "mode=1777", "size=65536k")},
		{Destination: initPath, Type: "bind", Source: paths.Init, Options: []string{"bind", "ro"}},
		{Destination: "/etc/hosts", Type: "bind", Source: paths.Hosts, Options: []string{"bind", "ro"}},
		{Destination: "/etc/resolv.conf", Type: "bind", Source: paths.Resolv, Options: []string{"bind", "ro"}},
	}
}

// devices is Docker's default device cgroup: nothing but the usual nodes.
func devices() []specs.LinuxDeviceCgroup {
	char := func(major, minor int64) specs.LinuxDeviceCgroup {
		return specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: &major, Minor: &minor, Access: "rwm"}
	}
	wildcard := int64(-1)
	return []specs.LinuxDeviceCgroup{
		{Allow: false, Access: "rwm"},
		{Allow: true, Type: "c", Major: &wildcard, Minor: &wildcard, Access: "m"},
		{Allow: true, Type: "b", Major: &wildcard, Minor: &wildcard, Access: "m"},
		char(1, 3), char(1, 5), char(1, 7), char(1, 8), char(1, 9), char(5, 0), char(5, 1), char(5, 2),
		{Allow: true, Type: "c", Major: ptr(int64(136)), Minor: &wildcard, Access: "rwm"},
	}
}

func ptr[T any](v T) *T { return &v }

// HostsFile is the toolbox's /etc/hosts: the connector at hkr.link.
func HostsFile(hostname string) string {
	return "127.0.0.1\tlocalhost\n::1\tlocalhost\n" + runtime.LinkIP + "\thkr.link\n127.0.1.1\t" + hostname + "\n"
}

// imageUser resolves the image's USER, as Docker does: uid or name, with
// an optional gid or group name after ":". Without one, the user's groups
// are those the image lists them in.
func imageUser(img Image) (specs.User, error) {
	name, group, hasGroup := strings.Cut(img.User, ":")
	if name == "" {
		name = "0"
	}
	uid, account, err := lookup(img.Rootfs, "/etc/passwd", name)
	if err != nil {
		return specs.User{}, fmt.Errorf("image user %q: %w", img.User, err)
	}
	if hasGroup {
		gid, _, err := lookup(img.Rootfs, "/etc/group", group)
		if err != nil {
			return specs.User{}, fmt.Errorf("image group %q: %w", group, err)
		}
		return specs.User{UID: uid, GID: gid, AdditionalGids: []uint32{gid}}, nil
	}
	if account == nil {
		return specs.User{UID: uid, AdditionalGids: []uint32{0}}, nil
	}
	gid, err := number(account, 3)
	if err != nil {
		return specs.User{}, fmt.Errorf("image user %q: %w", img.User, err)
	}
	return specs.User{UID: uid, GID: gid, AdditionalGids: append([]uint32{gid}, memberships(img.Rootfs, account[0])...)}, nil
}

// lookup finds the id and record of name, itself a name or an id, in an
// /etc/passwd-style file of the image. An id needs no record.
func lookup(root, file, name string) (uint32, []string, error) {
	field := 0
	id, notID := strconv.ParseUint(name, 10, 32)
	if notID == nil {
		field = 2
	}
	all, err := records(root, file)
	if i := slices.IndexFunc(all, func(r []string) bool { return r[field] == name }); i >= 0 {
		found, err := number(all[i], 2)
		return found, all[i], err
	}
	if notID == nil {
		return uint32(id), nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	return 0, nil, fmt.Errorf("not in the image's %s", file)
}

// memberships are the groups that list user as a member.
func memberships(root, user string) []uint32 {
	var out []uint32
	groups, _ := records(root, "/etc/group")
	for _, g := range groups {
		if len(g) > 3 && slices.Contains(strings.Split(g[3], ","), user) {
			if gid, err := number(g, 2); err == nil {
				out = append(out, gid)
			}
		}
	}
	return out
}

func number(record []string, field int) (uint32, error) {
	if field >= len(record) {
		return 0, fmt.Errorf("%s: too few fields", record[0])
	}
	n, err := strconv.ParseUint(record[field], 10, 32)
	return uint32(n), err
}

// maxUserFile bounds the image's /etc/passwd and /etc/group, read as root.
const maxUserFile = 1 << 20

// readSmall reads a regular file of at most max bytes, without blocking
// on a FIFO or following a link.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return raw, nil
}

// records are the lines of an /etc/passwd-style file of the image, split,
// each with at least a name, a password and an id.
func records(root, file string) ([][]string, error) {
	path, err := resolveInRoot(root, file, false)
	if err != nil {
		return nil, err
	}
	raw, err := readSmall(path, maxUserFile)
	if err != nil {
		return nil, fmt.Errorf("the image's %s: %w", file, err)
	}
	var out [][]string
	for line := range strings.Lines(string(raw)) {
		if f := strings.Split(strings.TrimRight(line, "\r\n"), ":"); len(f) > 2 {
			out = append(out, f)
		}
	}
	return out, nil
}
