package bundled

import (
	"bufio"
	"fmt"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"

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
	readonlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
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
				{Type: specs.MountNamespace}, {Type: specs.NetworkNamespace},
			},
			CgroupsPath:   "hkr-connector/" + id,
			Seccomp:       seccomp,
			MaskedPaths:   maskedPaths,
			ReadonlyPaths: readonlyPaths,
			Resources:     &specs.LinuxResources{Devices: devices()},
		},
	}, nil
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
// an optional uid or group name after ":".
func imageUser(img Image) (specs.User, error) {
	name, group, hasGroup := strings.Cut(img.User, ":")
	if name == "" {
		name = "0"
	}
	uid, gid, err := lookup(img.Rootfs, "/etc/passwd", name, 2, 3)
	if err != nil {
		return specs.User{}, fmt.Errorf("image user %q: %w", img.User, err)
	}
	if hasGroup {
		if gid, _, err = lookup(img.Rootfs, "/etc/group", group, 2, -1); err != nil {
			return specs.User{}, fmt.Errorf("image group %q: %w", group, err)
		}
	}
	return specs.User{UID: uid, GID: gid}, nil
}

// lookup finds name, or takes it as a number, in an /etc/passwd-style file
// of the image, answering its idField and gidField (-1 for none).
func lookup(root, file, name string, idField, gidField int) (id, gid uint32, err error) {
	if n, err := strconv.ParseUint(name, 10, 32); err == nil {
		id = uint32(n)
		if gidField < 0 {
			return id, 0, nil
		}
		_, gid, _ = lookupBy(root, file, func(f []string) bool { return f[idField] == name }, idField, gidField)
		return id, gid, nil
	}
	return lookupBy(root, file, func(f []string) bool { return f[0] == name }, idField, gidField)
}

func lookupBy(root, file string, match func([]string) bool, idField, gidField int) (uint32, uint32, error) {
	path, err := resolveInRoot(root, file, false)
	if err != nil {
		return 0, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) <= max(idField, gidField) || !match(fields) {
			continue
		}
		id, err := strconv.ParseUint(fields[idField], 10, 32)
		if err != nil {
			return 0, 0, err
		}
		var gid uint64
		if gidField >= 0 {
			if gid, err = strconv.ParseUint(fields[gidField], 10, 32); err != nil {
				return 0, 0, err
			}
		}
		return uint32(id), uint32(gid), nil
	}
	return 0, 0, fmt.Errorf("not in the image's %s", file)
}
