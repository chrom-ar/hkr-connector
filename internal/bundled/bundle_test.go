package bundled

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

var paths = BundlePaths{Init: "/var/lib/hkr-connector/runtime/init", Hosts: "/b/hosts", Resolv: "/b/resolv.conf"}

func image(t *testing.T, passwd, group string) Image {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/group"), []byte(group), 0o644)
	return Image{
		ID: "sha256:abc", Rootfs: root, Entrypoint: []string{"/entry"}, Cmd: []string{"serve", "-v"},
		Env: []string{"PATH=/usr/bin", "MODE=image"}, Workdir: "/image-wd",
	}
}

func mountAt(s *specs.Spec, dest string) *specs.Mount {
	for i := range s.Mounts {
		if s.Mounts[i].Destination == dest {
			return &s.Mounts[i]
		}
	}
	return nil
}

func TestConfigMatchesTheDockerPath(t *testing.T) {
	img := image(t, "root:x:0:0::/root:/bin/sh\n", "root:x:0:\n")
	spec := runtime.Spec{Image: "r:1", Env: [][2]string{{"MODE", "run"}, {"HKR_RUN_ID", "r1"}}, Workdir: "/work", RunID: "r1", ConnectorID: "c1"}
	s, err := Config(img, spec, "hkr-r1-0123456789abcdef", paths, "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	p := s.Process
	if !reflect.DeepEqual(p.Args, []string{"/.hkr/init", "toolbox-init", "--", "/entry", "serve", "-v"}) {
		t.Fatalf("args %v", p.Args)
	}
	env := strings.Join(p.Env, " ")
	if !slices.Contains(p.Env, "MODE=run") || slices.Contains(p.Env, "MODE=image") || !slices.Contains(p.Env, "PATH=/usr/bin") ||
		!slices.Contains(p.Env, "HKR_RUN_ID=r1") || !slices.Contains(p.Env, "HOSTNAME=hkr-r1-01234") {
		t.Fatalf("env %s", env)
	}
	if p.Cwd != "/work" || !p.NoNewPrivileges || p.User.UID != 0 || p.User.GID != 0 {
		t.Fatalf("cwd %q nnp %v user %+v", p.Cwd, p.NoNewPrivileges, p.User)
	}
	want := []string{"CAP_NET_RAW", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETUID", "CAP_SETGID", "CAP_KILL"}
	c := p.Capabilities
	for name, set := range map[string][]string{"bounding": c.Bounding, "effective": c.Effective, "permitted": c.Permitted} {
		if !reflect.DeepEqual(set, want) {
			t.Errorf("%s %v", name, set)
		}
	}
	if len(c.Inheritable) != 0 || len(c.Ambient) != 0 {
		t.Errorf("inheritable %v ambient %v", c.Inheritable, c.Ambient)
	}
	var ns []specs.LinuxNamespaceType
	for _, n := range s.Linux.Namespaces {
		if n.Path != "" {
			t.Errorf("namespace %s joins %s", n.Type, n.Path)
		}
		ns = append(ns, n.Type)
	}
	if !reflect.DeepEqual(ns, []specs.LinuxNamespaceType{specs.PIDNamespace, specs.IPCNamespace, specs.UTSNamespace, specs.MountNamespace, specs.NetworkNamespace, specs.CgroupNamespace}) {
		t.Fatalf("namespaces %v", ns)
	}
	for dest, src := range map[string]string{"/.hkr/init": paths.Init, "/etc/hosts": paths.Hosts, "/etc/resolv.conf": paths.Resolv} {
		m := mountAt(s, dest)
		if m == nil || m.Source != src || !slices.Contains(m.Options, "bind") || !slices.Contains(m.Options, "ro") {
			t.Errorf("mount %s: %+v", dest, m)
		}
	}
	if s.Annotations["hkr.run_id"] != "r1" || s.Annotations["hkr.connector"] != "c1" {
		t.Fatalf("annotations %v", s.Annotations)
	}
	if s.Hostname != "hkr-r1-01234" {
		t.Fatalf("hostname %q", s.Hostname)
	}
	if !slices.Contains(s.Linux.MaskedPaths, "/proc/kcore") || !slices.Contains(s.Linux.MaskedPaths, "/sys/firmware") ||
		!slices.Contains(s.Linux.ReadonlyPaths, "/proc/sys") || !slices.Contains(s.Linux.ReadonlyPaths, "/proc/sysrq-trigger") {
		t.Fatalf("masked %v readonly %v", s.Linux.MaskedPaths, s.Linux.ReadonlyPaths)
	}
	if s.Linux.Seccomp == nil || len(s.Linux.Seccomp.Syscalls) == 0 {
		t.Fatal("no seccomp profile")
	}
	if s.Root.Path != "rootfs" || s.Root.Readonly {
		t.Fatalf("root %+v", s.Root)
	}
}

func TestTheImageWorkdirIsTheFallback(t *testing.T) {
	img := image(t, "", "")
	s, err := Config(img, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0")
	if err != nil || s.Process.Cwd != "/image-wd" {
		t.Fatalf("cwd %q %v", s.Process.Cwd, err)
	}
}

func TestUserFromTheImage(t *testing.T) {
	img := image(t, "root:x:0:0::/root:/bin/sh\nkali:x:1000:1001::/home/kali:/bin/bash\n", "root:x:0:\nkali:x:1001:\nwheel:x:10:\n")
	for user, want := range map[string][2]uint32{
		"": {0, 0}, "1000:1000": {1000, 1000}, "kali": {1000, 1001}, "kali:wheel": {1000, 10}, "1000": {1000, 1001},
	} {
		img.User = user
		s, err := Config(img, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0")
		if err != nil {
			t.Errorf("user %q: %v", user, err)
			continue
		}
		if got := [2]uint32{s.Process.User.UID, s.Process.User.GID}; got != want {
			t.Errorf("user %q: %v, want %v", user, got, want)
		}
	}
	img.User = "nobody-here"
	if _, err := Config(img, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0"); err == nil {
		t.Fatal("a user missing from the image's passwd was accepted")
	}
}

func TestASymlinkedPasswdIsReadInsideTheRoot(t *testing.T) {
	img := image(t, "", "")
	host := filepath.Join(t.TempDir(), "passwd")
	_ = os.WriteFile(host, []byte("kali:x:4242:4242::/:/bin/sh\n"), 0o644)
	_ = os.Remove(filepath.Join(img.Rootfs, "etc/passwd"))
	_ = os.Symlink(host, filepath.Join(img.Rootfs, "etc/passwd"))
	img.User = "kali"
	if s, err := Config(img, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0"); err == nil {
		t.Fatalf("read a passwd outside the image: uid %d", s.Process.User.UID)
	}
}

func TestHostsFileNamesTheLink(t *testing.T) {
	want := "127.0.0.1\tlocalhost\n::1\tlocalhost\n100.127.255.1\thkr.link\n127.0.1.1\thkr-r1-01234\n"
	if got := HostsFile("hkr-r1-01234"); got != want {
		t.Fatalf("hosts %q", got)
	}
}

func TestTheUsersGroupsComeFromTheImage(t *testing.T) {
	img := image(t, "root:x:0:0::/root:/bin/sh\nkali:x:1000:1000::/home/kali:/bin/sh\n",
		"root:x:0:\nsudo:x:27:kali\nnetdev:x:30:root,kali\nkali:x:1000:\n")
	for user, want := range map[string][]uint32{
		"kali": {1000, 27, 30}, "1000": {1000, 27, 30}, "kali:sudo": {27}, "": {0, 30}, "4242": {0},
	} {
		img.User = user
		got, err := imageUser(img)
		if err != nil || !slices.Equal(got.AdditionalGids, want) {
			t.Errorf("user %q has groups %v (%v), want %v", user, got.AdditionalGids, err, want)
		}
	}
}

func TestConfigLimitsTheToolbox(t *testing.T) {
	img := image(t, "root:x:0:0::/root:/bin/sh\n", "root:x:0:\n")
	s, err := Config(img, runtime.Spec{RunID: "r1", Limits: runtime.Limits{Memory: 6 << 30, Pids: 4096}}, "hkr-r1", paths, "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	r := s.Linux.Resources
	if r.Memory == nil || *r.Memory.Limit != 6<<30 || *r.Memory.Swap != 6<<30 || r.Pids == nil || *r.Pids.Limit != 4096 {
		t.Fatalf("resources %+v", r)
	}
}

// The image's user files are read on the host as root: a huge one, or a
// FIFO that would block for good, is refused.
func TestAnUnreasonableUserFileIsRefused(t *testing.T) {
	big := image(t, strings.Repeat("u:x:1:1::/:/bin/sh\n", 100000), "root:x:0:\n")
	big.User = "u"
	if _, err := Config(big, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0"); err == nil {
		t.Error("read a 2 MB /etc/passwd")
	}
	fifo := image(t, "", "root:x:0:\n")
	fifo.User = "u"
	passwd := filepath.Join(fifo.Rootfs, "etc/passwd")
	_ = os.Remove(passwd)
	if err := syscall.Mkfifo(passwd, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Config(fifo, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("read a FIFO as /etc/passwd")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on a FIFO")
	}
}

// As under Docker on cgroup v2, the toolbox sees its own cgroup only, and
// cannot write the kernel's dynamic debug control.
func TestTheToolboxSeesOnlyItsOwnCgroup(t *testing.T) {
	img := image(t, "root:x:0:0::/root:/bin/sh\n", "root:x:0:\n")
	s, err := Config(img, runtime.Spec{RunID: "r1"}, "hkr-r1", paths, "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(s.Linux.Namespaces, func(n specs.LinuxNamespace) bool { return n.Type == specs.CgroupNamespace }) {
		t.Error("no cgroup namespace")
	}
	if !slices.Contains(s.Linux.ReadonlyPaths, "/proc/dynamic_debug") {
		t.Error("/proc/dynamic_debug is writable")
	}
}
