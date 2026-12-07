//go:build linux && netns

// Run as root on Linux with cgroup v2 and overlayfs, built without cgo so
// the test binary runs inside a bare image:
//
//	make crun && CGO_ENABLED=0 go test -tags netns ./internal/bundled/
package bundled

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// TestMain lets the test binary be the toolbox's init, as the connector is.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "toolbox-init" {
		if err := RunInit(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func TestHelperSleep(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	time.Sleep(time.Hour)
}

func TestHelperEcho(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	os.Stdout.WriteString("echo-ok " + os.Getenv("EXTRA") + "\n")
}

func TestHelperBig(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), 9<<20))
}

// TestHelperHoldOutput leaves a child holding its stdout, then idles.
func TestHelperHoldOutput(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	child := exec.CommandContext(context.Background(), "/bin/helper", "-test.run=^TestHelperSleep$")
	child.Stdout = os.Stdout
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = child.Start()
	time.Sleep(time.Hour)
}

// TestHelperSpawn runs a child, as a script does, and waits for it.
func TestHelperSpawn(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	_ = exec.CommandContext(context.Background(), "/bin/helper", "-test.run=^TestHelperSleep$").Run()
}

func TestATimedOutExecTakesItsChildrenWithIt(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	id := provision(t, rt, "r7")
	res, err := rt.Exec(context.Background(), id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperSpawn$"}, Timeout: time.Second})
	if err != nil || res.ExitCode != 137 {
		t.Fatalf("exec answered %d (%v)", res.ExitCode, err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := sleepers(t); n != 1 {
		t.Fatalf("%d idle helpers run, want only the entrypoint", n)
	}
}

func TestExecInAStoppedToolboxIsAnError(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	id := provision(t, rt, "r8")
	if err := rt.Stop(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if res, err := rt.Exec(context.Background(), id, runtime.ExecSpec{Cmd: []string{"/bin/helper"}}); err == nil {
		t.Fatalf("answered exit %d, as if the command had run", res.ExitCode)
	}
}

func TestLoadPrunesUnusedImages(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	toolboxImage(t, rt, "old:1")
	toolboxImage(t, rt, "new:1")
	if n := len(imageDirs(t, rt)); n != 1 {
		t.Fatalf("%d images kept, want only the one just loaded", n)
	}
}

func TestAClaimedImageSurvivesAnotherLoad(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	toolboxImage(t, rt, "old:1")
	img, err := rt.claim("hkr-r9", runtime.Spec{Image: "old:1", RunID: "r9"})
	if err != nil {
		t.Fatal(err)
	}
	toolboxImage(t, rt, "new:1")
	if _, err := os.Stat(img.Rootfs); err != nil {
		t.Fatal("a load pruned the image of a toolbox being provisioned")
	}
}

func TestATimedOutExecReturnsEvenIfItsOutputIsHeld(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	id := provision(t, rt, "r6")
	start := time.Now()
	res, err := rt.Exec(context.Background(), id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperHoldOutput$"}, Timeout: time.Second})
	if err != nil || res.ExitCode != 137 || time.Since(start) > 5*time.Second {
		t.Fatalf("exec answered %d after %v (%v)", res.ExitCode, time.Since(start), err)
	}
}

func TestHelperDialOutside(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	conn, err := (&netDialer).DialContext(context.Background(), "tcp", "198.51.100.7:80")
	if err == nil {
		conn.Close()
		os.Stdout.WriteString("reached-outside\n")
		return
	}
	os.Stdout.WriteString("refused: " + err.Error() + "\n")
}

// toolboxImage loads an image whose entrypoint is this test binary, idle;
// ref is in its config, so each ref is a distinct image.
func toolboxImage(t *testing.T, rt *Runtime, ref string) {
	t.Helper()
	self, _ := os.Executable()
	bin, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	l, diffID := layer(t,
		entry{Name: "bin/"}, entry{Name: "bin/helper", Body: string(bin), Mode: 0o755},
		entry{Name: "etc/"}, entry{Name: "etc/passwd", Body: "root:x:0:0::/root:/bin/sh\n"},
		entry{Name: "tmp/"}, entry{Name: "work/"},
	)
	r, _ := archive(t, ref, imageConfig{
		Entrypoint: []string{"/bin/helper", "-test.run=^TestHelperSleep$"},
		Env:        []string{"HKR_IN_TOOLBOX=1", "PATH=/bin", "IMAGE_REF=" + ref},
	}, []string{diffID}, l)
	defer r.Close()
	if err := rt.Load(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// runtimeDir is a tmpfs: overlayfs refuses an upper directory on another
// overlay, which is what a container's own root is.
func runtimeDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir
}

func newRuntime(t *testing.T, dir string) *Runtime {
	t.Helper()
	rt, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func provision(t *testing.T, rt *Runtime, runID string) string {
	t.Helper()
	return provisionWith(t, rt, runID, runtime.Limits{})
}

func provisionWith(t *testing.T, rt *Runtime, runID string, limits runtime.Limits) string {
	t.Helper()
	toolboxImage(t, rt, "toolbox:"+runID)
	started, err := rt.Provision(context.Background(), runtime.Spec{Image: "toolbox:" + runID, RunID: runID, ConnectorID: "c1", Workdir: "/work", Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Remove(context.Background(), started.ID) })
	return started.ID
}

func mounted(t *testing.T, under string) []string {
	t.Helper()
	raw, _ := os.ReadFile("/proc/self/mountinfo")
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 4 && strings.HasPrefix(f[4], under+"/") {
			out = append(out, f[4])
		}
	}
	return out
}

func TestLifecycle(t *testing.T) {
	dir := runtimeDir(t)
	rt := newRuntime(t, dir)
	ctx := context.Background()
	id := provision(t, rt, "r1")

	if state, err := rt.State(ctx, id); err != nil || state != "running" {
		t.Fatalf("state %q %v", state, err)
	}
	pid, err := rt.PID(ctx, id)
	if err != nil || pid <= 1 {
		t.Fatalf("pid %d %v", pid, err)
	}
	theirs, _ := os.Readlink("/proc/" + itoa(pid) + "/ns/net")
	ours, _ := os.Readlink("/proc/self/ns/net")
	if theirs == "" || theirs == ours {
		t.Fatalf("the toolbox shares our network namespace: %q", theirs)
	}
	res, err := rt.Exec(ctx, id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperEcho$"}, Env: []string{"EXTRA=yes"}})
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Output), "echo-ok yes") {
		t.Fatalf("exec %d %q %v", res.ExitCode, res.Output, err)
	}
	if err := rt.WriteFile(ctx, id, "/work/note", []byte("hi")); err != nil {
		t.Fatal(err)
	}
	out, err := rt.CopyOut(ctx, id, "/work")
	if err != nil {
		t.Fatal(err)
	}
	if names := tarNames(t, out); !contains(names, "work/note") {
		t.Fatalf("copy out %v", names)
	}
	_ = out.Close()

	if err := rt.Stop(ctx, id); err != nil {
		t.Fatal(err)
	}
	if state, _ := rt.State(ctx, id); state != "stopped" {
		t.Fatalf("after stop: %q", state)
	}
	if err := rt.Remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	if state, _ := rt.State(ctx, id); state != "gone" {
		t.Fatalf("after remove: %q", state)
	}
	if m := mounted(t, dir); len(m) != 0 {
		t.Fatalf("mounts left behind: %v", m)
	}
}

func TestExecTimeoutAndCap(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	ctx := context.Background()
	id := provision(t, rt, "r2")

	start := time.Now()
	res, err := rt.Exec(ctx, id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperSleep$"}, Timeout: time.Second})
	if err != nil || res.ExitCode != 137 || time.Since(start) > 3*time.Second {
		t.Fatalf("timed-out exec: %d after %v (%v)", res.ExitCode, time.Since(start), err)
	}
	if n := sleepers(t); n != 1 {
		t.Fatalf("%d idle helpers run; the timed-out one should be gone, leaving the entrypoint", n)
	}

	res, err = rt.Exec(ctx, id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperBig$"}})
	if err != nil || len(res.Output) != runtime.MaxOutput+len(runtime.Truncated) || !strings.HasSuffix(string(res.Output), runtime.Truncated) {
		t.Fatalf("big exec: %d bytes %v", len(res.Output), err)
	}
}

// sleepers counts the idle helpers running on the host: the entrypoint,
// and any exec that was not killed.
func sleepers(t *testing.T) int {
	t.Helper()
	entries, _ := os.ReadDir("/proc")
	n := 0
	for _, e := range entries {
		cmd, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && string(cmd) == "/bin/helper\x00-test.run=^TestHelperSleep$\x00" {
			n++
		}
	}
	return n
}

func TestSurvivesAConnectorRestart(t *testing.T) {
	dir := runtimeDir(t)
	id := provision(t, newRuntime(t, dir), "r3")

	again := newRuntime(t, dir)
	list, err := again.List(context.Background(), "hkr.run_id", "r3")
	if err != nil || len(list) != 1 || list[0].ID != id || list[0].PID <= 1 {
		t.Fatalf("after a restart: %+v %v", list, err)
	}
	if err := again.Remove(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if m := mounted(t, dir); len(m) != 0 {
		t.Fatalf("mounts left behind: %v", m)
	}
}

func TestTheFenceAppliesToABundledToolbox(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	ctx := context.Background()
	id := provision(t, rt, "r4")
	pid, _ := rt.PID(ctx, id)

	if err := run(ctx, "ip", "link", "add", "lanb0", "type", "dummy"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = run(context.Background(), "ip", "link", "del", "lanb0")
		_ = netplumb.Teardown(context.Background())
	})
	_ = run(ctx, "ip", "link", "set", "lanb0", "up")
	plan := netplumb.Plan{
		PID: pid, Parent: "lanb0", Address: netip.MustParsePrefix("10.88.0.200/24"),
		Fence: netplumb.Fence{Boundary: boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/24")}}},
	}
	if err := netplumb.Apply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	res, err := rt.Exec(ctx, id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperDialOutside$"}, Timeout: 10 * time.Second})
	if err != nil || !strings.Contains(string(res.Output), "refused:") {
		t.Fatalf("from the bundled toolbox: %q %v", res.Output, err)
	}
}

func TestProvisionPrunesUnusedImages(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	toolboxImage(t, rt, "old:1")
	old, err := rt.images.Get("old:1")
	if err != nil {
		t.Fatal(err)
	}
	provision(t, rt, "r5")
	if _, err := os.Stat(old.Rootfs); err == nil {
		t.Fatalf("an image no toolbox uses survived a provision: %v", imageDirs(t, rt))
	}
	if n := len(imageDirs(t, rt)); n != 1 {
		t.Fatalf("%d images kept, want the one in use", n)
	}
}

func imageDirs(t *testing.T, rt *Runtime) []string {
	t.Helper()
	entries, _ := os.ReadDir(rt.images.Dir)
	var out []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

var netDialer = net.Dialer{Timeout: 3 * time.Second}

func run(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }

// The kernel holds the toolbox to its limits, and what it writes is
// measured.
func TestTheToolboxIsHeldToItsLimits(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	id := provisionWith(t, rt, "rlim", runtime.Limits{Memory: 256 << 20, Pids: 64})
	cgroup := filepath.Join("/sys/fs/cgroup/hkr-connector", id)
	for file, want := range map[string]string{"memory.max": "268435456", "memory.swap.max": "0", "pids.max": "64"} {
		raw, err := os.ReadFile(filepath.Join(cgroup, file))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got := strings.TrimSpace(string(raw)); got != want {
			t.Errorf("%s is %s, want %s", file, got, want)
		}
	}
	before, err := rt.Usage(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.WriteFile(context.Background(), id, "/tmp/big", make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if after, _ := rt.Usage(context.Background(), id); after < before+1<<20 {
		t.Fatalf("usage %d then %d after writing 1 MiB", before, after)
	}
}

// TestHelperInitOutput says what the toolbox's init writes to, and writes a
// lot there.
func TestHelperInitOutput(t *testing.T) {
	if os.Getenv("HKR_IN_TOOLBOX") == "" {
		t.Skip("helper")
	}
	for _, fd := range []string{"1", "2"} {
		target, _ := os.Readlink("/proc/1/fd/" + fd)
		os.Stdout.WriteString(fd + " " + strings.SplitN(target, ":", 2)[0] + "\n")
	}
	if f, err := os.OpenFile("/proc/1/fd/1", os.O_WRONLY, 0); err == nil {
		_, _ = f.Write(bytes.Repeat([]byte("x"), 1<<20))
		_ = f.Close()
	}
}

// The toolbox's init writes to a pipe the connector drains, never to a file
// on the host, which root in the toolbox could make a setuid program.
func TestTheToolboxsOutputIsAPipe(t *testing.T) {
	rt := newRuntime(t, runtimeDir(t))
	id := provision(t, rt, "rout")
	res, err := rt.Exec(context.Background(), id, runtime.ExecSpec{Cmd: []string{"/bin/helper", "-test.run=^TestHelperInitOutput$"}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.Output); !strings.Contains(got, "1 pipe\n2 pipe\n") {
		t.Fatalf("init writes to (exit %d):\n%s", res.ExitCode, got)
	}
}
