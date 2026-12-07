//go:build linux

package bundled

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// stateRoot is crun's own state; it lives in /run, so a reboot clears it.
const stateRoot = "/run/hkr-connector/crun"

// stopGrace is how long Stop gives the toolbox after SIGTERM.
var stopGrace = 10 * time.Second

// Runtime runs toolboxes with the embedded crun: one OCI bundle each,
// under dir/containers, over an image unpacked under dir/images.
type Runtime struct {
	dir    string
	crun   string
	images *Images
	kernel string
	// InitBinary is mounted as the toolbox's PID 1: the connector itself.
	InitBinary string

	execs atomic.Int64
	// claims keeps prune from an image a toolbox has picked but not yet
	// recorded as its own.
	claims sync.Mutex
}

// limitControllers are the cgroup controllers the toolbox's limits need.
var limitControllers = []string{"memory", "pids"}

// enableControllers hands the limit controllers down from root, as systemd
// does, so crun can set the toolbox's limits; without them it would refuse
// to start any toolbox.
func enableControllers(root string) error {
	enabled, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
	if err != nil {
		return err
	}
	have := strings.Fields(string(enabled))
	for _, c := range limitControllers {
		if slices.Contains(have, c) {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+"+c), 0); err != nil {
			return fmt.Errorf("the bundled runtime needs the %s cgroup controller to limit the toolbox, and could not enable it: %w", c, err)
		}
	}
	return nil
}

// New prepares the bundled runtime under dir, or says what the machine
// lacks for it.
func New(dir string) (*Runtime, error) {
	filesystems, _ := os.ReadFile("/proc/filesystems")
	if !bytes.Contains(filesystems, []byte("\toverlay\n")) {
		return nil, errors.New("the bundled runtime needs overlayfs: load the overlay module")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return nil, errors.New("the bundled runtime needs cgroup v2")
	}
	if err := enableControllers("/sys/fs/cgroup"); err != nil {
		return nil, err
	}
	crun, err := Crun(filepath.Join(dir, "bin"))
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "containers"), 0o700); err != nil {
		return nil, err
	}
	images := &Images{Dir: filepath.Join(dir, "images")}
	if err := images.Clean(); err != nil {
		return nil, err
	}
	var u unix.Utsname
	_ = unix.Uname(&u)
	return &Runtime{
		dir: dir, crun: crun, images: images,
		kernel: unix.ByteSliceToString(u.Release[:]), InitBinary: self,
	}, nil
}

func (r *Runtime) bundle(id string) string { return filepath.Join(r.dir, "containers", id) }

func (r *Runtime) rootfs(id string) string { return filepath.Join(r.bundle(id), "rootfs") }

func (r *Runtime) command(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, r.crun, append([]string{"--root", stateRoot}, args...)...)
}

func (r *Runtime) crunRun(ctx context.Context, args ...string) error {
	out, err := r.command(ctx, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("crun %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Load unpacks an image from a `docker save` tarball.
func (r *Runtime) Load(_ context.Context, tarball io.Reader) error {
	if _, err := r.images.Load(tarball); err != nil {
		return err
	}
	r.prune()
	return nil
}

type meta struct {
	Labels  map[string]string `json:"labels"`
	Created time.Time         `json:"created"`
	Image   string            `json:"image"`
}

// Provision starts the toolbox for s from an image Load unpacked, over an
// overlay of it, with no network until netplumb gives it one.
func (r *Runtime) Provision(ctx context.Context, s runtime.Spec) (runtime.Started, error) {
	id, err := containerID(s.RunID)
	if err != nil {
		return runtime.Started{}, err
	}
	img, err := r.claim(id, s)
	if err != nil {
		return runtime.Started{}, err
	}
	dir := r.bundle(id)
	started := false
	defer func() {
		if !started {
			_ = r.Remove(context.WithoutCancel(ctx), id)
		}
	}()
	if err := r.mountRootfs(dir, img.Rootfs); err != nil {
		return runtime.Started{}, err
	}
	paths := BundlePaths{Init: r.InitBinary, Hosts: filepath.Join(dir, "hosts"), Resolv: filepath.Join(dir, "resolv.conf")}
	config, err := Config(img, s, id, paths, r.kernel)
	if err != nil {
		return runtime.Started{}, err
	}
	if err := writeBundle(dir, config, paths); err != nil {
		return runtime.Started{}, err
	}
	if err := r.start(ctx, dir, id); err != nil {
		return runtime.Started{}, err
	}
	started = true
	r.prune()
	return runtime.Started{ID: id}, nil
}

// claim makes the toolbox's bundle, recording the image it runs.
func (r *Runtime) claim(id string, s runtime.Spec) (Image, error) {
	r.claims.Lock()
	defer r.claims.Unlock()
	img, err := r.images.Get(s.Image)
	if err != nil {
		return Image{}, err
	}
	if err := os.Mkdir(r.bundle(id), 0o700); err != nil {
		if os.IsExist(err) {
			return Image{}, fmt.Errorf("container %s already exists", id)
		}
		return Image{}, err
	}
	raw, _ := json.MarshalIndent(meta{
		Labels: map[string]string{"hkr.run_id": s.RunID, "hkr.connector": s.ConnectorID}, Created: time.Now(), Image: img.ID,
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(r.bundle(id), "meta.json"), raw, 0o644); err != nil {
		_ = os.RemoveAll(r.bundle(id))
		return Image{}, err
	}
	return img, nil
}

func (r *Runtime) mountRootfs(dir, lower string) error {
	for _, d := range []string{"upper", "work", "rootfs"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return err
		}
	}
	opts := "lowerdir=" + lower + ",upperdir=" + filepath.Join(dir, "upper") + ",workdir=" + filepath.Join(dir, "work")
	if err := unix.Mount("overlay", filepath.Join(dir, "rootfs"), "overlay", 0, opts); err != nil {
		return fmt.Errorf("mounting the toolbox's root: %w", err)
	}
	return nil
}

func writeBundle(dir string, config *specs.Spec, paths BundlePaths) error {
	resolv, err := hostResolv()
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(config, "", "  ")
	files := map[string][]byte{
		paths.Hosts: []byte(HostsFile(config.Hostname)), paths.Resolv: resolv, filepath.Join(dir, "config.json"): raw,
	}
	for path, raw := range files {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// hostResolv is the resolver configuration the toolbox gets: the host's,
// or the upstream one when the host uses systemd-resolved's local stub,
// which the toolbox cannot reach.
func hostResolv() ([]byte, error) {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	if bytes.Contains(raw, []byte("127.0.0.53")) {
		if upstream, err := os.ReadFile("/run/systemd/resolve/resolv.conf"); err == nil {
			return upstream, nil
		}
	}
	return raw, nil
}

// start runs the toolbox detached. Its output goes to a log in the
// bundle: crun hands the toolbox its own stdio, which a pipe would leave
// open for as long as the toolbox runs.
// start runs the toolbox with its output on a pipe the connector drains,
// never on a host file, which root in the toolbox could reopen through
// /proc/1/fd and make a setuid program. The last of it is kept for errors.
func (r *Runtime) start(ctx context.Context, dir, id string) error {
	out, in, err := os.Pipe()
	if err != nil {
		return err
	}
	tail := &lastBytes{max: 2048}
	drained := make(chan struct{})
	go func() {
		_, _ = io.Copy(tail, out)
		_ = out.Close()
		close(drained)
	}()
	cmd := r.command(ctx, "run", "--detach", "--bundle", dir, id)
	cmd.Stdout, cmd.Stderr = in, in
	err = cmd.Run()
	_ = in.Close() // the toolbox keeps its own end
	if err != nil {
		select {
		case <-drained:
		case <-time.After(2 * time.Second):
		}
		return fmt.Errorf("crun run: %w: %s", err, strings.TrimSpace(tail.String()))
	}
	return nil
}

// lastBytes keeps the last max bytes written to it.
type lastBytes struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (l *lastBytes) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	if extra := len(l.buf) - l.max; extra > 0 {
		l.buf = append(l.buf[:0], l.buf[extra:]...)
	}
	return len(p), nil
}

func (l *lastBytes) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.buf)
}

// prune drops unpacked images no toolbox uses.
func (r *Runtime) prune() {
	r.claims.Lock()
	defer r.claims.Unlock()
	keep := map[string]bool{}
	for _, m := range r.metas() {
		keep[m.Image] = true
	}
	_ = r.images.Prune(keep)
}

func (r *Runtime) metas() map[string]meta {
	out := map[string]meta{}
	entries, _ := os.ReadDir(filepath.Join(r.dir, "containers"))
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(r.bundle(e.Name()), "meta.json"))
		if err != nil {
			continue
		}
		var m meta
		if json.Unmarshal(raw, &m) == nil {
			out[e.Name()] = m
		}
	}
	return out
}

type crunState struct {
	Pid    int    `json:"pid"`
	Status string `json:"status"`
}

func (r *Runtime) state(ctx context.Context, id string) (crunState, error) {
	out, err := r.command(ctx, "state", id).Output()
	if err != nil {
		return crunState{}, err
	}
	var s crunState
	return s, json.Unmarshal(out, &s)
}

// State is "running", "stopped" or "gone".
func (r *Runtime) State(ctx context.Context, id string) (string, error) {
	if err := validID(id); err != nil {
		return "", err
	}
	if _, err := os.Stat(r.bundle(id)); err != nil {
		return "gone", nil
	}
	s, err := r.state(ctx, id)
	switch {
	case notExist(err):
		return "stopped", nil
	case err != nil:
		// crun could not tell: the toolbox may well be running.
		return "", fmt.Errorf("toolbox %s: %w", id, err)
	case s.Status == "running":
		return "running", nil
	}
	return "stopped", nil
}

// validID is an id containerID could have made: anything else, "" included,
// could name some other path under the runtime's directory.
func validID(id string) error {
	run, ok := strings.CutPrefix(id, "hkr-")
	if !ok || !runIDs.MatchString(run) {
		return fmt.Errorf("%q is not a toolbox of the bundled runtime", id)
	}
	return nil
}

// isMountPoint is path being a mount point: on another device than its parent.
func isMountPoint(path string) bool {
	var st, parent unix.Stat_t
	if unix.Lstat(path, &st) != nil || unix.Lstat(filepath.Dir(path), &parent) != nil {
		return false
	}
	return st.Dev != parent.Dev
}

// notExist is crun saying it knows no such container.
func notExist(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		text += string(exit.Stderr)
	}
	return strings.Contains(text, "No such file or directory") || strings.Contains(text, "does not exist")
}

// PID is the toolbox's init, whose network namespace netplumb fills.
func (r *Runtime) PID(ctx context.Context, id string) (int, error) {
	if err := validID(id); err != nil {
		return 0, err
	}
	s, err := r.state(ctx, id)
	if err != nil {
		return 0, fmt.Errorf("toolbox %s: %w", id, err)
	}
	if s.Pid <= 0 {
		return 0, fmt.Errorf("toolbox %s is %s", id, s.Status)
	}
	return s.Pid, nil
}

// Exec runs a command in the toolbox as its own process runs, and waits.
// On timeout the command is killed, answering 137 as Docker would.
func (r *Runtime) Exec(ctx context.Context, id string, s runtime.ExecSpec) (runtime.ExecResult, error) {
	if err := validID(id); err != nil {
		return runtime.ExecResult{}, err
	}
	started := time.Now()
	if _, err := r.PID(ctx, id); err != nil {
		return runtime.ExecResult{}, err
	}
	n := r.execs.Add(1)
	processFile := filepath.Join(r.bundle(id), "exec-"+strconv.FormatInt(n, 10)+".json")
	pidFile := strings.TrimSuffix(processFile, ".json") + ".pid"
	defer func() { _ = os.Remove(processFile); _ = os.Remove(pidFile) }()
	if err := r.writeProcess(id, s, processFile); err != nil {
		return runtime.ExecResult{}, err
	}

	out, in, err := os.Pipe()
	if err != nil {
		return runtime.ExecResult{}, err
	}
	// Not ctx: on timeout the command is killed by its pid, below.
	cmd := r.command(context.WithoutCancel(ctx), "exec", "--process", processFile, "--pid-file", pidFile, id)
	cmd.Stdout, cmd.Stderr = in, in
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		_ = out.Close()
		return runtime.ExecResult{}, err
	}
	_ = in.Close()
	output := make(chan []byte, 1)
	go func() { output <- capped(out, runtime.MaxOutput) }()
	defer func() { _ = out.Close() }()

	var waitErr error
	waited := make(chan struct{})
	go func() { waitErr = cmd.Wait(); close(waited) }()
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	code := 0
	select {
	case <-waited:
		var exit *exec.ExitError
		if waitErr != nil && !errors.As(waitErr, &exit) {
			return runtime.ExecResult{}, waitErr
		}
		code = cmd.ProcessState.ExitCode()
	case <-ctx.Done():
		killExec(pidFile, id)
		_ = cmd.Process.Kill()
		<-waited
		code = 128 + int(syscall.SIGKILL)
	}
	return runtime.ExecResult{Output: collect(ctx, output, out), ExitCode: code, Duration: time.Since(started)}, nil
}

// outputGrace is how long output may keep coming once the deadline passed.
const outputGrace = 2 * time.Second

// collect waits for the exec's output. Past the deadline, something the
// command left behind may hold the pipe open: after outputGrace it is
// closed, keeping what was read.
func collect(ctx context.Context, output chan []byte, pipe *os.File) []byte {
	if ctx.Err() == nil {
		select {
		case o := <-output:
			return o
		case <-ctx.Done():
		}
	}
	select {
	case o := <-output:
		return o
	case <-time.After(outputGrace):
		_ = pipe.Close()
		return <-output
	}
}

// killExec kills the command crun exec started and the children still in
// its process group; killing crun alone would leave them running. By the
// time it runs, the number may be another process's: it kills only one
// still in the toolbox's cgroup, through a pidfd.
func killExec(pidFile, id string) {
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(pidfd) }()
	cgroup, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil || !strings.Contains(string(cgroup), "/hkr-connector/"+id+"\n") {
		return
	}
	// The pidfd still holds that process, so its number is still its own.
	if unix.PidfdSendSignal(pidfd, 0, nil, 0) != nil {
		return
	}
	_ = unix.Kill(-pid, unix.SIGKILL)
	_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
}

// writeProcess is the exec's process: the toolbox's own user, capabilities
// and environment, with the command's.
func (r *Runtime) writeProcess(id string, s runtime.ExecSpec, file string) error {
	raw, err := os.ReadFile(filepath.Join(r.bundle(id), "config.json"))
	if err != nil {
		return fmt.Errorf("toolbox %s: %w", id, err)
	}
	var config specs.Spec
	if err := json.Unmarshal(raw, &config); err != nil {
		return err
	}
	p := *config.Process
	p.Args = s.Cmd
	if s.Workdir != "" {
		p.Cwd = s.Workdir
	}
	for _, kv := range s.Env {
		k, _, _ := strings.Cut(kv, "=")
		p.Env = append(slices.DeleteFunc(slices.Clone(p.Env), func(e string) bool { return strings.HasPrefix(e, k+"=") }), kv)
	}
	out, _ := json.Marshal(p)
	return os.WriteFile(file, out, 0o600)
}

// capped reads r to its end, keeping at most max bytes and marking a cut.
func capped(r io.Reader, max int) []byte {
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, io.LimitReader(r, int64(max)))
	if n, _ := io.Copy(io.Discard, r); n > 0 {
		buf.WriteString(runtime.Truncated)
	}
	return buf.Bytes()
}

// WriteFile puts contents at file inside the toolbox.
func (r *Runtime) WriteFile(_ context.Context, id, file string, contents []byte) error {
	if err := validID(id); err != nil {
		return err
	}
	return writeFile(r.rootfs(id), file, contents)
}

// CopyIn unpacks a tar stream into dir inside the toolbox.
func (r *Runtime) CopyIn(_ context.Context, id, dir string, tarball io.Reader) error {
	if err := validID(id); err != nil {
		return err
	}
	return copyIn(r.rootfs(id), dir, tarball)
}

// CopyOut streams dir out of the toolbox as tar; the caller closes it.
func (r *Runtime) CopyOut(_ context.Context, id, dir string) (io.ReadCloser, error) {
	if err := validID(id); err != nil {
		return nil, err
	}
	return copyOut(r.rootfs(id), dir)
}

// Stop sends the toolbox SIGTERM, and after stopGrace kills every process
// in its cgroup: one tracing init could otherwise keep it up.
func (r *Runtime) Stop(ctx context.Context, id string) error {
	for _, step := range []struct {
		kill []string
		wait time.Duration
	}{{[]string{"kill", id, "TERM"}, stopGrace}, {[]string{"kill", "--all", id, "KILL"}, 2 * time.Second}} {
		state, err := r.State(ctx, id)
		if err != nil {
			return err
		}
		if state != "running" {
			return nil
		}
		_ = r.crunRun(ctx, step.kill...)
		deadline := time.Now().Add(step.wait)
		for time.Now().Before(deadline) {
			if state, err := r.State(ctx, id); err == nil && state != "running" {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return fmt.Errorf("toolbox %s did not stop", id)
}

// Remove deletes the toolbox, its root and its bundle. crun deletes it
// first, whatever the request's context: the bundle goes
// only once crun has killed the toolbox or knows no such container.
func (r *Runtime) Remove(ctx context.Context, id string) error {
	if err := validID(id); err != nil {
		return err
	}
	if err := r.crunRun(context.WithoutCancel(ctx), "delete", "--force", id); err != nil && !notExist(err) {
		return err
	}
	if isMountPoint(r.rootfs(id)) {
		if err := unix.Unmount(r.rootfs(id), unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("unmounting the toolbox's root: %w", err)
		}
	}
	return os.RemoveAll(r.bundle(id))
}

// List returns the toolboxes labelled label=value.
func (r *Runtime) List(ctx context.Context, label, value string) ([]runtime.Container, error) {
	var out []runtime.Container
	for id, m := range r.metas() {
		if m.Labels[label] != value {
			continue
		}
		c := runtime.Container{ID: id, RunID: m.Labels["hkr.run_id"], Created: m.Created}
		if s, err := r.state(ctx, id); err == nil {
			c.PID = s.Pid
		}
		out = append(out, c)
	}
	return out, nil
}

// Usage is the size of what the toolbox wrote: its overlay's upper layer.
func (r *Runtime) Usage(_ context.Context, id string) (int64, error) {
	if err := validID(id); err != nil {
		return 0, err
	}
	return diskUsage(filepath.Join(r.bundle(id), "upper"))
}

// PruneImages has nothing to do: Load already drops the images no toolbox
// uses.
func (r *Runtime) PruneImages(context.Context, string, ...string) error { return nil }
