//go:build dockerload

// A toolbox's whole life on a real Docker or Podman. The test binary is the
// toolbox, so build it static (`make engine.test`), and run it as root where
// the engine's socket is. HKR_TEST_SOCKET picks an engine; by default it is
// the one the connector would use.
package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const testImage = "hkr-engine-test:1"

func inToolbox() bool { return os.Getenv("HKR_IN_TOOLBOX") != "" }

func TestHelperSleep(t *testing.T) {
	if !inToolbox() {
		t.Skip("helper")
	}
	time.Sleep(time.Hour)
}

// TestHelperLook prints what the toolbox can see and do, one line each.
func TestHelperLook(t *testing.T) {
	if !inToolbox() {
		t.Skip("helper")
	}
	_, xdp := unix.Socket(unix.AF_XDP, unix.SOCK_RAW, 0)
	packet, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	fmt.Println("af_xdp:", xdp)
	fmt.Println("af_xdp, high bits:", rawSocket(1<<32|unix.AF_XDP))
	fmt.Println("af_alg:", rawSocket(unix.AF_ALG))
	fmt.Println("packet socket:", err)
	fmt.Println("auxdata:", unix.SetsockoptInt(packet, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1))
	fmt.Println("qdisc bypass:", unix.SetsockoptInt(packet, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1))
	fmt.Println("qdisc bypass, high bits:", rawSetsockopt(packet, 1<<32|unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS))
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "CapBnd:") || strings.HasPrefix(line, "NoNewPrivs:") {
			fmt.Println(strings.Join(strings.Fields(line), " "))
		}
	}
	links, _ := net.Interfaces()
	for _, l := range links {
		if l.Flags&net.FlagUp != 0 && l.Flags&net.FlagLoopback == 0 {
			fmt.Println("link up:", l.Name)
		}
	}
	hosts, _ := os.ReadFile("/etc/hosts")
	fmt.Println("hkr.link:", strings.Contains(string(hosts), LinkIP))
	cwd, _ := os.Getwd()
	fmt.Println("cwd:", cwd, "env:", os.Getenv("FROM_RUN"), os.Getenv("FROM_EXEC"))
	for _, p := range []string{"/tmp", "/etc/opencode"} {
		if info, err := os.Stat(p); err == nil {
			fmt.Println(p, info.Mode())
		}
	}
	if raw, err := os.ReadFile("/real/new/file"); err == nil {
		fmt.Println("through a symlink:", string(raw))
	}
	os.Exit(7)
}

// rawSocket calls socket() with a full 64-bit family register.
func rawSocket(family uint64) error {
	fd, _, errno := unix.Syscall(unix.SYS_SOCKET, uintptr(family), unix.SOCK_RAW, 0)
	if errno != 0 {
		return errno
	}
	return unix.Close(int(fd))
}

func rawSetsockopt(fd int, level uint64, option int) error {
	one := int32(1)
	_, _, errno := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(option), uintptr(unsafe.Pointer(&one)), 4, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func tarOf(t *testing.T, headers []*tar.Header, bodies map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		h.Size = int64(len(bodies[h.Name]))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(bodies[h.Name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// toolboxImage is a `docker save` tarball of an image that is this binary.
func toolboxImage(t *testing.T) []byte {
	t.Helper()
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	layer := tarOf(t, []*tar.Header{
		{Name: "helper", Mode: 0o755},
		{Name: "tmp/", Typeflag: tar.TypeDir, Mode: 0o1777},
		{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "real/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "work/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/real"},
	}, map[string][]byte{"helper": self})
	sum := sha256.Sum256(layer)
	config, _ := json.Marshal(map[string]any{
		"architecture": goruntime.GOARCH, "os": "linux",
		"config": map[string]any{"Entrypoint": []string{"/helper", "-test.run=^TestHelperSleep$"}, "Env": []string{"HKR_IN_TOOLBOX=1"}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(sum[:])}},
	})
	manifest, _ := json.Marshal([]any{map[string]any{"Config": "config.json", "RepoTags": []string{testImage}, "Layers": []string{"layer.tar"}}})
	return tarOf(t, []*tar.Header{{Name: "manifest.json", Mode: 0o644}, {Name: "config.json", Mode: 0o644}, {Name: "layer.tar", Mode: 0o644}},
		map[string][]byte{"manifest.json": manifest, "config.json": config, "layer.tar": layer})
}

func TestARealEngineRunsAToolbox(t *testing.T) {
	sockets := DefaultSockets()
	if s := os.Getenv("HKR_TEST_SOCKET"); s != "" {
		sockets = []string{s}
	}
	e, err := DetectIn(sockets)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("engine: %s", e.Name())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if _, err := e.Provision(ctx, Spec{Image: "hkr-engine-test:missing", RunID: "missing"}); !errors.Is(err, ErrImageMissing) {
		t.Errorf("a missing image: %v", err)
	}
	if err := e.Load(ctx, bytes.NewReader(toolboxImage(t))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if resp, err := e.do(context.Background(), http.MethodDelete, "/images/"+testImage+"?force=1", nil, nil, nil); err == nil {
			_ = resp.Body.Close()
		}
	})
	limits := Limits{Memory: 512 << 20, Pids: 256}
	started, err := e.Provision(ctx, Spec{Image: testImage, RunID: "enginetest", ConnectorID: "c1", Workdir: "/work", Env: [][2]string{{"FROM_RUN", "run"}}, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	id := started.ID
	t.Cleanup(func() { _ = e.Remove(context.Background(), id) })

	if state, err := e.State(ctx, id); err != nil || state != "running" {
		t.Fatalf("state %q %v: %s", state, err, why(ctx, e, id))
	}
	if pid, err := e.PID(ctx, id); err != nil || pid <= 1 {
		t.Errorf("pid %d %v", pid, err)
	}
	var inspect struct {
		HostConfig struct {
			Memory, MemorySwap int64
			PidsLimit          *int64
		}
	}
	if err := e.json(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &inspect); err != nil {
		t.Fatal(err)
	}
	if h := inspect.HostConfig; h.Memory != limits.Memory || h.MemorySwap != limits.Memory || h.PidsLimit == nil || *h.PidsLimit != limits.Pids {
		t.Errorf("limits applied %+v", h)
	}
	if list, err := e.List(ctx, "hkr.connector", "c1"); err != nil || len(list) != 1 || list[0].ID != id || list[0].RunID != "enginetest" {
		t.Errorf("list %+v %v", list, err)
	}

	for _, file := range []string{"/etc/opencode/deep/opencode.json", "/tmp/plain", "/link/new/file"} {
		if err := e.WriteFile(ctx, id, file, []byte("data")); err != nil {
			t.Errorf("write %s: %v", file, err)
		}
	}
	in := tarOf(t, []*tar.Header{{Name: "in/copied", Mode: 0o644}}, map[string][]byte{"in/copied": []byte("copied")})
	if err := e.CopyIn(ctx, id, "/tmp", bytes.NewReader(in)); err != nil {
		t.Errorf("copy in: %v", err)
	}
	if names := copiedOut(ctx, t, e, id, "/tmp/in"); !slices.Contains(names, "in/copied") {
		t.Errorf("copy out gave %v", names)
	}
	if used, err := e.Usage(ctx, id); err != nil || used <= 0 {
		t.Errorf("usage %d %v after writing files", used, err)
	}

	res, err := e.Exec(ctx, id, ExecSpec{Cmd: []string{"/helper", "-test.run=^TestHelperLook$"}, Workdir: "/tmp", Env: []string{"FROM_EXEC=exec"}})
	if err != nil || res.ExitCode != 7 {
		t.Fatalf("exec %d %v: %s", res.ExitCode, err, res.Output)
	}
	want := `af_xdp: operation not permitted
af_xdp, high bits: operation not permitted
af_alg: operation not permitted
packet socket: <nil>
auxdata: <nil>
qdisc bypass: operation not permitted
qdisc bypass, high bits: operation not permitted
CapBnd: 00000000000020eb
NoNewPrivs: 1
hkr.link: true
cwd: /tmp env: run exec
/tmp dtrwxrwxrwx
/etc/opencode drwxr-xr-x
through a symlink: data
`
	if string(res.Output) != want {
		t.Errorf("from inside:\n%s\nwant:\n%s", res.Output, want)
	}

	if err := e.Stop(ctx, id); err != nil {
		t.Errorf("stop: %v", err)
	}
	if state, err := e.State(ctx, id); err != nil || state != "stopped" {
		t.Errorf("after stop: %q %v", state, err)
	}
	if err := e.Remove(ctx, id); err != nil {
		t.Errorf("remove: %v", err)
	}
	if state, err := e.State(ctx, id); err != nil || state != "gone" {
		t.Errorf("after remove: %q %v", state, err)
	}
}

func copiedOut(ctx context.Context, t *testing.T, e *Engine, id, dir string) []string {
	t.Helper()
	out, err := e.CopyOut(ctx, id, dir)
	if err != nil {
		t.Errorf("copy out: %v", err)
		return nil
	}
	defer func() { _ = out.Close() }()
	var names []string
	tr := tar.NewReader(out)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Errorf("copy out: %v", err)
			return names
		}
		names = append(names, h.Name)
	}
}

// why is what the engine knows of a container that did not stay up.
func why(ctx context.Context, e *Engine, id string) string {
	var out strings.Builder
	for _, p := range []string{"/json", "/logs?stdout=1&stderr=1"} {
		if resp, err := e.do(ctx, http.MethodGet, "/containers/"+id+p, nil, nil, nil); err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 3000))
			_ = resp.Body.Close()
			out.Write(raw)
			out.WriteString("\n")
		}
	}
	return out.String()
}
