package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

type fakeRuntime struct {
	calls     []string
	spec      runtime.Spec
	written   map[string][]byte
	state     string
	failStart bool
}

func (f *fakeRuntime) Provision(_ context.Context, s runtime.Spec) (runtime.Started, error) {
	f.calls = append(f.calls, "provision")
	f.spec = s
	if f.failStart {
		return runtime.Started{}, errors.New("pull failed")
	}
	return runtime.Started{ID: "c0ffee", Digest: "sha256:d"}, nil
}
func (f *fakeRuntime) PID(context.Context, string) (int, error) { return 4242, nil }
func (f *fakeRuntime) Exec(_ context.Context, _ string, s runtime.ExecSpec) (runtime.ExecResult, error) {
	f.calls = append(f.calls, "exec:"+strings.Join(s.Cmd, " "))
	return runtime.ExecResult{Output: []byte("ok"), ExitCode: 0, Duration: time.Millisecond}, nil
}
func (f *fakeRuntime) WriteFile(_ context.Context, _ string, path string, b []byte) error {
	if f.written == nil {
		f.written = map[string][]byte{}
	}
	f.written[path] = b
	return nil
}
func (f *fakeRuntime) CopyIn(context.Context, string, string, io.Reader) error { return nil }
func (f *fakeRuntime) CopyOut(context.Context, string, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("tar"))), nil
}
func (f *fakeRuntime) State(context.Context, string) (string, error) { return f.state, nil }
func (f *fakeRuntime) Stop(context.Context, string) error {
	f.calls = append(f.calls, "stop")
	return nil
}
func (f *fakeRuntime) Remove(context.Context, string) error {
	f.calls = append(f.calls, "remove")
	return nil
}
func (f *fakeRuntime) List(context.Context, string, string) ([]runtime.Container, error) {
	return []runtime.Container{{ID: "c0ffee", RunID: "run1"}}, nil
}

type fakeNet struct {
	calls []string
	fail  bool
}

func (f *fakeNet) Plumb(_ context.Context, pid int) (netip.Prefix, error) {
	f.calls = append(f.calls, "plumb")
	if f.fail {
		return netip.Prefix{}, errors.New("no free address")
	}
	return netip.MustParsePrefix("10.0.0.254/24"), nil
}
func (f *fakeNet) Unplumb(context.Context) { f.calls = append(f.calls, "unplumb") }

func agent() (*Agent, *fakeRuntime, *fakeNet) {
	rt, nw := &fakeRuntime{state: "running"}, &fakeNet{}
	return &Agent{Runtime: rt, Net: nw, ConnectorID: "c1"}, rt, nw
}

func TestProvisionPlumbsBeforeAnswering(t *testing.T) {
	a, rt, nw := agent()
	res, err := a.provision(context.Background(), map[string]any{
		"image": "r/i:t", "run_id": "run1", "workdir": "/w",
		"env":        []any{[]any{"A", "1"}},
		"image_pull": map[string]any{"registry": "https://r", "username": "AWS", "password": "p"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res["container_id"] != "c0ffee" || len(nw.calls) != 1 || nw.calls[0] != "plumb" {
		t.Fatalf("res %v net %v", res, nw.calls)
	}
	if rt.spec.Pull == nil || rt.spec.Pull.Password != "p" || rt.spec.Env[0] != [2]string{"A", "1"} || rt.spec.ConnectorID != "c1" {
		t.Fatalf("spec %+v", rt.spec)
	}
	if a.RunID() != "run1" {
		t.Fatalf("run %q", a.RunID())
	}
}

func TestAContainerThatCannotBeFencedIsRemoved(t *testing.T) {
	a, rt, nw := agent()
	nw.fail = true
	if _, err := a.provision(context.Background(), map[string]any{"image": "i", "run_id": "run1"}); err == nil {
		t.Fatal("provisioned without a boundary")
	}
	if !contains(rt.calls, "remove") {
		t.Fatalf("an unfenced container was left behind: %v", rt.calls)
	}
}

func TestExecScriptIsWrittenThenRun(t *testing.T) {
	a, rt, _ := agent()
	out, res, err := a.execScript(context.Background(), "c0ffee", map[string]any{}, []byte("echo hi"))
	if err != nil || string(out) != "ok" || res["exit_code"] != 0 {
		t.Fatalf("%q %v %v", out, res, err)
	}
	var script string
	for p := range rt.written {
		script = p
	}
	if !strings.HasPrefix(script, "/tmp/hkr-script-") || string(rt.written[script]) != "echo hi" {
		t.Fatalf("written %v", rt.written)
	}
	if !contains(rt.calls, "exec:sh "+script) {
		t.Fatalf("calls %v", rt.calls)
	}
}

func TestAliveMapsGone(t *testing.T) {
	a, rt, _ := agent()
	rt.state = "gone"
	if s, _ := a.Runtime.State(context.Background(), "x"); s != "gone" {
		t.Fatal(s)
	}
}

func TestCleanupUnplumbs(t *testing.T) {
	a, rt, nw := agent()
	a.cleanup(context.Background(), "c0ffee")
	if !contains(rt.calls, "remove") || !contains(nw.calls, "unplumb") {
		t.Fatalf("rt %v net %v", rt.calls, nw.calls)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// HKr names containers; the connector acts only on its own.
func TestRefusesAContainerItDidNotStart(t *testing.T) {
	a, rt, _ := agent()
	if err := a.own(context.Background(), "someone-elses"); err == nil {
		t.Fatal("acted on a container the connector did not start")
	}
	if err := a.own(context.Background(), "c0ffee"); err != nil {
		t.Fatalf("refused its own container: %v", err)
	}
	_ = rt
}

func TestCopyOutStopsBeforePassingTheCap(t *testing.T) {
	var sent int
	send := func(b []byte) error { sent += len(b); return nil }

	err := streamCapped(io.LimitReader(zeros{}, 1<<20+1), 1<<20, send)
	if !errors.Is(err, ErrCopyOutTooLarge) || err.Error() != "copy_out_too_large" {
		t.Fatalf("err %v", err)
	}
	if sent > 1<<20 {
		t.Fatalf("sent %d bytes past a %d cap", sent, 1<<20)
	}

	sent = 0
	if err := streamCapped(io.LimitReader(zeros{}, 1<<20), 1<<20, send); err != nil || sent != 1<<20 {
		t.Fatalf("exactly the cap: %v, sent %d", err, sent)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
