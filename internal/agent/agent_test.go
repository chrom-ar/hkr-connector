package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/imagecache"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

type fakeRuntime struct {
	calls     []string
	spec      runtime.Spec
	written   map[string][]byte
	state     string
	failStart bool
	loaded    []byte
	noImage   bool
	fullFor   int // provisions that find no disk space
}

func (f *fakeRuntime) Provision(_ context.Context, s runtime.Spec) (runtime.Started, error) {
	f.calls = append(f.calls, "provision")
	f.spec = s
	if f.failStart {
		return runtime.Started{}, errors.New("pull failed")
	}
	if f.fullFor > 0 {
		f.fullFor--
		return runtime.Started{}, errors.New("create: 500: apply layer error: write /var/lib/containerd/x: no space left on device")
	}
	if f.noImage {
		return runtime.Started{}, fmt.Errorf("create: %w", runtime.ErrImageMissing)
	}
	return runtime.Started{ID: "c0ffee"}, nil
}
func (f *fakeRuntime) Load(_ context.Context, tarball io.Reader) error {
	f.calls = append(f.calls, "load")
	f.loaded, _ = io.ReadAll(tarball)
	return nil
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

func agent(t *testing.T) (*Agent, *fakeRuntime, *fakeNet) {
	t.Helper()
	rt, nw := &fakeRuntime{state: "running"}, &fakeNet{}
	images, err := imagecache.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{Runtime: rt, Net: nw, ConnectorID: "c1", Images: images}, rt, nw
}

// loadedImage relays and loads an image as r:1, and names it as HKr does.
func loadedImage(t *testing.T, a *Agent) string {
	t.Helper()
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:1", "manifest": manifest, "digest": digest}); err != nil {
		t.Fatal(err)
	}
	return "r@" + digest
}

func TestProvisionPlumbsBeforeAnswering(t *testing.T) {
	a, rt, nw := agent(t)
	res, err := a.provision(context.Background(), map[string]any{
		"image": loadedImage(t, a), "run_id": "run1", "workdir": "/w",
		"env": []any{[]any{"A", "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res["container_id"] != "c0ffee" || len(nw.calls) != 1 || nw.calls[0] != "plumb" {
		t.Fatalf("res %v net %v", res, nw.calls)
	}
	if rt.spec.Env[0] != [2]string{"A", "1"} || rt.spec.ConnectorID != "c1" {
		t.Fatalf("spec %+v", rt.spec)
	}
	if a.RunID() != "run1" {
		t.Fatalf("run %q", a.RunID())
	}
}

func TestAContainerThatCannotBeFencedIsRemoved(t *testing.T) {
	a, rt, nw := agent(t)
	nw.fail = true
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err == nil {
		t.Fatal("provisioned without a boundary")
	}
	if !contains(rt.calls, "remove") {
		t.Fatalf("an unfenced container was left behind: %v", rt.calls)
	}
}

func TestExecScriptIsWrittenThenRun(t *testing.T) {
	a, rt, _ := agent(t)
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
	a, rt, _ := agent(t)
	rt.state = "gone"
	if s, _ := a.Runtime.State(context.Background(), "x"); s != "gone" {
		t.Fatal(s)
	}
}

func TestCleanupUnplumbs(t *testing.T) {
	a, rt, nw := agent(t)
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
	a, rt, _ := agent(t)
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

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// relayed puts config and layer in a's cache, as HKr relays them, and
// returns the manifest and its digest.
func relayed(t *testing.T, a *Agent, config, layer []byte) (string, string) {
	t.Helper()
	for _, b := range [][]byte{config, layer} {
		if err := a.imageBlob(map[string]any{"digest": sha(b), "size": float64(len(b))}, bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"digest": sha(config), "size": len(config)},
		"layers": []any{map[string]any{"digest": sha(layer), "size": len(layer)}},
	})
	return string(m), sha(m)
}

func TestImageHaveAnswersWhatIsMissing(t *testing.T) {
	a, _, _ := agent(t)
	relayed(t, a, []byte("config"), []byte("layer"))
	res := a.imageHave(map[string]any{"digests": []any{sha([]byte("config")), sha([]byte("other"))}})
	if !reflect.DeepEqual(res["missing"], []string{sha([]byte("other"))}) {
		t.Fatalf("missing %v", res["missing"])
	}
}

func TestImageBlobRefusesAMismatch(t *testing.T) {
	a, _, _ := agent(t)
	err := a.imageBlob(map[string]any{"digest": sha([]byte("a")), "size": float64(1)}, strings.NewReader("b"))
	if err == nil || err.Error() != "digest_mismatch" {
		t.Fatalf("got %v", err)
	}
}

func TestImageLoadLoadsAndProvisionReportsTheDigest(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))

	res, err := a.imageLoad(context.Background(), map[string]any{"ref": "hkr-runner:1", "manifest": manifest, "digest": digest})
	if err != nil {
		t.Fatal(err)
	}
	if res["image_id"] != sha([]byte("config")) || res["digest"] != digest || !contains(rt.calls, "load") || len(rt.loaded) == 0 {
		t.Fatalf("res %v calls %v", res, rt.calls)
	}

	got, err := a.provision(context.Background(), map[string]any{"image": "hkr-runner@" + digest, "run_id": "run1"})
	if err != nil || got["digest"] != digest {
		t.Fatalf("provision %v %v", got, err)
	}
}

func TestImageLoadRefusesAManifestThatIsNotTheDigest(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, _ := relayed(t, a, []byte("config"), []byte("layer"))
	_, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:1", "manifest": manifest, "digest": sha([]byte("x"))})
	if err == nil || err.Error() != "bad_manifest" || contains(rt.calls, "load") {
		t.Fatalf("got %v, calls %v", err, rt.calls)
	}
}

func TestProvisionAnswersImageMissingExactly(t *testing.T) {
	a, rt, _ := agent(t)
	image := loadedImage(t, a)
	rt.noImage = true
	_, err := a.provision(context.Background(), map[string]any{"image": image, "run_id": "run1"})
	if err == nil || err.Error() != "image_missing" {
		t.Fatalf("got %v, want exactly image_missing", err)
	}
}

func TestProvisionGivesUpTheCachedImageForDiskSpace(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:1", "manifest": manifest, "digest": digest}); err != nil {
		t.Fatal(err)
	}
	rt.fullFor = 1

	res, err := a.provision(context.Background(), map[string]any{"image": "r@" + digest, "run_id": "run1"})
	if err != nil || res["digest"] != digest {
		t.Fatalf("provision %v %v", res, err)
	}
	if missing := a.Images.Missing([]string{sha([]byte("layer"))}); len(missing) != 1 {
		t.Fatal("the cached image kept its disk space")
	}
}

func TestAFullDiskAnswersDiskFullExactly(t *testing.T) {
	a, rt, _ := agent(t)
	image := loadedImage(t, a)
	rt.fullFor = 2
	_, err := a.provision(context.Background(), map[string]any{"image": image, "run_id": "run1"})
	for _, full := range []error{err, &os.PathError{Op: "write", Path: "/x", Err: syscall.ENOSPC}} {
		if got := wireError(full).Error(); got != "disk_full" {
			t.Errorf("%v answers %q", full, got)
		}
	}
	if got := wireError(errors.New("create: 500: boom")).Error(); got != "create: 500: boom" {
		t.Errorf("another error answers %q", got)
	}
}

func TestEndRemovesTheToolboxesAnEarlierProcessLeft(t *testing.T) {
	a, rt, nw := agent(t)
	a.End(context.Background())
	if !reflect.DeepEqual(rt.calls, []string{"remove"}) || !reflect.DeepEqual(nw.calls, []string{"unplumb"}) {
		t.Fatalf("runtime %v, network %v", rt.calls, nw.calls)
	}
}

// HKr names the image by the digest image_load carried; the toolbox starts
// from the image the connector loaded and checked for it.
func TestProvisionStartsTheImageLoadedForTheDigest(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "reg.example/hkr-runner:latest", "manifest": manifest, "digest": digest}); err != nil {
		t.Fatal(err)
	}
	got, err := a.provision(context.Background(), map[string]any{"image": "reg.example/hkr-runner@" + digest, "run_id": "run1"})
	if err != nil || got["digest"] != digest || rt.spec.Image != "reg.example/hkr-runner:latest" {
		t.Fatalf("provision %v %v, started %q", got, err, rt.spec.Image)
	}
	for _, image := range []string{"reg.example/hkr-runner@" + sha([]byte("other")), "reg.example/other@" + digest} {
		if _, err := a.provision(context.Background(), map[string]any{"image": image, "run_id": "run1"}); err == nil || err.Error() != "image_missing" {
			t.Errorf("%s: got %v, want image_missing", image, err)
		}
	}
}

func TestProvisionRefusesAnImageNotNamedByDigest(t *testing.T) {
	a, rt, _ := agent(t)
	if _, err := a.provision(context.Background(), map[string]any{"image": "reg.example/hkr-runner:latest", "run_id": "run1"}); err == nil {
		t.Fatal("started an image named by tag")
	}
	if contains(rt.calls, "provision") {
		t.Fatal("the runtime was asked to start it")
	}
}
