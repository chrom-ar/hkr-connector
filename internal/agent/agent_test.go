package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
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
	copied    []byte
	usage     int64
	pruneRepo string
	pruneKeep []string
	listed    []runtime.Container // what List gives; one toolbox by default
	pids      []int               // what PID gives, in turn; 4242 by default
	failRm    bool
	listErr   error
	timeouts  []time.Duration // of each Exec
	mu        sync.Mutex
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
func (f *fakeRuntime) PID(context.Context, string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pids) > 0 {
		pid := f.pids[0]
		if len(f.pids) > 1 {
			f.pids = f.pids[1:]
		}
		return pid, nil
	}
	return 4242, nil
}
func (f *fakeRuntime) Usage(context.Context, string) (int64, error) { return f.usage, nil }
func (f *fakeRuntime) PruneImages(_ context.Context, repository string, keep ...string) error {
	f.pruneRepo, f.pruneKeep = repository, keep
	return nil
}
func (f *fakeRuntime) call(name string) {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
}
func (f *fakeRuntime) Exec(_ context.Context, _ string, s runtime.ExecSpec) (runtime.ExecResult, error) {
	f.call("exec:" + strings.Join(s.Cmd, " "))
	f.timeouts = append(f.timeouts, s.Timeout)
	return runtime.ExecResult{Output: []byte("ok"), ExitCode: 0, Duration: time.Millisecond}, nil
}
func (f *fakeRuntime) WriteFile(_ context.Context, _ string, path string, b []byte) error {
	if f.written == nil {
		f.written = map[string][]byte{}
	}
	f.written[path] = b
	return nil
}
func (f *fakeRuntime) CopyIn(_ context.Context, _, _ string, tarball io.Reader) error {
	var err error
	f.copied, err = io.ReadAll(tarball)
	return err
}
func (f *fakeRuntime) CopyOut(context.Context, string, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("tar"))), nil
}
func (f *fakeRuntime) State(context.Context, string) (string, error) { return f.state, nil }
func (f *fakeRuntime) Stop(_ context.Context, id string) error {
	f.call("stop " + id)
	return nil
}
func (f *fakeRuntime) Remove(_ context.Context, id string) error {
	f.call("remove " + id)
	if f.failRm {
		return errors.New("engine not answering")
	}
	return nil
}
func (f *fakeRuntime) List(context.Context, string, string) ([]runtime.Container, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.listed != nil {
		return f.listed, nil
	}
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
	owned, err := OpenRecord(filepath.Join(t.TempDir(), "toolboxes.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{Runtime: rt, Net: nw, ConnectorID: "c1", Images: images, Repository: "r", Owned: owned}, rt, nw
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
	if !removed(rt.calls) {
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
	if err := a.cleanup(context.Background(), "c0ffee"); err != nil {
		t.Fatal(err)
	}
	if !removed(rt.calls) || !contains(nw.calls, "unplumb") {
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

// HKr names containers; the connector acts only on those it started. A
// label proves nothing: an image can carry the connector's label, and
// every container started from it would too.
func TestRefusesAContainerItDidNotStart(t *testing.T) {
	a, rt, nw := agent(t)
	if _, err := a.own(context.Background(), "someone-elses"); err == nil {
		t.Fatal("acted on a container the connector did not start")
	}
	if _, err := a.own(context.Background(), "c0ffee"); err == nil {
		t.Fatal("acted on a labelled container it never started")
	}
	if err := a.End(context.Background()); err != nil {
		t.Fatal(err)
	}
	if removed(rt.calls) || contains(nw.calls, "unplumb") {
		t.Fatalf("removed a labelled container it never started: %v", rt.calls)
	}
	if res, _ := a.list(context.Background()); len(res["containers"].([]map[string]any)) != 0 {
		t.Fatalf("listed %v", res)
	}

	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.own(context.Background(), "c0ffee"); err != nil {
		t.Fatalf("refused its own container: %v", err)
	}
}

// The record of what the connector started outlives it, so a restart can
// still remove them.
func TestTheRecordSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "toolboxes.json")
	r, err := OpenRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("c0ffee"); err != nil {
		t.Fatal(err)
	}
	again, err := OpenRecord(path)
	if err != nil || !again.Has("c0ffee") || again.Has("other") {
		t.Fatalf("reopened: %v", err)
	}
	if err := again.Forget("c0ffee"); err != nil {
		t.Fatal(err)
	}
	if last, _ := OpenRecord(path); last.Has("c0ffee") {
		t.Fatal("a removed toolbox is still recorded")
	}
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

	res, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:1", "manifest": manifest, "digest": digest})
	if err != nil {
		t.Fatal(err)
	}
	if res["image_id"] != sha([]byte("config")) || res["digest"] != digest || !contains(rt.calls, "load") || len(rt.loaded) == 0 {
		t.Fatalf("res %v calls %v", res, rt.calls)
	}

	got, err := a.provision(context.Background(), map[string]any{"image": "r@" + digest, "run_id": "run1"})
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
	_ = a.Owned.Add("c0ffee")
	if err := a.End(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rt.calls, []string{"stop c0ffee", "remove c0ffee"}) || !reflect.DeepEqual(nw.calls, []string{"unplumb"}) {
		t.Fatalf("runtime %v, network %v", rt.calls, nw.calls)
	}
}

// HKr names the image by the digest image_load carried; the toolbox starts
// from the image the connector loaded and checked for it, under the
// connector's own name, so no other tag on the host is ever moved.
func TestTheImageIsLoadedAndStartedUnderTheConnectorsOwnName(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:latest", "manifest": manifest, "digest": digest}); err != nil {
		t.Fatal(err)
	}
	own := "hkr-connector.local/toolbox:" + strings.TrimPrefix(digest, "sha256:")
	if tags := repoTags(t, rt.loaded); !reflect.DeepEqual(tags, []string{own}) {
		t.Fatalf("loaded as %v", tags)
	}
	got, err := a.provision(context.Background(), map[string]any{"image": "r@" + digest, "run_id": "run1"})
	if err != nil || got["digest"] != digest || rt.spec.Image != own {
		t.Fatalf("provision %v %v, started %q", got, err, rt.spec.Image)
	}
	if _, err := a.provision(context.Background(), map[string]any{"image": "r@" + sha([]byte("other")), "run_id": "run1"}); err == nil || err.Error() != "image_missing" {
		t.Errorf("an unloaded digest: %v, want image_missing", err)
	}
	if _, err := a.provision(context.Background(), map[string]any{"image": "customer/app@" + digest, "run_id": "run1"}); err == nil || err.Error() == "image_missing" {
		t.Errorf("another repository: %v", err)
	}
}

// Only HKr's own repository is loaded: a ref naming any other is refused.
func TestImageLoadRefusesAnotherRepository(t *testing.T) {
	a, rt, _ := agent(t)
	manifest, digest := relayed(t, a, []byte("config"), []byte("layer"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "customer/app:1", "manifest": manifest, "digest": digest}); err == nil {
		t.Fatal("loaded an image for another repository")
	}
	if contains(rt.calls, "load") {
		t.Fatal("the runtime was asked to load it")
	}
}

// repoTags reads the tags a `docker save` tarball gives its image.
func repoTags(t *testing.T, tarball []byte) []string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(tarball))
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("no manifest.json: %v", err)
		}
		if h.Name == "manifest.json" {
			var index []struct{ RepoTags []string }
			raw, _ := io.ReadAll(tr)
			if err := json.Unmarshal(raw, &index); err != nil || len(index) != 1 {
				t.Fatalf("manifest.json %s", raw)
			}
			return index[0].RepoTags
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

func tarOf(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = tw.Write(bytes.Repeat([]byte("x"), int(h.Size)))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

// The engine would decompress a compressed stream itself, with a tool it
// may run from inside the toolbox; it only ever gets a plain tar of files,
// directories and links.
func TestCopyInPassesOnlyAPlainTar(t *testing.T) {
	a, rt, _ := agent(t)
	plain := tarOf(t, &tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755}, &tar.Header{Name: "d/f", Mode: 0o644, Size: 3})
	if err := a.copyIn(context.Background(), "c0ffee", "/tmp", bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(rt.copied))
	var names []string
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		names = append(names, h.Name)
	}
	if !reflect.DeepEqual(names, []string{"d/", "d/f"}) {
		t.Fatalf("copied %v", names)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	device := tarOf(t, &tar.Header{Name: "null", Typeflag: tar.TypeChar, Mode: 0o666, Devmajor: 1, Devminor: 3})
	for name, input := range map[string][]byte{"gzip": gz.Bytes(), "device": device} {
		if err := a.copyIn(context.Background(), "c0ffee", "/tmp", bytes.NewReader(input)); err == nil {
			t.Errorf("%s: copied in", name)
		}
	}
}

func TestProvisionPassesTheLimits(t *testing.T) {
	a, rt, _ := agent(t)
	a.Limits = runtime.Limits{Memory: 1 << 30, Pids: 4096}
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	if rt.spec.Limits != a.Limits {
		t.Fatalf("limits %+v", rt.spec.Limits)
	}
}

func TestDiskUsedIsTheRunningToolboxs(t *testing.T) {
	a, rt, _ := agent(t)
	if _, running := a.DiskUsed(context.Background()); running {
		t.Fatal("a toolbox with none started")
	}
	rt.usage = 42
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	if n, running := a.DiskUsed(context.Background()); !running || n != 42 {
		t.Fatalf("used %d %v", n, running)
	}
	if err := a.cleanup(context.Background(), "c0ffee"); err != nil {
		t.Fatal(err)
	}
	if _, running := a.DiskUsed(context.Background()); running {
		t.Fatal("still running after cleanup")
	}
}

// After a load only the new image, and the running toolbox's, are kept.
func TestImageLoadPrunesTheConnectorsOlderImages(t *testing.T) {
	a, rt, _ := agent(t)
	image := loadedImage(t, a)
	if _, err := a.provision(context.Background(), map[string]any{"image": image, "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	running := rt.spec.Image
	manifest, digest := relayed(t, a, []byte("config2"), []byte("layer2"))
	if _, err := a.imageLoad(context.Background(), map[string]any{"ref": "r:2", "manifest": manifest, "digest": digest}); err != nil {
		t.Fatal(err)
	}
	newTag, _ := imagecache.Tag(digest)
	if rt.pruneRepo != imagecache.LocalRepository || !reflect.DeepEqual(rt.pruneKeep, []string{newTag, running}) {
		t.Fatalf("pruned %s keeping %v", rt.pruneRepo, rt.pruneKeep)
	}
}

func removed(calls []string) bool {
	return slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "remove") })
}

// Every operation on a container names one the connector started; none
// acts on "no container", which the bundled runtime would read as all.
func TestAContainerOperationNeedsTheConnectorsContainer(t *testing.T) {
	a, _, _ := agent(t)
	_ = a.Owned.Add("c0ffee")
	for _, op := range []string{"exec", "exec_script", "write_file", "copy_in", "copy_out", "stop", "cleanup", "alive"} {
		if _, err := a.target(context.Background(), op, ""); err == nil {
			t.Errorf("%s with no container_id was allowed", op)
		}
	}
	if id, err := a.target(context.Background(), "cleanup", "c0ffee"); err != nil || id != "c0ffee" {
		t.Fatalf("its own: %q %v", id, err)
	}
	if id, err := a.target(context.Background(), "list", ""); err != nil || id != "" {
		t.Fatalf("list: %q %v", id, err)
	}
}

// Removing some other container of the connector's leaves the running
// toolbox fenced and supervised.
func TestCleaningUpAnotherContainerKeepsSupervision(t *testing.T) {
	a, _, nw := agent(t)
	stopped := false
	a.OnStopped = func() { stopped = true }
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	_ = a.Owned.Add("older")
	if err := a.cleanup(context.Background(), "older"); err != nil {
		t.Fatal(err)
	}
	if stopped || contains(nw.calls, "unplumb") || a.RunID() != "run1" {
		t.Fatalf("supervision ended: stopped %v, net %v", stopped, nw.calls)
	}
}

// A toolbox the engine failed to remove stays supervised and recorded.
func TestAFailedRemovalKeepsSupervision(t *testing.T) {
	a, rt, nw := agent(t)
	stopped := false
	a.OnStopped = func() { stopped = true }
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err != nil {
		t.Fatal(err)
	}
	rt.failRm = true
	if err := a.cleanup(context.Background(), "c0ffee"); err == nil {
		t.Fatal("a failed removal was reported done")
	}
	if stopped || contains(nw.calls, "unplumb") || !a.Owned.Has("c0ffee") {
		t.Fatalf("stopped %v, net %v, recorded %v", stopped, nw.calls, a.Owned.Has("c0ffee"))
	}
}

// End stops every toolbox before it removes any, so a slow removal cannot
// leave another one running; and it says when one could not be removed.
func TestEndStopsEveryToolboxBeforeRemovingAny(t *testing.T) {
	a, rt, _ := agent(t)
	rt.listed = []runtime.Container{{ID: "a1"}, {ID: "b2"}}
	_ = a.Owned.Add("a1")
	_ = a.Owned.Add("b2")
	if err := a.End(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := strings.Join(rt.calls[:2], " ")
	if !strings.Contains(first, "stop a1") || !strings.Contains(first, "stop b2") {
		t.Fatalf("calls %v", rt.calls)
	}
	_ = a.Owned.Add("a1")
	rt.failRm = true
	rt.calls = nil
	if err := a.End(context.Background()); err == nil {
		t.Fatal("End reported success with a toolbox left")
	}
}

// The script's own cleanup runs a program from the toolbox, which the
// toolbox may have replaced: it gets a short timeout.
func TestTheScriptCleanupCannotHang(t *testing.T) {
	a, rt, _ := agent(t)
	if _, _, err := a.execScript(context.Background(), "c0ffee", map[string]any{}, []byte("echo hi")); err != nil {
		t.Fatal(err)
	}
	if last := rt.timeouts[len(rt.timeouts)-1]; last <= 0 || last > 10*time.Second {
		t.Fatalf("cleanup timeout %v", last)
	}
}

// The toolbox is fenced by its process number; if that number is no longer
// the toolbox's once fenced, it is removed rather than left unfenced.
func TestAToolboxWhosePIDChangedIsRemoved(t *testing.T) {
	a, rt, _ := agent(t)
	rt.pids = []int{4242, 5151}
	if _, err := a.provision(context.Background(), map[string]any{"image": loadedImage(t, a), "run_id": "run1"}); err == nil {
		t.Fatal("kept a toolbox fenced by a number that is not its own")
	}
	if !removed(rt.calls) {
		t.Fatalf("calls %v", rt.calls)
	}
}

// A container this connector does not know, say one an earlier process
// removed, is gone as far as HKr is concerned: it can resume at once.
func TestAliveAnswersGoneForAnUnknownContainer(t *testing.T) {
	a, _, _ := agent(t)
	got, err := a.alive(context.Background(), "b707")
	if err != nil || got["state"] != "gone" {
		t.Fatalf("alive %v %v", got, err)
	}
	_ = a.Owned.Add("c0ffee")
	if got, err := a.alive(context.Background(), "c0ffee"); err != nil || got["state"] != "running" {
		t.Fatalf("its own: %v %v", got, err)
	}
}

// A runtime that cannot list its containers says nothing about the
// toolbox: alive fails rather than answer gone, or HKr would start a
// second toolbox beside a live one.
func TestAliveFailsWhenTheRuntimeCannotTell(t *testing.T) {
	a, rt, _ := agent(t)
	rt.listErr = errors.New("engine not answering")
	if got, err := a.alive(context.Background(), "c0ffee"); err == nil {
		t.Fatalf("answered %v", got)
	}
}

// HKr retries a toolbox it could not remove: one this connector does not
// have is already gone, not a failure.
func TestCleanupAnswersGoneForAnUnknownContainer(t *testing.T) {
	a, _, _ := agent(t)
	got, err := a.remove(context.Background(), "b707")
	if err != nil || got["state"] != "gone" {
		t.Fatalf("cleanup %v %v", got, err)
	}
}

func TestCleanupFailsWhenTheRuntimeCannotTell(t *testing.T) {
	a, rt, _ := agent(t)
	rt.listErr = errors.New("engine not answering")
	if got, err := a.remove(context.Background(), "c0ffee"); err == nil {
		t.Fatalf("answered %v", got)
	}
}

func TestCleanupAnswersGoneOnceRemoved(t *testing.T) {
	a, _, _ := agent(t)
	_ = a.Owned.Add("c0ffee")
	got, err := a.remove(context.Background(), "c0ffee")
	if err != nil || got["state"] != "gone" {
		t.Fatalf("cleanup %v %v", got, err)
	}
	if alive, _ := a.alive(context.Background(), "c0ffee"); alive["state"] != "gone" {
		t.Fatalf("alive after cleanup: %v", alive)
	}
}
