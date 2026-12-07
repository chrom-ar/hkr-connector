package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// fakeEngine answers the Engine API calls the runtime makes and records them.
type fakeEngine struct {
	mu      sync.Mutex
	calls   []string
	created map[string]any
	archive []byte
	output  []byte
	exit    int
	loaded  []byte
	loadErr string
	noImage bool
	noStart bool
	podman  bool
	seccomp []byte // the profile, when it came as a file
	deleted []string
}

func (f *fakeEngine) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1.41")

	switch {
	case path == "/_ping":
		if f.podman {
			w.Header().Set("Libpod-Buildah-Version", "1.42.0")
		}
	case r.Method == http.MethodPost && path == "/images/load":
		if r.Header.Get("Content-Type") == "application/x-tar" {
			f.loaded, _ = io.ReadAll(r.Body)
		}
		if f.loadErr != "" {
			_, _ = w.Write([]byte(`{"error":"` + f.loadErr + `"}`))
			return
		}
		_, _ = w.Write([]byte(`{"stream":"Loaded image: hkr-runner:1\n"}`))
	case r.Method == http.MethodGet && path == "/images/json":
		if !strings.Contains(r.URL.Query().Get("filters"), "hkr-connector.local/toolbox") {
			t := []byte(`[{"RepoTags":["customer/app:1"]}]`)
			_, _ = w.Write(t)
			return
		}
		_, _ = w.Write([]byte(`[{"RepoTags":["hkr-connector.local/toolbox:aa"]},{"RepoTags":["hkr-connector.local/toolbox:bb"]},{"RepoTags":["hkr-connector.local/toolbox:cc"]}]`))
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/images/"):
		f.mu.Lock()
		f.deleted = append(f.deleted, strings.TrimPrefix(path, "/images/"))
		f.mu.Unlock()
		_, _ = w.Write([]byte(`[]`))
	case r.Method == http.MethodPost && path == "/containers/create" && f.noImage:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such image: r/i:t"}`))
	case r.Method == http.MethodPost && path == "/containers/create":
		_ = json.NewDecoder(r.Body).Decode(&f.created)
		f.seccomp, _ = os.ReadFile(seccompOpt(f.created))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"c0ffee"}`))
	case r.Method == http.MethodPost && path == "/containers/c0ffee/start" && f.noStart:
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"no space left on device"}`))
	case r.Method == http.MethodDelete && path == "/containers/c0ffee":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/containers/c0ffee/start":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/containers/c0ffee/exec":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"e1"}`))
	case r.Method == http.MethodPost && path == "/exec/e1/start":
		w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
		_, _ = w.Write(muxed(1, f.output))
	case r.Method == http.MethodGet && path == "/exec/e1/json":
		_, _ = w.Write([]byte(`{"ExitCode":` + itoa(f.exit) + `,"Running":false}`))
	case r.Method == http.MethodPut && path == "/containers/c0ffee/archive":
		f.archive, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && path == "/containers/c0ffee/json":
		_, _ = w.Write([]byte(`{"State":{"Running":true},"SizeRw":12345}`))
	case r.Method == http.MethodGet && path == "/containers/gone/json":
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// seccompOpt is the seccomp option a container was created with.
func seccompOpt(created map[string]any) string {
	for _, o := range created["HostConfig"].(map[string]any)["SecurityOpt"].([]any) {
		if v, ok := strings.CutPrefix(o.(string), "seccomp="); ok {
			return v
		}
	}
	return ""
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func muxed(stream byte, data []byte) []byte {
	var out bytes.Buffer
	for len(data) > 0 {
		n := min(len(data), 32<<10)
		h := make([]byte, 8)
		h[0] = stream
		binary.BigEndian.PutUint32(h[4:], uint32(n))
		out.Write(h)
		out.Write(data[:n])
		data = data[n:]
	}
	return out.Bytes()
}

func engine(t *testing.T) (*Engine, *fakeEngine) {
	f := &fakeEngine{}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	return &Engine{base: srv.URL + "/v1.41", client: srv.Client()}, f
}

func TestProvisionDropsNetAdmin(t *testing.T) {
	e, f := engine(t)
	got, err := e.Provision(context.Background(), Spec{
		Image:       "r/i:t",
		Env:         [][2]string{{"A", "1"}},
		Workdir:     "/root/engagements/x",
		RunID:       "run1",
		ConnectorID: "c1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "c0ffee" {
		t.Fatalf("got %+v", got)
	}

	host := f.created["HostConfig"].(map[string]any)
	if host["NetworkMode"] != "none" {
		t.Fatalf("network %v", host["NetworkMode"])
	}
	adds := host["CapAdd"].([]any)
	for _, c := range adds {
		if c == "NET_ADMIN" || c == "SYS_ADMIN" {
			t.Fatalf("granted %v", c)
		}
	}
	if !containsAny(adds, "NET_RAW") || !containsAny(host["CapDrop"].([]any), "ALL") {
		t.Fatalf("caps add %v drop %v", adds, host["CapDrop"])
	}
	if !containsAny(host["ExtraHosts"].([]any), "hkr.link:100.127.255.1") {
		t.Fatalf("extra hosts %v", host["ExtraHosts"])
	}
	labels := f.created["Labels"].(map[string]any)
	if labels["hkr.run_id"] != "run1" || labels["hkr.connector"] != "c1" {
		t.Fatalf("labels %v", labels)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/images/create") {
			t.Fatalf("provision pulled: %v", f.calls)
		}
	}
}

func TestLoadPostsTheTarball(t *testing.T) {
	e, f := engine(t)
	if err := e.Load(context.Background(), strings.NewReader("tarball")); err != nil {
		t.Fatal(err)
	}
	if string(f.loaded) != "tarball" {
		t.Fatalf("loaded %q", f.loaded)
	}
}

func TestLoadReportsAnEngineError(t *testing.T) {
	e, f := engine(t)
	f.loadErr = "invalid tar header"
	if err := e.Load(context.Background(), strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), "invalid tar header") {
		t.Fatalf("got %v", err)
	}
}

func TestExecReturnsOutputAndExitCode(t *testing.T) {
	e, f := engine(t)
	f.output = []byte("uid=0(root)\n")
	f.exit = 3

	res, err := e.Exec(context.Background(), "c0ffee", ExecSpec{Cmd: []string{"id"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Output) != "uid=0(root)\n" || res.ExitCode != 3 {
		t.Fatalf("got %+v", res)
	}
}

func TestExecCapsOutput(t *testing.T) {
	e, f := engine(t)
	f.output = bytes.Repeat([]byte("x"), MaxOutput+1000)

	res, err := e.Exec(context.Background(), "c0ffee", ExecSpec{Cmd: []string{"cat", "big"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) != MaxOutput+len(Truncated) || !bytes.HasSuffix(res.Output, []byte(Truncated)) {
		t.Fatalf("output %d bytes", len(res.Output))
	}
}

func TestWriteFileNeverUsesShell(t *testing.T) {
	e, f := engine(t)
	contents := []byte("a; rm -rf / $(x)\n")

	if err := e.WriteFile(context.Background(), "c0ffee", "/etc/hkr/x.conf", contents); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/exec") {
			t.Fatalf("wrote through exec: %v", f.calls)
		}
	}
	tr := tar.NewReader(bytes.NewReader(f.archive))
	h, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(tr)
	if h.Name != "etc/hkr/x.conf" || !bytes.Equal(body, contents) {
		t.Fatalf("archive %s %q", h.Name, body)
	}
}

func TestAliveIsGoneOn404(t *testing.T) {
	e, _ := engine(t)
	if s, _ := e.State(context.Background(), "c0ffee"); s != "running" {
		t.Fatalf("got %s", s)
	}
	if s, _ := e.State(context.Background(), "gone"); s != "gone" {
		t.Fatalf("got %s", s)
	}
}

func containsAny(list []any, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestNameIsTheEngineThatAnswers(t *testing.T) {
	for _, podman := range []bool{false, true} {
		e, f := engine(t)
		f.podman = podman
		if err := e.ping(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := e.Name(); (got == "podman") != podman {
			t.Errorf("podman %v: %q", podman, got)
		}
	}
}

func TestPodmanReadsTheSeccompProfileFromAFile(t *testing.T) {
	e, f := engine(t)
	f.podman = true
	if err := e.ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Provision(context.Background(), Spec{Image: "r/i:t", RunID: "run1"}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.seccomp, Seccomp()) {
		t.Fatalf("podman read %d bytes from %.80s", len(f.seccomp), seccompOpt(f.created))
	}
	if _, err := os.Stat(seccompOpt(f.created)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
}

func TestProvisionOfAMissingImageSaysSo(t *testing.T) {
	e, f := engine(t)
	f.noImage = true
	if _, err := e.Provision(context.Background(), Spec{Image: "r/i:t", RunID: "run1"}); !errors.Is(err, ErrImageMissing) {
		t.Fatalf("got %v, want ErrImageMissing", err)
	}
}

func TestAContainerThatDoesNotStartIsRemoved(t *testing.T) {
	e, f := engine(t)
	f.noStart = true
	if _, err := e.Provision(context.Background(), Spec{Image: "r/i:t", RunID: "run1"}); err == nil {
		t.Fatal("provisioned a container that did not start")
	}
	if last := f.calls[len(f.calls)-1]; last != "DELETE /v1.41/containers/c0ffee" {
		t.Fatalf("left the container behind: %v", f.calls)
	}
}

// The toolbox cannot take the host's memory or processes: it gets no swap
// beyond its memory, and its log is capped.
func TestProvisionLimitsTheToolbox(t *testing.T) {
	e, f := engine(t)
	_, err := e.Provision(context.Background(), Spec{Image: "r/i:t", RunID: "run1", ConnectorID: "c1", Limits: Limits{Memory: 6 << 30, Pids: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	host := f.created["HostConfig"].(map[string]any)
	if host["Memory"] != float64(6<<30) || host["MemorySwap"] != float64(6<<30) || host["PidsLimit"] != float64(4096) {
		t.Fatalf("memory %v swap %v pids %v", host["Memory"], host["MemorySwap"], host["PidsLimit"])
	}
	logs, _ := host["LogConfig"].(map[string]any)
	if logs == nil || logs["Config"].(map[string]any)["max-size"] == nil {
		t.Fatalf("log config %v", host["LogConfig"])
	}
}

func TestUsageIsTheWritableLayersSize(t *testing.T) {
	e, _ := engine(t)
	if got, err := e.Usage(context.Background(), "c0ffee"); err != nil || got != 12345 {
		t.Fatalf("usage %d %v", got, err)
	}
}

// Only the connector's own images are pruned, and only those it no longer
// needs.
func TestPruneImagesRemovesOnlyTheConnectorsOthers(t *testing.T) {
	e, f := engine(t)
	if err := e.PruneImages(context.Background(), "hkr-connector.local/toolbox", "hkr-connector.local/toolbox:bb"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.deleted, []string{"hkr-connector.local/toolbox:aa", "hkr-connector.local/toolbox:cc"}) {
		t.Fatalf("deleted %v", f.deleted)
	}
}
