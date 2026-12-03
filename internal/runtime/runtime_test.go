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
		_, _ = w.Write([]byte(`{"State":{"Running":true}}`))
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

func TestSeccompBlocksQdiscBypass(t *testing.T) {
	var profile struct {
		DefaultAction string `json:"defaultAction"`
		Syscalls      []struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
			Args   []struct {
				Index uint   `json:"index"`
				Value uint64 `json:"value"`
				Op    string `json:"op"`
			} `json:"args"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal(Seccomp(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.DefaultAction != "SCMP_ACT_ERRNO" {
		t.Fatalf("default %s", profile.DefaultAction)
	}

	unconditional, conditional := 0, 0
	for _, s := range profile.Syscalls {
		for _, n := range s.Names {
			if n != "setsockopt" {
				continue
			}
			if s.Action != "SCMP_ACT_ALLOW" {
				continue
			}
			if len(s.Args) == 0 {
				unconditional++
			} else {
				conditional++
				a := s.Args[0]
				ok := (a.Index == 1 && a.Value == 263 && a.Op == "SCMP_CMP_NE") ||
					(a.Index == 2 && a.Value == 20 && a.Op == "SCMP_CMP_NE")
				if !ok || len(s.Args) != 1 {
					t.Fatalf("setsockopt allowed on %+v", s.Args)
				}
			}
		}
	}
	if unconditional != 0 || conditional != 2 {
		t.Fatalf("setsockopt: %d unconditional, %d conditional allows", unconditional, conditional)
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

// AF_XDP (44) transmits straight to the device, past the egress hook, as
// PACKET_QDISC_BYPASS does; socket() refuses it, and AF_VSOCK (40) as moby does.
func TestSeccompRefusesAFXDP(t *testing.T) {
	var profile struct {
		Syscalls []struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
			Args   []struct {
				Index uint   `json:"index"`
				Value uint64 `json:"value"`
				Op    string `json:"op"`
			} `json:"args"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal(Seccomp(), &profile); err != nil {
		t.Fatal(err)
	}
	allows := func(family uint64) bool {
		for _, s := range profile.Syscalls {
			if s.Action != "SCMP_ACT_ALLOW" || !slicesContains(s.Names, "socket") {
				continue
			}
			ok := true
			for _, a := range s.Args {
				if a.Index != 0 {
					continue
				}
				switch a.Op {
				case "SCMP_CMP_NE":
					ok = ok && family != a.Value
				case "SCMP_CMP_LT":
					ok = ok && family < a.Value
				case "SCMP_CMP_GT":
					ok = ok && family > a.Value
				default:
					t.Fatalf("unexpected op %s", a.Op)
				}
			}
			if ok {
				return true
			}
		}
		return false
	}
	for _, f := range []uint64{2, 10, 16, 17} { // inet, inet6, netlink, packet
		if !allows(f) {
			t.Fatalf("family %d refused", f)
		}
	}
	for _, f := range []uint64{40, 44} {
		if allows(f) {
			t.Fatalf("family %d allowed", f)
		}
	}
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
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
