// Package runtime runs the toolbox container through the host's Docker or
// Podman, over the Engine API on their unix socket. The container starts
// with no network and without CAP_NET_ADMIN, under a seccomp profile that
// refuses the one packet-socket option that would skip the boundary filter;
// package netplumb gives it its interfaces.
package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	// MaxOutput is the most of an exec's output HKr gets, as from Fargate.
	MaxOutput = 8 << 20
	// Truncated marks output cut at MaxOutput.
	Truncated = "\n[hkr: output truncated]"
	// LinkIP is the connector, from inside the toolbox.
	LinkIP = "100.127.255.1"
	// LinkHost is how the toolbox reaches the connector's listener.
	LinkHost   = "hkr.link:" + LinkIP
	apiVersion = "v1.41"
)

// ErrImageMissing is the image to start no longer being in the runtime,
// say after its owner pruned it; HKr relays it again.
var ErrImageMissing = errors.New("image_missing")

// ErrNoRuntime is neither Docker nor Podman answering.
var ErrNoRuntime = errors.New("neither Docker nor Podman answers")

// ErrEngineSilent is Docker or Podman there, but too slow to answer: worth
// waiting for, not replacing.
var ErrEngineSilent = errors.New("the container engine is there but does not answer yet")

//go:embed seccomp_default.json
var seccompDefault []byte

// Engine is one Docker or Podman Engine API.
type Engine struct {
	base   string
	client *http.Client
	podman bool
}

// Detect finds the host's Docker or Podman.
func Detect() (*Engine, error) {
	return DetectIn(DefaultSockets())
}

// DefaultSockets are where Docker and Podman listen, in order of preference.
func DefaultSockets() []string {
	sockets := []string{"/var/run/docker.sock"}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		sockets = append(sockets, path.Join(dir, "podman/podman.sock"))
	}
	return append(sockets, "/run/podman/podman.sock")
}

// DetectIn is the first engine that answers on one of sockets.
func DetectIn(sockets []string) (*Engine, error) {
	silent := false
	for _, sock := range sockets {
		if _, err := os.Stat(sock); err != nil {
			continue
		}
		e := onSocket(sock)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := e.ping(ctx)
		cancel()
		if err == nil {
			return e, nil
		}
		// Something listens but did not answer in time; a socket nothing
		// listens on (refused) is left over and counts as no engine.
		silent = silent || errors.Is(err, context.DeadlineExceeded)
	}
	if silent {
		return nil, ErrEngineSilent
	}
	return nil, ErrNoRuntime
}

func onSocket(sock string) *Engine {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &Engine{base: "http://engine/" + apiVersion, client: &http.Client{Transport: transport}}
}

// Name is "podman" or "docker".
func (e *Engine) Name() string {
	if e.podman {
		return "podman"
	}
	return "docker"
}

// ping also learns which engine answers: Podman can be behind docker.sock.
func (e *Engine) ping(ctx context.Context) error {
	resp, err := e.do(ctx, http.MethodGet, "/_ping", nil, nil, nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	e.podman = resp.Header.Get("Libpod-Buildah-Version") != ""
	return nil
}

// Spec is what HKr's `provision` asks for.
type Spec struct {
	Image       string
	Env         [][2]string
	Workdir     string
	RunID       string
	ConnectorID string
	Limits      Limits
}

// Limits bound what the toolbox may take of the host; zero is no limit.
type Limits struct {
	Memory int64 // bytes, swap included
	Pids   int64
}

// Started is the container HKr will drive.
type Started struct {
	ID string
}

// Provision creates the container from an image already loaded (Load),
// with no network, and starts it. The runner's entrypoint waits for HKr
// before the agent works.
func (e *Engine) Provision(ctx context.Context, s Spec) (Started, error) {
	env := make([]string, 0, len(s.Env))
	for _, kv := range s.Env {
		env = append(env, kv[0]+"="+kv[1])
	}
	seccomp, done, err := e.seccompProfile()
	if err != nil {
		return Started{}, fmt.Errorf("seccomp profile: %w", err)
	}
	defer done()
	body := map[string]any{
		"Image":      s.Image,
		"Env":        env,
		"WorkingDir": s.Workdir,
		"Labels":     map[string]string{"hkr.run_id": s.RunID, "hkr.connector": s.ConnectorID},
		"HostConfig": map[string]any{
			"NetworkMode": "none",
			"CapDrop":     []string{"ALL"},
			// The runner's set, less NET_ADMIN: the agent cannot touch the
			// rules that fence it. NET_RAW for scanning and L2 work.
			"CapAdd":      []string{"NET_RAW", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"},
			"SecurityOpt": []string{"seccomp=" + seccomp, "no-new-privileges"},
			"ExtraHosts":  []string{LinkHost},
			"Init":        true,
			"LogConfig":   map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "3"}},
		},
	}
	host := body["HostConfig"].(map[string]any)
	if m := s.Limits.Memory; m > 0 {
		host["Memory"], host["MemorySwap"] = m, m
	}
	if p := s.Limits.Pids; p > 0 {
		host["PidsLimit"] = p
	}
	var created struct{ Id string }
	if err := e.json(ctx, http.MethodPost, "/containers/create?name=hkr-"+url.QueryEscape(s.RunID), body, &created); err != nil {
		var se *statusError
		if errors.As(err, &se) && se.code == http.StatusNotFound {
			return Started{}, fmt.Errorf("create: %w", ErrImageMissing)
		}
		return Started{}, fmt.Errorf("create: %w", err)
	}
	resp, err := e.do(ctx, http.MethodPost, "/containers/"+created.Id+"/start", nil, nil, nil)
	if err != nil {
		_ = e.Remove(context.WithoutCancel(ctx), created.Id)
		return Started{}, fmt.Errorf("start: %w", err)
	}
	_ = resp.Body.Close()
	return Started{ID: created.Id}, nil
}

// seccompProfile is the profile as the engine takes it: Docker wants its
// text, and Podman 5 and older only the path of a file, read while it
// creates the container. done removes that file.
func (e *Engine) seccompProfile() (profile string, done func(), err error) {
	if !e.podman {
		return string(Seccomp()), func() {}, nil
	}
	f, err := os.CreateTemp("", "hkr-seccomp-*.json")
	if err != nil {
		return "", nil, err
	}
	done = func() { _ = os.Remove(f.Name()) }
	_, err = f.Write(Seccomp())
	// A rootless Podman reads it as another user.
	if err = errors.Join(err, f.Chmod(0o644), f.Close()); err != nil {
		done()
		return "", nil, err
	}
	return f.Name(), done, nil
}

// Load loads an image from a `docker save` tarball.
func (e *Engine) Load(ctx context.Context, tarball io.Reader) error {
	h := http.Header{"Content-Type": {"application/x-tar"}}
	resp, err := e.do(ctx, http.MethodPost, "/images/load?quiet=1", h, tarball, nil)
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return progressError(resp.Body)
}

// PruneImages removes the tags of repository but keep. An image a
// container still uses stays: the engine refuses to remove it.
func (e *Engine) PruneImages(ctx context.Context, repository string, keep ...string) error {
	filters, _ := json.Marshal(map[string][]string{"reference": {repository}})
	var images []struct{ RepoTags []string }
	if err := e.json(ctx, http.MethodGet, "/images/json?filters="+url.QueryEscape(string(filters)), nil, &images); err != nil {
		return err
	}
	var errs []error
	for _, img := range images {
		for _, tag := range img.RepoTags {
			if !strings.HasPrefix(tag, repository+":") || slices.Contains(keep, tag) {
				continue
			}
			resp, err := e.do(ctx, http.MethodDelete, "/images/"+tag, nil, nil, map[int]bool{404: true, 409: true})
			if err != nil {
				errs = append(errs, err)
				continue
			}
			_ = resp.Body.Close()
		}
	}
	return errors.Join(errs...)
}

// progressError reads an Engine API progress stream, in which an error
// arrives as a message rather than a status.
func progressError(r io.Reader) error {
	dec := json.NewDecoder(r)
	for {
		var msg struct{ Error string }
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if msg.Error != "" {
			return fmt.Errorf("load: %s", msg.Error)
		}
	}
}

// ExecSpec is one command.
type ExecSpec struct {
	Cmd     []string
	Workdir string
	Env     []string
	Timeout time.Duration
}

// ExecResult is its output, stdout and stderr combined, and exit code.
type ExecResult struct {
	Output   []byte
	ExitCode int
	Duration time.Duration
}

// Exec runs a command in the container and waits for it.
func (e *Engine) Exec(ctx context.Context, id string, s ExecSpec) (ExecResult, error) {
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	started := time.Now()
	var created struct{ Id string }
	body := map[string]any{"Cmd": s.Cmd, "AttachStdout": true, "AttachStderr": true, "WorkingDir": s.Workdir, "Env": s.Env}
	if err := e.json(ctx, http.MethodPost, "/containers/"+id+"/exec", body, &created); err != nil {
		return ExecResult{}, fmt.Errorf("exec: %w", err)
	}
	raw, _ := json.Marshal(map[string]any{"Detach": false, "Tty": false})
	resp, err := e.do(ctx, http.MethodPost, "/exec/"+created.Id+"/start", jsonHeader(), bytes.NewReader(raw), nil)
	if err != nil {
		return ExecResult{}, fmt.Errorf("exec: %w", err)
	}
	output, err := demux(resp.Body, MaxOutput)
	_ = resp.Body.Close()
	if err != nil {
		return ExecResult{}, err
	}
	var state struct{ ExitCode int }
	if err := e.json(ctx, http.MethodGet, "/exec/"+created.Id+"/json", nil, &state); err != nil {
		return ExecResult{}, err
	}
	return ExecResult{Output: output, ExitCode: state.ExitCode, Duration: time.Since(started)}, nil
}

// demux reads Docker's multiplexed stream (8-byte frame headers), keeping
// at most max bytes and marking the cut.
func demux(r io.Reader, max int) ([]byte, error) {
	var out bytes.Buffer
	cut := false
	header := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, err
		}
		n := int64(binary.BigEndian.Uint32(header[4:]))
		room := int64(max - out.Len())
		if room > 0 {
			if _, err := io.CopyN(&out, r, min(n, room)); err != nil {
				return nil, err
			}
			n -= min(n, room)
		}
		if n > 0 {
			cut = true
			if _, err := io.CopyN(io.Discard, r, n); err != nil {
				return nil, err
			}
		}
	}
	if cut {
		out.WriteString(Truncated)
	}
	return out.Bytes(), nil
}

// WriteFile puts contents at path as a one-file tar: never a shell.
func (e *Engine) WriteFile(ctx context.Context, id, file string, contents []byte) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(path.Clean("/"+file), "/"), Mode: 0o644, Size: int64(len(contents)), ModTime: time.Now()}); err != nil {
		return err
	}
	if _, err := tw.Write(contents); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	// From the root, the engine makes the directories that are missing.
	return e.CopyIn(ctx, id, "/", &buf)
}

// CopyIn unpacks a tar stream into dir.
func (e *Engine) CopyIn(ctx context.Context, id, dir string, tarball io.Reader) error {
	h := http.Header{"Content-Type": {"application/x-tar"}}
	resp, err := e.do(ctx, http.MethodPut, "/containers/"+id+"/archive?path="+url.QueryEscape(dir), h, tarball, nil)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// CopyOut streams dir out as tar; the caller closes it.
func (e *Engine) CopyOut(ctx context.Context, id, dir string) (io.ReadCloser, error) {
	resp, err := e.do(ctx, http.MethodGet, "/containers/"+id+"/archive?path="+url.QueryEscape(dir), nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// State is "running", "stopped" or "gone".
func (e *Engine) State(ctx context.Context, id string) (string, error) {
	var c struct{ State struct{ Running bool } }
	err := e.json(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &c)
	var se *statusError
	switch {
	case errors.As(err, &se) && se.code == http.StatusNotFound:
		return "gone", nil
	case err != nil:
		return "", err
	case c.State.Running:
		return "running", nil
	}
	return "stopped", nil
}

// Usage is the size of what the container wrote, its writable layer.
func (e *Engine) Usage(ctx context.Context, id string) (int64, error) {
	var c struct{ SizeRw int64 }
	if err := e.json(ctx, http.MethodGet, "/containers/"+id+"/json?size=1", nil, &c); err != nil {
		return 0, err
	}
	return c.SizeRw, nil
}

// Stop stops the container, giving it 10 s.
func (e *Engine) Stop(ctx context.Context, id string) error {
	resp, err := e.do(ctx, http.MethodPost, "/containers/"+id+"/stop?t=10", nil, nil, map[int]bool{304: true, 404: true})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Remove deletes the container and its anonymous volumes.
func (e *Engine) Remove(ctx context.Context, id string) error {
	resp, err := e.do(ctx, http.MethodDelete, "/containers/"+id+"?force=1&v=1", nil, nil, map[int]bool{404: true})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Container is one the connector runs.
type Container struct {
	ID, RunID string
	Created   time.Time
	PID       int
}

// List returns the containers labelled with label=value.
func (e *Engine) List(ctx context.Context, label, value string) ([]Container, error) {
	filters, _ := json.Marshal(map[string][]string{"label": {label + "=" + value}})
	var list []struct {
		Id      string
		Created int64
		Labels  map[string]string
	}
	if err := e.json(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(filters)), nil, &list); err != nil {
		return nil, err
	}
	out := make([]Container, 0, len(list))
	for _, c := range list {
		out = append(out, Container{ID: c.Id, RunID: c.Labels["hkr.run_id"], Created: time.Unix(c.Created, 0)})
	}
	return out, nil
}

// PID is the container's init process, whose netns netplumb fills.
func (e *Engine) PID(ctx context.Context, id string) (int, error) {
	var c struct{ State struct{ Pid int } }
	if err := e.json(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &c); err != nil {
		return 0, err
	}
	if c.State.Pid == 0 {
		return 0, errors.New("the container is not running")
	}
	return c.State.Pid, nil
}

type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string { return fmt.Sprintf("engine answered %d: %s", e.code, e.body) }

func (e *Engine) do(ctx context.Context, method, p string, header http.Header, body io.Reader, ok map[int]bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, e.base+p, body)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && !ok[resp.StatusCode] {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, &statusError{resp.StatusCode, strings.TrimSpace(string(raw))}
	}
	return resp, nil
}

func (e *Engine) json(ctx context.Context, method, p string, in, out any) error {
	var body io.Reader
	var header http.Header
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, header = bytes.NewReader(raw), jsonHeader()
	}
	resp, err := e.do(ctx, method, p, header, body, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func jsonHeader() http.Header { return http.Header{"Content-Type": {"application/json"}} }

// Seccomp is moby's default profile (v27.5.1, Apache-2.0) with the holes in
// the boundary closed. AF_XDP sockets and PACKET_QDISC_BYPASS send frames
// past the egress hook netplumb filters on, and AF_ALG reaches the kernel's
// crypto. Arguments are compared on their low 32 bits, as the kernel reads
// an int, and only native calls are allowed: a 32-bit socketcall hides its
// arguments from seccomp.
func Seccomp() []byte {
	var profile map[string]any
	if err := json.Unmarshal(seccompDefault, &profile); err != nil {
		panic(err)
	}
	for _, m := range profile["archMap"].([]any) {
		m.(map[string]any)["subArchitectures"] = []string{}
	}
	syscalls, _ := profile["syscalls"].([]any)
	for _, s := range syscalls {
		rule := s.(map[string]any)
		names, _ := rule["names"].([]any)
		rule["names"] = slices.DeleteFunc(names, func(n any) bool {
			return n == "setsockopt" || n == "socket" || n == "socketcall"
		})
	}
	for _, family := range socketFamilies() {
		syscalls = append(syscalls, allow("socket", int32Is(0, family)))
	}
	// setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS) alone is refused: any
	// level or option that differs from it in some bit is allowed.
	const solPacket, qdiscBypass = 263, 20
	for bit := range 32 {
		syscalls = append(syscalls,
			allow("setsockopt", int32BitDiffers(1, solPacket, bit)),
			allow("setsockopt", int32BitDiffers(2, qdiscBypass, bit)))
	}
	profile["syscalls"] = syscalls
	out, _ := json.Marshal(profile)
	return out
}

// socketFamilies are those below AF_MAX (46) but AF_ALG (38) and AF_VSOCK
// (40) to AF_XDP (44).
func socketFamilies() []uint32 {
	var out []uint32
	for f := uint32(0); f < 46; f++ {
		if f != 38 && (f < 40 || f > 44) {
			out = append(out, f)
		}
	}
	return out
}

func allow(name string, arg map[string]any) map[string]any {
	return map[string]any{"names": []string{name}, "action": "SCMP_ACT_ALLOW", "args": []any{arg}}
}

// int32Is holds when argument index, read as a 32-bit int, is v.
func int32Is(index int, v uint32) map[string]any {
	return map[string]any{"index": index, "op": "SCMP_CMP_MASKED_EQ", "value": uint64(0xffffffff), "valueTwo": v}
}

// int32BitDiffers holds when bit of argument index is not bit of v.
func int32BitDiffers(index int, v uint32, bit int) map[string]any {
	mask := uint32(1) << bit
	return map[string]any{"index": index, "op": "SCMP_CMP_MASKED_EQ", "value": mask, "valueTwo": ^v & mask}
}
