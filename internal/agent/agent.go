// Package agent answers HKr's requests over the tunnel: it starts the
// toolbox, fences it, runs commands in it, moves files in and out, and tears
// it down. A container that cannot be fenced is removed, never left running.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/imagecache"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

// Runtime is the container engine (package runtime's Engine).
type Runtime interface {
	Load(ctx context.Context, tarball io.Reader) error
	Provision(ctx context.Context, s runtime.Spec) (runtime.Started, error)
	PID(ctx context.Context, id string) (int, error)
	Exec(ctx context.Context, id string, s runtime.ExecSpec) (runtime.ExecResult, error)
	WriteFile(ctx context.Context, id, path string, contents []byte) error
	CopyIn(ctx context.Context, id, dir string, tarball io.Reader) error
	CopyOut(ctx context.Context, id, dir string) (io.ReadCloser, error)
	State(ctx context.Context, id string) (string, error)
	Stop(ctx context.Context, id string) error
	Remove(ctx context.Context, id string) error
	List(ctx context.Context, label, value string) ([]runtime.Container, error)
}

// Net fences a toolbox (package netplumb, with the boundary) and undoes it.
type Net interface {
	Plumb(ctx context.Context, pid int) (netip.Prefix, error)
	Unplumb(ctx context.Context)
}

// Agent is the connector's answer to HKr.
type Agent struct {
	Runtime     Runtime
	Net         Net
	Images      *imagecache.Cache
	ConnectorID string
	// OnStarted runs once a toolbox is fenced, e.g. to read its refusals.
	OnStarted func(pid int, runID string)
	// OnStopped runs when it is torn down.
	OnStopped func()

	mu      sync.Mutex
	runID   string
	image   string // the running toolbox's
	loaded  string // the image loaded last
	address netip.Prefix
	scripts atomic.Int64
	// loading is held while the runtime reads the cached blobs.
	loading sync.RWMutex
}

// RunID is the run the current toolbox serves.
func (a *Agent) RunID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runID
}

// Handle implements tunnel.Handler.
func (a *Agent) Handle(ctx context.Context, r *tunnel.Request) {
	id := frame.String(r.Args, "container_id")
	if id != "" {
		if err := a.own(ctx, id); err != nil {
			r.Fail(err.Error())
			return
		}
	}
	var (
		result map[string]any
		body   []byte
		err    error
	)
	switch r.Op {
	case "provision":
		result, err = a.provision(ctx, r.Args)
	case "exec":
		body, result, err = a.exec(ctx, id, r.Args)
	case "exec_script":
		body, result, err = a.execScript(ctx, id, r.Args, r.Body)
	case "write_file":
		var contents []byte
		if contents, err = io.ReadAll(r.Input); err == nil {
			err = a.Runtime.WriteFile(ctx, id, frame.String(r.Args, "path"), contents)
		}
	case "copy_in":
		err = a.Runtime.CopyIn(ctx, id, frame.String(r.Args, "path"), r.Input)
	case "copy_out":
		err = a.copyOut(ctx, r, id)
	case "stop":
		err = a.Runtime.Stop(ctx, id)
	case "cleanup":
		a.cleanup(ctx, id)
	case "alive":
		var state string
		if state, err = a.Runtime.State(ctx, id); err == nil {
			result = map[string]any{"state": map[bool]string{true: "running", false: "gone"}[state == "running"]}
		}
	case "find_by_run":
		result, err = a.find(ctx, frame.String(r.Args, "run_id"))
	case "list":
		result, err = a.list(ctx)
	case "addresses":
		a.mu.Lock()
		addr := a.address
		a.mu.Unlock()
		list := []string{}
		if addr.IsValid() {
			list = append(list, addr.Addr().String())
		}
		result = map[string]any{"addresses": list}
	case "image_digest":
		result = map[string]any{"digest": nil}
	case "image_have":
		result = a.imageHave(r.Args)
	case "image_blob":
		err = a.imageBlob(r.Args, r.Input)
	case "image_load":
		result, err = a.imageLoad(ctx, r.Args)
	default:
		err = fmt.Errorf("unknown operation %q", r.Op)
	}
	if err != nil {
		slog.Error("request failed", "op", r.Op, "error", err)
		r.Fail(wireError(err).Error())
		return
	}
	if result == nil {
		result = map[string]any{}
	}
	r.Respond(result, body)
}

// ErrDiskFull is the answer HKr shows as the machine being out of disk.
var ErrDiskFull = errors.New("disk_full")

// wireError is err as HKr reads it.
func wireError(err error) error {
	if diskFull(err) {
		return ErrDiskFull
	}
	return err
}

// diskFull also reads the engine's message: it reports a full disk as text.
func diskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || err != nil && strings.Contains(err.Error(), syscall.ENOSPC.Error())
}

// own refuses a container this connector did not start: HKr names
// containers, and nothing it says reaches any other on the host.
func (a *Agent) own(ctx context.Context, id string) error {
	list, err := a.Runtime.List(ctx, "hkr.connector", a.ConnectorID)
	if err != nil {
		return err
	}
	for _, c := range list {
		if c.ID == id || strings.HasPrefix(c.ID, id) && len(id) >= 12 {
			return nil
		}
	}
	return fmt.Errorf("container %q is not one this connector started", id)
}

func (a *Agent) provision(ctx context.Context, args map[string]any) (map[string]any, error) {
	image, err := a.loadedAs(frame.String(args, "image"))
	if err != nil {
		return nil, err
	}
	spec := runtime.Spec{
		Image:       image,
		Workdir:     frame.String(args, "workdir"),
		RunID:       frame.String(args, "run_id"),
		ConnectorID: a.ConnectorID,
	}
	if env, ok := args["env"].([]any); ok {
		for _, kv := range env {
			if pair, ok := kv.([]any); ok && len(pair) == 2 {
				k, _ := pair[0].(string)
				v, _ := pair[1].(string)
				spec.Env = append(spec.Env, [2]string{k, v})
			}
		}
	}

	started, err := a.Runtime.Provision(ctx, spec)
	if diskFull(err) && a.dropImageCopy() == nil {
		started, err = a.Runtime.Provision(ctx, spec)
	}
	if errors.Is(err, runtime.ErrImageMissing) {
		return nil, runtime.ErrImageMissing
	}
	if err != nil {
		return nil, err
	}
	pid, err := a.Runtime.PID(ctx, started.ID)
	if err == nil {
		var addr netip.Prefix
		if addr, err = a.Net.Plumb(ctx, pid); err == nil {
			a.mu.Lock()
			a.runID, a.address, a.image = spec.RunID, addr, spec.Image
			a.mu.Unlock()
			a.pin()
			if a.OnStarted != nil {
				a.OnStarted(pid, spec.RunID)
			}
			return map[string]any{"container_id": started.ID, "digest": a.Images.Digest(spec.Image)}, nil
		}
	}
	// Unfenced: it never runs.
	_ = a.Runtime.Remove(context.WithoutCancel(ctx), started.ID)
	return nil, fmt.Errorf("could not fence the toolbox: %w", err)
}

// loadedAs is the ref the image HKr names, repository@digest, was loaded
// under by image_load: the toolbox starts only from an image the connector
// loaded and checked itself.
func (a *Agent) loadedAs(image string) (string, error) {
	repository, digest, ok := strings.Cut(image, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		return "", errors.New("the image must be named by digest, as repository@sha256:…")
	}
	ref := a.Images.RefFor(repository, digest)
	if ref == "" {
		return "", runtime.ErrImageMissing
	}
	return ref, nil
}

func (a *Agent) exec(ctx context.Context, id string, args map[string]any) ([]byte, map[string]any, error) {
	var cmd []string
	if list, ok := args["cmd"].([]any); ok {
		for _, c := range list {
			s, _ := c.(string)
			cmd = append(cmd, s)
		}
	}
	return a.run(ctx, id, cmd, args)
}

func (a *Agent) execScript(ctx context.Context, id string, args map[string]any, script []byte) ([]byte, map[string]any, error) {
	path := fmt.Sprintf("/tmp/hkr-script-%d.sh", a.scripts.Add(1))
	if err := a.Runtime.WriteFile(ctx, id, path, script); err != nil {
		return nil, nil, err
	}
	defer func() {
		_, _ = a.Runtime.Exec(context.WithoutCancel(ctx), id, runtime.ExecSpec{Cmd: []string{"rm", "-f", path}})
	}()
	return a.run(ctx, id, []string{"sh", path}, args)
}

func (a *Agent) run(ctx context.Context, id string, cmd []string, args map[string]any) ([]byte, map[string]any, error) {
	var env []string
	if list, ok := args["env"].([]any); ok {
		for _, kv := range list {
			if pair, ok := kv.([]any); ok && len(pair) == 2 {
				env = append(env, fmt.Sprintf("%v=%v", pair[0], pair[1]))
			}
		}
	}
	res, err := a.Runtime.Exec(ctx, id, runtime.ExecSpec{
		Cmd: cmd, Workdir: frame.String(args, "workdir"), Env: env,
		Timeout: time.Duration(frame.Int(args, "timeout_ms")) * time.Millisecond,
	})
	if err != nil {
		return nil, nil, err
	}
	return res.Output, map[string]any{"exit_code": res.ExitCode, "duration_ms": res.Duration.Milliseconds()}, nil
}

// MaxCopyOut is the most a copy_out sends; past it the answer is
// ErrCopyOutTooLarge.
const MaxCopyOut = 512 << 20

// ErrCopyOutTooLarge is the answer HKr maps to a clear run error.
var ErrCopyOutTooLarge = errors.New("copy_out_too_large")

func (a *Agent) copyOut(ctx context.Context, r *tunnel.Request, id string) error {
	tarball, err := a.Runtime.CopyOut(ctx, id, frame.String(r.Args, "path"))
	if err != nil {
		return err
	}
	defer tarball.Close()
	return streamCapped(tarball, MaxCopyOut, r.Chunk)
}

// streamCapped sends src in chunks, and stops with ErrCopyOutTooLarge
// before sending past max bytes.
func streamCapped(src io.Reader, max int64, send func([]byte) error) error {
	buf := make([]byte, 256<<10)
	var sent int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if sent += int64(n); sent > max {
				return ErrCopyOutTooLarge
			}
			if serr := send(append([]byte{}, buf[:n]...)); serr != nil {
				return serr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (a *Agent) imageHave(args map[string]any) map[string]any {
	var digests []string
	if list, ok := args["digests"].([]any); ok {
		for _, d := range list {
			if s, ok := d.(string); ok {
				digests = append(digests, s)
			}
		}
	}
	return map[string]any{"missing": a.Images.Missing(digests)}
}

func (a *Agent) imageBlob(args map[string]any, body io.Reader) error {
	return a.Images.Put(frame.String(args, "digest"), frame.Int(args, "size"), body)
}

// imageLoad loads a relayed image into the runtime, tagged ref.
func (a *Agent) imageLoad(ctx context.Context, args map[string]any) (map[string]any, error) {
	ref := frame.String(args, "ref")
	m, err := imagecache.ParseManifest(frame.String(args, "manifest"), frame.String(args, "digest"))
	if err != nil {
		return nil, err
	}
	a.loading.RLock()
	defer a.loading.RUnlock()
	tarball, err := a.Images.Archive(ref, m)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tarball.Close() }()
	if err := a.Runtime.Load(ctx, tarball); err != nil {
		return nil, err
	}
	if err := a.Images.Loaded(ref, m); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.loaded = ref
	a.mu.Unlock()
	a.pin()
	return map[string]any{"image_id": m.Config, "digest": m.Digest}, nil
}

// dropImageCopy frees the disk the cached blobs take: the runtime holds the
// image itself, and HKr relays it again if it ever has to.
func (a *Agent) dropImageCopy() error {
	a.loading.Lock()
	defer a.loading.Unlock()
	return a.Images.Clear()
}

// pin keeps the image loaded last and the running toolbox's from eviction.
func (a *Agent) pin() {
	a.mu.Lock()
	refs := []string{a.loaded, a.image}
	a.mu.Unlock()
	var blobs []string
	for _, ref := range refs {
		if ref != "" {
			blobs = append(blobs, a.Images.BlobsOf(ref)...)
		}
	}
	a.Images.Pin(blobs)
}

// End removes every toolbox this connector started. Once HKr has revoked it,
// nothing else will.
func (a *Agent) End(ctx context.Context) {
	list, err := a.Runtime.List(ctx, "hkr.connector", a.ConnectorID)
	if err != nil {
		slog.Error("could not look for toolboxes to remove", "error", err)
	}
	for _, c := range list {
		a.cleanup(ctx, c.ID)
	}
}

func (a *Agent) cleanup(ctx context.Context, id string) {
	if err := a.Runtime.Remove(ctx, id); err != nil {
		slog.Error("could not remove the toolbox", "container", id, "error", err)
	}
	a.Net.Unplumb(ctx)
	a.mu.Lock()
	a.runID, a.address, a.image = "", netip.Prefix{}, ""
	a.mu.Unlock()
	a.pin()
	if a.OnStopped != nil {
		a.OnStopped()
	}
}

func (a *Agent) find(ctx context.Context, runID string) (map[string]any, error) {
	list, err := a.Runtime.List(ctx, "hkr.run_id", runID)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if state, _ := a.Runtime.State(ctx, c.ID); state == "running" {
			return map[string]any{"container_id": c.ID}, nil
		}
	}
	return map[string]any{"container_id": nil}, nil
}

func (a *Agent) list(ctx context.Context) (map[string]any, error) {
	list, err := a.Runtime.List(ctx, "hkr.connector", a.ConnectorID)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, map[string]any{
			"container_id": c.ID, "run_id": c.RunID, "started_at": c.Created.UTC().Format(time.RFC3339),
		})
	}
	return map[string]any{"containers": out}, nil
}
