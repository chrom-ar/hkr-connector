package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
)

// fakeHKr is the other end: it runs HKr's half of the handshake and lets a
// test drive the socket after `ready`.
type fakeHKr struct {
	t       *testing.T
	key     ed25519.PrivateKey
	srv     *httptest.Server
	ready   chan *websocket.Conn
	clients ed25519.PublicKey
}

func newFakeHKr(t *testing.T, clientPub ed25519.PublicKey) *fakeHKr {
	_, key, _ := ed25519.GenerateKey(nil)
	f := &fakeHKr{t: t, key: key, ready: make(chan *websocket.Conn, 4), clients: clientPub}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHKr) serve(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c.SetReadLimit(2 << 20)
	ctx := context.Background()
	h, _ := f.read(ctx, c)
	cn := frame.String(h, "client_nonce")
	sn := identity.Nonce()
	sig := ed25519.Sign(f.key, []byte("hkr-connector/v1|server|c1|"+cn+"|"+sn))
	f.write(ctx, c, frame.Header{"t": "challenge", "server_nonce": sn, "server_sig": b64(sig)}, nil)
	h, _ = f.read(ctx, c)
	raw, _ := unb64(frame.String(h, "client_sig"))
	if !ed25519.Verify(f.clients, []byte("hkr-connector/v1|client|c1|"+cn+"|"+sn), raw) {
		c.Close(4001, "auth")
		return
	}
	f.write(ctx, c, frame.Header{"t": "ready", "heartbeat_s": 15}, nil)
	f.ready <- c
	<-r.Context().Done()
}

func (f *fakeHKr) read(ctx context.Context, c *websocket.Conn) (frame.Header, []byte) {
	_, b, err := c.Read(ctx)
	if err != nil {
		return nil, nil
	}
	h, body, err := frame.Decode(b)
	if err != nil {
		f.t.Errorf("bad frame: %v", err)
	}
	return h, body
}

func (f *fakeHKr) write(ctx context.Context, c *websocket.Conn, h frame.Header, body []byte) {
	b, _ := frame.Encode(h, body)
	_ = c.Write(ctx, websocket.MessageBinary, b)
}

func (f *fakeHKr) url() string { return "ws" + strings.TrimPrefix(f.srv.URL, "http") }

type echoHandler struct{}

func (echoHandler) Handle(ctx context.Context, r *Request) {
	switch r.Op {
	case "exec":
		r.Respond(map[string]any{"exit_code": 0}, []byte("out:"+frame.String(r.Args, "x")))
	case "copy_out":
		for i := 0; i < 40; i++ {
			if err := r.Chunk(bytes.Repeat([]byte("x"), 1<<20)); err != nil {
				return
			}
		}
		r.Respond(map[string]any{}, nil)
	case "too_big":
		r.Respond(map[string]any{}, bytes.Repeat([]byte("x"), 2<<20))
	case "write_file":
		got, _ := io.ReadAll(r.Input)
		r.Respond(map[string]any{"bytes": len(got)}, nil)
	default:
		r.Fail("unknown op")
	}
}

func client(t *testing.T, url string) (*Client, *fakeHKr) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	f := newFakeHKr(t, pub)
	if url == "" {
		url = f.url()
	}
	c := &Client{
		State:   identity.State{ConnectorID: "c1", ServerPublicKey: f.key.Public().(ed25519.PublicKey), SocketURL: url},
		Key:     priv,
		Handler: echoHandler{},
		Version: "test",
	}
	return c, f
}

func run(t *testing.T, c *Client) (context.CancelFunc, chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	t.Cleanup(cancel)
	return cancel, done
}

func TestAnswersAReq(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()

	f.write(ctx, ws, frame.Header{"t": "req", "id": 3, "op": "exec", "args": map[string]any{"x": "y"}}, nil)
	h, body := f.read(ctx, ws)
	if frame.String(h, "t") != "res" || frame.Int(h, "id") != 3 || h["ok"] != true || string(body) != "out:y" {
		t.Fatalf("got %v %q", h, body)
	}
}

func TestRefusesAServerItDidNotPin(t *testing.T) {
	c, f := client(t, "")
	_, other, _ := ed25519.GenerateKey(nil)
	f.key = other
	_, done := run(t, c)

	select {
	case <-f.ready:
		t.Fatal("connected to a server whose key was not pinned")
	case <-time.After(300 * time.Millisecond):
	}
	_ = done
}

func TestRevokedExits(t *testing.T) {
	c, f := client(t, "")
	_, done := run(t, c)
	ws := <-f.ready
	ws.Close(4003, "revoked")

	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("want ErrRevoked, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not exit on 4003")
	}
}

func TestSupersededExits(t *testing.T) {
	c, f := client(t, "")
	_, done := run(t, c)
	ws := <-f.ready
	ws.Close(4009, "superseded")

	if err := <-done; !errors.Is(err, ErrSuperseded) {
		t.Fatalf("want ErrSuperseded, got %v", err)
	}
}

func TestInterleavesPingDuringStream(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()

	f.write(ctx, ws, frame.Header{"t": "req", "id": 1, "op": "copy_out"}, nil)
	// Read a few chunks, then ping without granting more window.
	for i := 0; i < 2; i++ {
		f.read(ctx, ws)
	}
	f.write(ctx, ws, frame.Header{"t": "ping", "id": 9}, nil)

	deadline := time.After(3 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no pong while the stream waited for window")
		default:
		}
		h, _ := f.read(ctx, ws)
		if frame.String(h, "t") == "pong" && frame.Int(h, "id") == 9 {
			return
		}
	}
}

func TestStreamStopsAtTheWindow(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()

	f.write(ctx, ws, frame.Header{"t": "req", "id": 1, "op": "copy_out"}, nil)
	got := 0
	for {
		rctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, b, err := ws.Read(rctx)
		cancel()
		if err != nil {
			break
		}
		h, body, _ := frame.Decode(b)
		if frame.String(h, "t") == "chunk" {
			got += len(body)
		}
	}
	if got != Window {
		t.Fatalf("sent %d bytes without a grant, want the window %d", got, Window)
	}
}

func TestReceivesAStream(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()

	f.write(ctx, ws, frame.Header{"t": "req", "id": 2, "op": "write_file", "stream": true}, nil)
	f.write(ctx, ws, frame.Header{"t": "chunk", "id": 2, "seq": 0}, []byte("hello "))
	f.write(ctx, ws, frame.Header{"t": "chunk", "id": 2, "seq": 1, "eof": true}, []byte("world"))

	for {
		h, _ := f.read(ctx, ws)
		if frame.String(h, "t") == "res" {
			if frame.Int(h["result"].(map[string]any), "bytes") != 11 {
				t.Fatalf("got %v", h)
			}
			return
		}
	}
}

func TestBackoffGrowsToSixtySecondsWithJitter(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	prev := time.Duration(0)
	for attempt := 0; attempt < 12; attempt++ {
		d := Backoff(attempt, r)
		base := min(time.Second<<attempt, 60*time.Second)
		if d < base*8/10 || d > base*12/10 {
			t.Fatalf("attempt %d: %v outside ±20%% of %v", attempt, d, base)
		}
		if attempt > 0 && base < 60*time.Second && d < prev/2 {
			t.Fatalf("attempt %d shrank: %v after %v", attempt, d, prev)
		}
		prev = d
	}
}

func TestSessionIsNilWhileDown(t *testing.T) {
	c, _ := client(t, "ws://127.0.0.1:1/nowhere")
	run(t, c)
	time.Sleep(100 * time.Millisecond)
	if c.Session() != nil {
		t.Fatal("a session while nothing is connected")
	}
}

var _ = sync.Mutex{}

func TestForwardsHTTPAndStreamsTheAnswer(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()
	for c.Session() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	got := make(chan string, 1)
	go func() {
		resp, err := c.Session().HTTP(ctx, "POST", "/api/runs/r1/events", http.Header{"Authorization": {"Bearer t"}}, []byte("{}"))
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		got <- strings.Join([]string{resp.Header.Get("Content-Type"), string(b)}, "|") + "|" + itoa(resp.StatusCode)
	}()

	h, body := f.read(ctx, ws)
	if frame.String(h, "t") != "http_req" || frame.String(h, "path") != "/api/runs/r1/events" || string(body) != "{}" {
		t.Fatalf("forwarded %v %q", h, body)
	}
	id := frame.Int(h, "id")
	f.write(ctx, ws, frame.Header{"t": "http_res", "id": id, "status": 202, "headers": []any{[]any{"content-type", "application/json"}}}, nil)
	f.write(ctx, ws, frame.Header{"t": "http_chunk", "id": id}, []byte(`{"ok":`))
	f.write(ctx, ws, frame.Header{"t": "http_chunk", "id": id, "eof": true}, []byte(`1}`))

	if g := <-got; g != `application/json|{"ok":1}|202` {
		t.Fatalf("got %s", g)
	}
}

func TestDialTCPRefusedAndSpliced(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()
	for c.Session() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	refused := make(chan error, 1)
	go func() { _, err := c.Session().DialTCP(ctx, "r1", "evil.example", 443); refused <- err }()
	h, _ := f.read(ctx, ws)
	f.write(ctx, ws, frame.Header{"t": "tcp_close", "sid": frame.Int(h, "sid"), "reason": "not_allowed"}, nil)
	if err := <-refused; !errors.Is(err, ErrRefused) {
		t.Fatalf("want ErrRefused, got %v", err)
	}

	conn := make(chan io.ReadWriteCloser, 1)
	go func() {
		rw, err := c.Session().DialTCP(ctx, "r1", "bucket.s3.amazonaws.com", 443)
		if err != nil {
			t.Error(err)
		}
		conn <- rw
	}()
	h, _ = f.read(ctx, ws)
	sid := frame.Int(h, "sid")
	f.write(ctx, ws, frame.Header{"t": "tcp_open", "sid": sid, "ok": true}, nil)
	rw := <-conn
	_, _ = rw.Write([]byte("up"))
	h, body := f.read(ctx, ws)
	if frame.String(h, "t") != "tcp_data" || string(body) != "up" {
		t.Fatalf("got %v %q", h, body)
	}
	f.write(ctx, ws, frame.Header{"t": "tcp_data", "sid": sid}, []byte("down"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(rw, buf); err != nil || string(buf) != "down" {
		t.Fatalf("read %q %v", buf, err)
	}
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + fmt.Sprint(n)) }

// A body larger than a frame arrives as chunks ahead of its res, within the
// window HKr grants; the call never hangs.
func TestALargeAnswerStreamsAheadOfItsRes(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	f.write(ctx, ws, frame.Header{"t": "req", "id": 4, "op": "too_big"}, nil)
	got := 0
	for {
		h, body := f.read(ctx, ws)
		switch frame.String(h, "t") {
		case "chunk":
			got += len(body)
			f.write(ctx, ws, frame.Header{"t": "window", "id": 4, "bytes": len(body)}, nil)
		case "res":
			if h["ok"] != true || got != 2<<20 {
				t.Fatalf("res %v after %d bytes", h, got)
			}
			return
		case "":
			t.Fatalf("no res after %d bytes", got)
		}
	}
}

// A caller that never reads its forwarded answer must not stall the socket.
func TestASlowReaderDoesNotStallTheSocket(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for c.Session() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	go func() {
		resp, err := c.Session().HTTP(ctx, "GET", "/api/runs/r1/notes", nil, nil)
		if err == nil {
			defer resp.Body.Close()
			<-ctx.Done() // never reads
		}
	}()
	h, _ := f.read(ctx, ws)
	id := frame.Int(h, "id")
	f.write(ctx, ws, frame.Header{"t": "http_res", "id": id, "status": 200}, nil)
	for i := 0; i < 8; i++ {
		f.write(ctx, ws, frame.Header{"t": "http_chunk", "id": id}, bytes.Repeat([]byte("x"), 512<<10))
	}

	f.write(ctx, ws, frame.Header{"t": "ping", "id": 77}, nil)
	for {
		h, _ := f.read(ctx, ws)
		if h == nil {
			t.Fatal("no pong while a forwarded answer sat unread")
		}
		if frame.String(h, "t") == "pong" && frame.Int(h, "id") == 77 {
			return
		}
	}
}
