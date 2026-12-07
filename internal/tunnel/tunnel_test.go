package tunnel

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/identity/identitytest"
	"github.com/chrom-ar/hkr-connector/internal/seal"
)

// fakeHKr is the other end: it runs HKr's half of the handshake and lets a
// test drive the socket after `ready`.
type fakeHKr struct {
	t       *testing.T
	key     identity.Key
	srv     *httptest.Server
	ready   chan *peer
	clients identity.PublicKey
	// endWith answers the handshake with a sealed `end` of this reason in
	// place of `ready`.
	endWith string
}

// peer is HKr's end of one connection, sealing and opening like HKr does.
type peer struct {
	*websocket.Conn
	outbound, inbound *seal.Stream
}

func newFakeHKr(t *testing.T, clientPub identity.PublicKey) *fakeHKr {
	key, _ := identity.NewKey()
	f := &fakeHKr{t: t, key: key, ready: make(chan *peer, 4), clients: clientPub}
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
	p := &peer{Conn: c}
	h, _ := f.read(ctx, p)
	serverEph, secret := identitytest.Answer(f.t, frame.String(h, "client_eph"))
	tr := identity.Transcript{
		ConnectorID:     "c1",
		ClientNonce:     frame.String(h, "client_nonce"),
		ServerNonce:     identity.Nonce(),
		ClientEph:       frame.String(h, "client_eph"),
		ServerEph:       serverEph,
		ClientPublicKey: f.clients.String(), ServerPublicKey: f.key.Public().String(),
	}
	sig, _ := f.key.Sign(tr.Message("server"))
	f.write(ctx, p, frame.Header{"t": "challenge", "server_nonce": tr.ServerNonce, "server_eph": tr.ServerEph, "server_sig": sig}, nil)
	h, _ = f.read(ctx, p)
	if !f.clients.Verify(tr.Message("client"), frame.String(h, "client_sig")) {
		c.Close(4001, "auth")
		return
	}
	keys, err := tr.Keys(secret)
	if err != nil {
		c.Close(4001, "auth")
		return
	}
	p.outbound, p.inbound = seal.NewStream(keys.ServerToClient), seal.NewStream(keys.ClientToServer)
	if f.endWith != "" {
		f.write(ctx, p, frame.Header{"t": "end", "reason": f.endWith}, nil)
		c.Close(4003, f.endWith)
		return
	}
	f.write(ctx, p, frame.Header{"t": "ready", "heartbeat_s": 15, "lan_exclusions": []any{"10.0.0.9/32"}}, nil)
	f.ready <- p
	<-r.Context().Done()
}

// read reports a frame that fails its tag or does not decode; a closed
// socket is just nil.
func (f *fakeHKr) read(ctx context.Context, p *peer) (frame.Header, []byte) {
	_, msg, err := p.Read(ctx)
	if err != nil {
		return nil, nil
	}
	h, body, err := p.open(msg)
	if err != nil {
		f.t.Errorf("bad frame: %v", err)
	}
	return h, body
}

func (p *peer) read(ctx context.Context) (frame.Header, []byte, error) {
	_, msg, err := p.Read(ctx)
	if err != nil {
		return nil, nil, err
	}
	return p.open(msg)
}

func (p *peer) open(msg []byte) (frame.Header, []byte, error) {
	if p.inbound != nil {
		var err error
		if msg, err = p.inbound.Open(msg); err != nil {
			return nil, nil, err
		}
	}
	return frame.Decode(msg)
}

func (f *fakeHKr) write(ctx context.Context, p *peer, h frame.Header, body []byte) {
	b, _ := frame.Encode(h, body)
	if p.outbound != nil {
		b = p.outbound.Seal(b)
	}
	_ = p.Write(ctx, websocket.MessageBinary, b)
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
	key, _ := identity.NewKey()
	f := newFakeHKr(t, key.Public())
	if url == "" {
		url = f.url()
	}
	c := &Client{
		State:   identity.State{ConnectorID: "c1", ServerPublicKey: f.key.Public(), SocketURL: url},
		Key:     key,
		Handler: echoHandler{},
		Version: "test",
	}
	return c, f
}

func run(t *testing.T, c *Client) chan error {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	t.Cleanup(cancel)
	return done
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
	other, _ := identity.NewKey()
	f.key = other
	done := run(t, c)

	select {
	case <-f.ready:
		t.Fatal("connected to a server whose key was not pinned")
	case <-time.After(300 * time.Millisecond):
	}
	_ = done
}

// HKr ends a connector with a sealed `end`, which only HKr can send.
func TestASealedEndStopsTheConnector(t *testing.T) {
	for reason, want := range map[string]error{"revoked": ErrRevoked, "superseded": ErrSuperseded} {
		c, f := client(t, "")
		done := run(t, c)
		ws := <-f.ready
		f.write(context.Background(), ws, frame.Header{"t": "end", "reason": reason}, nil)
		ws.Close(4003, "revoked")
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Fatalf("%s: got %v", reason, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: did not stop", reason)
		}
	}
}

// A bare close code carries no seal: anyone between could send one. It is
// an ordinary disconnect, and the connector reconnects.
func TestABareCloseCodeIsOnlyADisconnect(t *testing.T) {
	for _, code := range []websocket.StatusCode{4003, 4009} {
		c, f := client(t, "")
		done := run(t, c)
		ws := <-f.ready
		ws.Close(code, "forged")
		select {
		case err := <-done:
			t.Fatalf("%d stopped the connector: %v", code, err)
		case <-f.ready:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d: never reconnected", code)
		}
	}
}

// A connector HKr already revoked learns it after the handshake, from a
// sealed `end` in place of `ready`.
func TestAnEndInPlaceOfReadyStopsTheConnector(t *testing.T) {
	c, f := client(t, "")
	f.endWith = "revoked"
	done := run(t, c)
	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not stop")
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
		h, body, err := ws.read(rctx)
		cancel()
		if err != nil {
			break
		}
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
		defer func() { _ = resp.Body.Close() }()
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

func TestClosesWithBadMACOnATamperedFrame(t *testing.T) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	ctx := context.Background()

	b, _ := frame.Encode(frame.Header{"t": "ping", "id": 1}, nil)
	msg := ws.outbound.Seal(b)
	msg[len(msg)-1] ^= 1
	_ = ws.Write(ctx, websocket.MessageBinary, msg)

	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, _, err := ws.Read(rctx)
	if got := websocket.CloseStatus(err); got != closeBadMAC {
		t.Fatalf("closed with %d (%v), want %d", got, err, closeBadMAC)
	}
}

func TestRefusesALowOrderEphemeralKey(t *testing.T) {
	key, _ := identity.NewKey()
	serverKey, _ := identity.NewKey()
	authed := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		p := &peer{Conn: ws}
		h, _, _ := p.read(r.Context())
		tr := identity.Transcript{
			ConnectorID: "c1",
			ClientNonce: frame.String(h, "client_nonce"),
			ServerNonce: identity.Nonce(),
			ClientEph:   frame.String(h, "client_eph"),
			// An all-zero X25519 key; the ML-KEM half has the right length.
			ServerEph:       base64.StdEncoding.EncodeToString(make([]byte, 32+mlkem.CiphertextSize768)),
			ClientPublicKey: key.Public().String(), ServerPublicKey: serverKey.Public().String(),
		}
		sig, _ := serverKey.Sign(tr.Message("server"))
		b, _ := frame.Encode(frame.Header{"t": "challenge", "server_nonce": tr.ServerNonce, "server_eph": tr.ServerEph,
			"server_sig": sig}, nil)
		_ = ws.Write(r.Context(), websocket.MessageBinary, b)
		h, _, err = p.read(r.Context())
		authed <- err == nil && frame.String(h, "t") == "auth"
	}))
	t.Cleanup(srv.Close)
	c := &Client{
		State: identity.State{ConnectorID: "c1", ServerPublicKey: serverKey.Public(),
			SocketURL: "ws" + strings.TrimPrefix(srv.URL, "http")},
		Key: key, Handler: echoHandler{}, Version: "test",
	}
	run(t, c)

	if <-authed {
		t.Fatal("the connector authenticated after a low-order ephemeral key")
	}
}

func TestPassesOnExclusionsFromReadyAndFromEdits(t *testing.T) {
	c, f := client(t, "")
	got := make(chan []string, 4)
	c.OnExclusions = func(list []string) { got <- list }
	run(t, c)
	ws := <-f.ready

	if list := <-got; !reflect.DeepEqual(list, []string{"10.0.0.9/32"}) {
		t.Fatalf("from ready: %v", list)
	}
	f.write(context.Background(), ws, frame.Header{"t": "exclusions", "lan_exclusions": []any{"10.0.0.9/32", "10.0.5.0/24"}}, nil)
	select {
	case list := <-got:
		if !reflect.DeepEqual(list, []string{"10.0.0.9/32", "10.0.5.0/24"}) {
			t.Fatalf("from an edit: %v", list)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("an edit never reached OnExclusions")
	}
}

// streamed starts c and an HTTPStream of body against the fake HKr, and
// returns the socket and the read http_req.
func streamed(t *testing.T, body io.Reader) (*peer, frame.Header, chan error) {
	c, f := client(t, "")
	run(t, c)
	ws := <-f.ready
	for c.Session() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan error, 1)
	go func() {
		resp, err := c.Session().HTTPStream(context.Background(), http.MethodPut, "/api/runs/r1/archive/evidence/a.tar", http.Header{}, body)
		if err == nil {
			_ = resp.Body.Close()
		}
		done <- err
	}()
	h, _ := f.read(context.Background(), ws)
	if frame.String(h, "t") != "http_req" || h["stream"] != true {
		t.Fatalf("first frame %v", h)
	}
	return ws, h, done
}

type wsFrame struct {
	h    frame.Header
	body []byte
}

// frames reads ws in the background: a read that times out would close it.
func frames(ws *peer) chan wsFrame {
	out := make(chan wsFrame, 64)
	go func() {
		defer close(out)
		for {
			h, body, err := ws.read(context.Background())
			if err != nil {
				return
			}
			out <- wsFrame{h, body}
		}
	}()
	return out
}

func TestAStreamedBodyStopsAtTheWindow(t *testing.T) {
	ws, req, _ := streamed(t, bytes.NewReader(bytes.Repeat([]byte("x"), 6<<20)))
	in := frames(ws)
	got := 0
	for got < Window {
		f := <-in
		got += len(f.body)
	}
	select {
	case f := <-in:
		t.Fatalf("sent past the window: %v", f.h)
	case <-time.After(300 * time.Millisecond):
	}
	if got != Window {
		t.Fatalf("sent %d bytes before stopping, want the window %d", got, Window)
	}

	(&fakeHKr{}).write(context.Background(), ws, frame.Header{"t": "http_window", "id": frame.Int(req, "id"), "bytes": 2 << 20}, nil)
	var last frame.Header
	for last == nil {
		f := <-in
		got += len(f.body)
		if f.h["eof"] == true {
			last = f.h
		}
	}
	if got != 6<<20 || frame.Int(last, "seq") < 1 {
		t.Fatalf("got %d bytes, last %v", got, last)
	}
}

func TestAnAnswerBeforeTheEndCancelsTheUpload(t *testing.T) {
	ws, req, done := streamed(t, bytes.NewReader(bytes.Repeat([]byte("x"), 6<<20)))
	id := frame.Int(req, "id")
	(&fakeHKr{}).write(context.Background(), ws, frame.Header{"t": "http_res", "id": id, "status": 403, "headers": []any{}}, nil)
	(&fakeHKr{}).write(context.Background(), ws, frame.Header{"t": "http_chunk", "id": id, "eof": true}, nil)
	(&fakeHKr{}).write(context.Background(), ws, frame.Header{"t": "http_window", "id": id, "bytes": 8 << 20}, nil)

	in := frames(ws)
	cancelled := false
	for done := false; !done; {
		select {
		case f := <-in:
			switch frame.String(f.h, "t") {
			case "http_cancel":
				cancelled = true
			case "http_body":
				if cancelled {
					t.Fatal("body sent after http_cancel")
				}
			}
		case <-time.After(time.Second):
			done = true
		}
	}
	if !cancelled {
		t.Fatal("no http_cancel after an early answer")
	}
	if err := <-done; err != nil {
		t.Fatalf("the early answer did not reach the caller: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("client went away") }

func TestAnUnreadableBodyCancelsTheCall(t *testing.T) {
	ws, _, done := streamed(t, io.MultiReader(bytes.NewReader([]byte("part")), failingReader{}))
	for {
		h, _, err := ws.read(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if frame.String(h, "t") == "http_cancel" {
			break
		}
	}
	if err := <-done; err == nil {
		t.Fatal("a call whose body failed answered without error")
	}
}

// Handling an exclusions edit may wait on a full send queue; the socket's
// reader must not wait with it, or pings and a revocation go unread.
func TestASlowExclusionsEditDoesNotStopTheReader(t *testing.T) {
	c, f := client(t, "")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	edits := 0
	c.OnExclusions = func([]string) {
		edits++
		if edits > 1 {
			<-release
		}
	}
	run(t, c)
	ws := <-f.ready
	in := frames(ws)
	f.write(context.Background(), ws, frame.Header{"t": "exclusions", "lan_exclusions": []any{"10.0.5.0/24"}}, nil)
	f.write(context.Background(), ws, frame.Header{"t": "ping", "id": 7}, nil)
	deadline := time.After(3 * time.Second)
	for {
		select {
		case fr := <-in:
			if frame.String(fr.h, "t") == "pong" {
				return
			}
		case <-deadline:
			t.Fatal("no pong while an exclusions edit was being handled")
		}
	}
}

// The connector's own frames (boundary, violations, damage control) go out
// ahead of the toolbox's traffic, which they would otherwise queue behind.
func TestTheConnectorsFramesPassTheToolboxsTraffic(t *testing.T) {
	s := newSession(nil, nil, nil)
	for range cap(s.normal) {
		s.normal <- []byte("toolbox")
	}
	if err := s.Send(frame.Header{"t": "boundary"}, nil); err != nil {
		t.Fatal(err)
	}
	b, err := s.next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h, _, _ := frame.Decode(b); frame.String(h, "t") != "boundary" {
		t.Fatalf("sent %q first", b)
	}
}

// Once the writer stops, nothing drains the queues: every sender must be
// released at once.
func TestAStoppedWriterReleasesEverySender(t *testing.T) {
	s := newSession(nil, nil, nil)
	for range cap(s.normal) {
		s.normal <- []byte("toolbox")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = s.write(ctx)
	sent := make(chan error, 1)
	go func() { sent <- s.send(s.normal, frame.Header{"t": "chunk"}, nil) }()
	select {
	case err := <-sent:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("a sender is still waiting on a queue nothing drains")
	}
}

// HKr may run only Window ahead of what a request has read; anything past
// that is a broken peer, and is not kept.
func TestAnInboxPastTheWindowIsRefused(t *testing.T) {
	in := newInbox(func(int) {})
	in.push(make([]byte, Window), false)
	in.push([]byte{1}, false)
	if len(in.chunks) != 0 {
		t.Fatalf("kept %d chunks past the window", len(in.chunks))
	}
	if _, err := in.Read(make([]byte, 8)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read %v", err)
	}
}

// A request cut off before HKr's last chunk ends in an error, so no
// handler takes part of a file for the whole of it.
func TestAnAbortedStreamIsNotAComplete(t *testing.T) {
	s := newSession(nil, nil, nil)
	r := newRequest(s, 1, frame.Header{"stream": true}, nil)
	r.input.push([]byte("part"), false)
	r.abort()
	if _, err := io.ReadAll(r.Input); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read the cut stream with %v", err)
	}
}

// The toolbox's calls queue behind the connector's own frames, never with
// them, or a busy toolbox would delay reports and damage control again.
func TestTheToolboxsCallsGoOnTheOrdinaryQueue(t *testing.T) {
	s := newSession(nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if resp, err := s.HTTPStream(ctx, http.MethodPut, "/api/runs/r1/archive/a", http.Header{}, strings.NewReader("body")); err == nil {
			_ = resp.Body.Close()
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(s.normal) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(s.control) != 0 || len(s.normal) < 2 {
		t.Fatalf("control queue %d, ordinary %d", len(s.control), len(s.normal))
	}
}

// A call still waiting for window when the session ends is failed, so its
// upload does not wait for good.
func TestAWaitingUploadIsReleasedWhenTheSessionEnds(t *testing.T) {
	s := newSession(nil, nil, nil)
	id, call := s.newCall()
	call.mu.Lock()
	call.credit = 0
	call.mu.Unlock()
	took := make(chan bool, 1)
	go func() {
		_, ok := call.take(1)
		took <- ok
	}()
	close(s.done)
	resp, err := s.await(context.Background(), id, call, nil)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("await %v", err)
	}
	select {
	case ok := <-took:
		if ok {
			t.Fatal("got window from a closed session")
		}
	case <-time.After(time.Second):
		t.Fatal("the upload is still waiting for window")
	}
}

// A last report can wait for what is queued to go out before the session
// closes.
func TestDrainedWaitsForTheQueues(t *testing.T) {
	s := newSession(nil, nil, nil)
	_ = s.Send(frame.Header{"t": "violations"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if s.Drained(ctx) {
		t.Fatal("drained with a frame still queued")
	}
	go func() { time.Sleep(30 * time.Millisecond); <-s.control }()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !s.Drained(ctx) {
		t.Fatal("never drained")
	}
}

// Every frame from HKr counts as hearing from it; before any, the client's
// start does, so a connector that starts offline is not judged at once.
func TestLastHeardFollowsHKrsFrames(t *testing.T) {
	c, f := client(t, "")
	start := time.Now()
	run(t, c)
	if heard := c.LastHeard(); heard.Before(start) {
		t.Fatalf("last heard %v, before the start", heard)
	}
	ws := <-f.ready
	time.Sleep(50 * time.Millisecond)
	before := time.Now()
	f.write(context.Background(), ws, frame.Header{"t": "ping", "id": 1}, nil)
	deadline := time.Now().Add(2 * time.Second)
	for c.LastHeard().Before(before) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.LastHeard().Before(before) {
		t.Fatal("a ping did not count as hearing from HKr")
	}
}
