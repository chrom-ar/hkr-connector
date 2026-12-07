// Package tunnel is the connector's one connection to HKr: a WebSocket on
// 443 that it dials out and keeps, authenticated by the handshake in
// package identity and sealed frame by frame after it (package seal),
// carrying HKr's requests in and the run's traffic out.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/seal"
)

// HKr ends a connector with a sealed `end` frame, never a bare close code:
// a close code carries no seal, so anyone between could send one.
var (
	// ErrRevoked is HKr revoking this connector: exit for good.
	ErrRevoked = errors.New("connector revoked in HKr")
	// ErrSuperseded is a newer connector for the network taking over.
	ErrSuperseded = errors.New("another connector took over this network")
)

// Close codes the connector sends.
const (
	closeBadFrame websocket.StatusCode = 4002
	closeBadMAC   websocket.StatusCode = 4010
)

// silence is how long a socket may stay quiet before it counts as dead;
// HKr pings every 15 s.
const silence = 45 * time.Second

// Handler answers HKr's requests.
type Handler interface {
	Handle(ctx context.Context, r *Request)
}

// Client keeps a Session up, reconnecting with backoff.
type Client struct {
	State   identity.State
	Key     identity.Key
	Handler Handler
	Version string
	// HTTPClient dials the socket; its transport honours HTTPS_PROXY.
	HTTPClient *http.Client
	// OnReady runs each time a session is up, e.g. to report the boundary.
	OnReady func(*Session)
	// OnExclusions gets the network's exclusions from HKr: on every connect,
	// before OnReady, and whenever they are edited.
	OnExclusions func(lanExclusions []string)

	mu      sync.Mutex
	session *Session
	heard   atomic.Int64 // when HKr was last heard from, in Unix nanoseconds
}

// LastHeard is when HKr was last heard from: its last frame, or the
// client's start before any; now, before Run.
func (c *Client) LastHeard() time.Time {
	if n := c.heard.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Now()
}

func (c *Client) hear() { c.heard.Store(time.Now().UnixNano()) }

// Session is the live one, or nil while disconnected.
func (c *Client) Session() *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// Run connects and reconnects until ctx ends or HKr ends the connector.
func (c *Client) Run(ctx context.Context) error {
	c.hear()
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))
	attempt := 0
	for {
		up, err := c.once(ctx)
		switch {
		case errors.Is(err, ErrRevoked), errors.Is(err, ErrSuperseded):
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		}
		if up {
			attempt = 0
		}
		wait := Backoff(attempt, r)
		attempt++
		slog.Warn("disconnected from HKr; retrying", "error", err, "in", wait.Round(time.Second))
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Backoff is 1 s doubling to 60 s, each ±20%.
func Backoff(attempt int, r *rand.Rand) time.Duration {
	base := 60 * time.Second
	if attempt < 6 {
		base = min(time.Second<<attempt, base)
	}
	jitter := 0.8 + 0.4*r.Float64()
	return time.Duration(float64(base) * jitter)
}

// once runs one connection; up reports whether it got past the handshake.
func (c *Client) once(ctx context.Context) (up bool, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(dialCtx, c.State.SocketURL, &websocket.DialOptions{HTTPClient: c.HTTPClient})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(frame.MaxFrame + 4 + seal.TagSize)

	keys, err := c.handshake(ctx, ws)
	if err != nil {
		return false, err
	}
	inbound := seal.NewStream(keys.ServerToClient)
	ready, err := expectReady(ctx, ws, inbound)
	if err != nil {
		return false, err
	}
	c.hear()
	c.exclusions(ready)

	s := newSession(ws, c.Handler, seal.NewStream(keys.ClientToServer))
	s.onExclusions = c.exclusions
	go s.applyEdits()
	c.mu.Lock()
	c.session = s
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.session = nil
		c.mu.Unlock()
		s.close()
	}()
	slog.Info("connected to HKr", "connector", c.State.ConnectorID)
	if c.OnReady != nil {
		go c.OnReady(s)
	}

	sctx, stop := context.WithCancel(ctx)
	defer stop()
	writeErr := make(chan error, 1)
	go func() {
		err := s.write(sctx)
		// Wake the reader too: the session is over.
		_ = ws.CloseNow()
		writeErr <- err
	}()

	for {
		rctx, rcancel := context.WithTimeout(sctx, silence)
		_, msg, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			select {
			case werr := <-writeErr:
				if werr != nil && !errors.Is(werr, context.Canceled) {
					return true, werr
				}
			default:
			}
			return true, err
		}
		h, body, err := open(inbound, msg)
		if err != nil {
			return true, refuse(ws, err)
		}
		c.hear()
		if frame.String(h, "t") == "end" {
			return true, endError(h)
		}
		s.dispatch(sctx, h, body)
	}
}

// handshake proves both identities and agrees on the session keys; the
// sealed `ready` that follows is checked by expectReady.
func (c *Client) handshake(ctx context.Context, ws *websocket.Conn) (identity.SessionKeys, error) {
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	eph, err := identity.NewEphemeral()
	if err != nil {
		return identity.SessionKeys{}, err
	}
	t := identity.Transcript{
		ConnectorID:     c.State.ConnectorID,
		ClientNonce:     identity.Nonce(),
		ClientEph:       eph.Public(),
		ClientPublicKey: c.Key.Public().String(), ServerPublicKey: c.State.ServerPublicKey.String(),
	}
	if err := writePlain(hctx, ws, frame.Header{
		"t": "hello", "connector_id": t.ConnectorID, "client_nonce": t.ClientNonce,
		"client_eph": t.ClientEph, "version": c.Version, "proto": identity.Protocol,
	}); err != nil {
		return identity.SessionKeys{}, err
	}
	h, err := readPlain(hctx, ws)
	if err != nil {
		return identity.SessionKeys{}, err
	}
	if frame.String(h, "t") != "challenge" {
		return identity.SessionKeys{}, fmt.Errorf("handshake: expected a challenge, got %q", frame.String(h, "t"))
	}
	t.ServerNonce = frame.String(h, "server_nonce")
	t.ServerEph = frame.String(h, "server_eph")
	if !c.State.ServerPublicKey.Verify(t.Message("server"), frame.String(h, "server_sig")) {
		return identity.SessionKeys{}, errors.New("HKr's signature does not match the pinned key; refusing to connect")
	}
	secret, err := eph.Secret(t.ServerEph)
	if err != nil {
		return identity.SessionKeys{}, err
	}
	keys, err := t.Keys(secret)
	if err != nil {
		return identity.SessionKeys{}, err
	}
	sig, err := c.Key.Sign(t.Message("client"))
	if err != nil {
		return identity.SessionKeys{}, err
	}
	return keys, writePlain(hctx, ws, frame.Header{"t": "auth", "client_sig": sig})
}

func expectReady(ctx context.Context, ws *websocket.Conn, inbound *seal.Stream) (frame.Header, error) {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, msg, err := ws.Read(rctx)
	if err != nil {
		return nil, err
	}
	h, _, err := open(inbound, msg)
	if err != nil {
		return nil, refuse(ws, err)
	}
	switch frame.String(h, "t") {
	case "ready":
	case "end":
		return nil, endError(h)
	default:
		return nil, fmt.Errorf("handshake: expected ready, got %q", frame.String(h, "t"))
	}
	return h, nil
}

// exclusions passes on the `lan_exclusions` a `ready` or `exclusions` frame
// carries.
func (c *Client) exclusions(h frame.Header) {
	list, ok := frame.Strings(h, "lan_exclusions")
	if !ok {
		slog.Warn("HKr sent exclusions that are not a list of strings; keeping the ones in force")
		return
	}
	if c.OnExclusions != nil {
		c.OnExclusions(list)
	}
}

// open checks a message's tag, then decodes the frame inside.
func open(inbound *seal.Stream, msg []byte) (frame.Header, []byte, error) {
	b, err := inbound.Open(msg)
	if err != nil {
		return nil, nil, err
	}
	return frame.Decode(b)
}

// refuse closes the socket with the code that names what was wrong.
func refuse(ws *websocket.Conn, err error) error {
	code := closeBadFrame
	if errors.Is(err, seal.ErrBadMAC) {
		code = closeBadMAC
	}
	_ = ws.Close(code, err.Error())
	return err
}

func writePlain(ctx context.Context, ws *websocket.Conn, h frame.Header) error {
	b, err := frame.Encode(h, nil)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageBinary, b)
}

func readPlain(ctx context.Context, ws *websocket.Conn) (frame.Header, error) {
	_, b, err := ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	h, _, err := frame.Decode(b)
	return h, err
}

// endError is what a sealed `end` means; an unknown reason is a disconnect.
func endError(h frame.Header) error {
	switch reason := frame.String(h, "reason"); reason {
	case "revoked":
		return ErrRevoked
	case "superseded":
		return ErrSuperseded
	default:
		return fmt.Errorf("HKr ended the session: %q", reason)
	}
}
