// Package tunnel is the connector's one connection to HKr: a WebSocket on
// 443 that it dials out and keeps, authenticated by the Ed25519 handshake in
// package identity, carrying HKr's requests in and the run's traffic out.
package tunnel

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
)

var (
	// ErrRevoked: HKr revoked this connector (close 4003). Exit for good.
	ErrRevoked = errors.New("connector revoked in HKr")
	// ErrSuperseded: a newer connector for the network took over (4009).
	ErrSuperseded = errors.New("another connector took over this network")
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
	Key     ed25519.PrivateKey
	Handler Handler
	Version string
	// HTTPClient dials the socket; its transport honours HTTPS_PROXY.
	HTTPClient *http.Client
	// OnReady runs each time a session is up, e.g. to report the boundary.
	OnReady func(*Session)

	mu      sync.Mutex
	session *Session
}

// Session is the live one, or nil while disconnected.
func (c *Client) Session() *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// Run connects and reconnects until ctx ends or HKr ends the connector.
func (c *Client) Run(ctx context.Context) error {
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
	ws, _, err := websocket.Dial(dialCtx, c.State.SocketURL, &websocket.DialOptions{HTTPClient: c.HTTPClient})
	if err != nil {
		return false, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(frame.MaxFrame + 4)

	if err := c.handshake(ctx, ws); err != nil {
		return false, closeError(err)
	}

	s := newSession(ws, c.Handler)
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
	go func() { writeErr <- s.writer(sctx) }()

	for {
		rctx, rcancel := context.WithTimeout(sctx, silence)
		_, b, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			select {
			case werr := <-writeErr:
				if werr != nil && !errors.Is(werr, context.Canceled) {
					return true, werr
				}
			default:
			}
			return true, closeError(err)
		}
		h, body, err := frame.Decode(b)
		if err != nil {
			return true, err
		}
		s.dispatch(sctx, h, body)
	}
}

func (c *Client) handshake(ctx context.Context, ws *websocket.Conn) error {
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	clientNonce := identity.Nonce()
	if err := write(hctx, ws, frame.Header{
		"t": "hello", "connector_id": c.State.ConnectorID, "client_nonce": clientNonce, "version": c.Version,
	}); err != nil {
		return err
	}
	h, err := read(hctx, ws)
	if err != nil {
		return err
	}
	serverNonce := frame.String(h, "server_nonce")
	if frame.String(h, "t") != "challenge" {
		return fmt.Errorf("handshake: expected a challenge, got %q", frame.String(h, "t"))
	}
	if err := identity.VerifyServer(c.State.ServerPublicKey, c.State.ConnectorID, clientNonce, serverNonce, frame.String(h, "server_sig")); err != nil {
		return err
	}
	if err := write(hctx, ws, frame.Header{
		"t": "auth", "client_sig": identity.SignClient(c.Key, c.State.ConnectorID, clientNonce, serverNonce),
	}); err != nil {
		return err
	}
	h, err = read(hctx, ws)
	if err != nil {
		return err
	}
	if frame.String(h, "t") != "ready" {
		return fmt.Errorf("handshake: expected ready, got %q", frame.String(h, "t"))
	}
	return nil
}

func write(ctx context.Context, ws *websocket.Conn, h frame.Header) error {
	b, err := frame.Encode(h, nil)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageBinary, b)
}

func read(ctx context.Context, ws *websocket.Conn) (frame.Header, error) {
	_, b, err := ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	h, _, err := frame.Decode(b)
	return h, err
}

func closeError(err error) error {
	switch websocket.CloseStatus(err) {
	case 4003:
		return ErrRevoked
	case 4009:
		return ErrSuperseded
	}
	return err
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
