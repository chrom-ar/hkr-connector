// Package listener is what the toolbox talks to on its link to the
// connector (100.127.255.1:8787): an HTTP forwarder for the run's own calls
// to HKr (events, findings, notes, model calls, its archive). Every call
// goes up the one socket; HKr decides what each may reach.
package listener

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// InlineBody is the largest request body sent inside its http_req;
	// anything larger, or chunked, streams.
	InlineBody = 256 << 10
	// MaxStreamBody is the most a streamed request may carry.
	MaxStreamBody = 2 << 30
	// MaxCalls is how many calls the toolbox may have open at once.
	MaxCalls = 64
	// bodyIdle is how long a request body may stall.
	bodyIdle = time.Minute
	// outageHold is how long a call waits for HKr to be reachable again
	// before it is told to retry: an agent ends its turn on a refused model
	// call, so a short outage should not reach it.
	outageHold = 5 * time.Minute
)

// Upstream is the live session to HKr; nil while disconnected.
type Upstream interface {
	HTTP(ctx context.Context, method, path string, h http.Header, body []byte) (*http.Response, error)
	HTTPStream(ctx context.Context, method, path string, h http.Header, body io.Reader) (*http.Response, error)
}

// forwarded are the headers HKr takes. Anthropic's clients authenticate with
// X-Api-Key alone.
var forwarded = []string{
	"Authorization", "X-Api-Key", "Anthropic-Version", "Anthropic-Beta",
	"Content-Type", "Accept", "Content-Encoding",
}

var errTooLarge = errors.New("request body too large to forward")

// HTTP forwards the run's routes; anything else is 404, and while HKr is
// unreachable every call is 503 so the run's spool retries.
func HTTP(up func() Upstream) http.Handler {
	return handler{up: up, maxStream: MaxStreamBody, slots: make(chan struct{}, MaxCalls), bodyIdle: bodyIdle, hold: outageHold}
}

type handler struct {
	up        func() Upstream
	maxStream int64
	slots     chan struct{}
	bodyIdle  time.Duration
	hold      time.Duration
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/runs/") {
		http.NotFound(w, r)
		return
	}
	if r.ContentLength > h.maxStream {
		http.Error(w, errTooLarge.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		retry(w, "too many calls at once; retry")
		return
	}
	r.Body = &idleLimited{ReadCloser: r.Body, rc: http.NewResponseController(w), idle: h.bodyIdle}
	u := h.await(r.Context())
	if u == nil {
		unreachable(w)
		return
	}
	resp, err := h.forward(r, u)
	switch {
	case errors.Is(err, errTooLarge):
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		unreachable(w)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	relay(w, resp)
}

// forward sends a body of up to InlineBody inside its http_req, and streams
// a larger or chunked one, up to maxStream.
func (h handler) forward(r *http.Request, u Upstream) (*http.Response, error) {
	header := http.Header{}
	for _, k := range forwarded {
		if vs := r.Header.Values(k); len(vs) > 0 {
			header[k] = vs
		}
	}
	path := r.URL.Path
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	if r.ContentLength >= 0 && r.ContentLength <= InlineBody {
		body, err := io.ReadAll(io.LimitReader(r.Body, InlineBody))
		if err != nil {
			return nil, err
		}
		return u.HTTP(r.Context(), r.Method, path, header, body)
	}
	return u.HTTPStream(r.Context(), r.Method, path, header, &capped{r: r.Body, left: h.maxStream})
}

// capped reads at most left bytes, and fails with errTooLarge past them.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}

func relay(w http.ResponseWriter, resp *http.Response) {
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush() // model answers stream as events
			}
		}
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			// The toolbox must see a broken answer, not a short one.
			panic(http.ErrAbortHandler)
		}
	}
}

// await is the live session, waiting up to the hold for one; nil if HKr
// stayed unreachable or the caller left.
func (h handler) await(ctx context.Context) Upstream {
	deadline := time.Now().Add(h.hold)
	for {
		if u := h.up(); u != nil {
			return u
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// idleLimited fails a body read that waits longer than idle for data.
type idleLimited struct {
	io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
}

func (b *idleLimited) Read(p []byte) (int, error) {
	_ = b.rc.SetReadDeadline(time.Now().Add(b.idle))
	return b.ReadCloser.Read(p)
}

func unreachable(w http.ResponseWriter) { retry(w, "HKr is unreachable; retry") }

func retry(w http.ResponseWriter, why string) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, why, http.StatusServiceUnavailable)
}
