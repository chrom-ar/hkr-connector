// Package listener is what the toolbox talks to on its link to the
// connector (100.127.255.1): an HTTP forwarder for the run's own calls to
// HKr (events, findings, notes, model calls) and a CONNECT proxy for its S3
// archive. Both go up the one socket; HKr decides what each may reach.
package listener

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

// MaxBody is the most a forwarded request may carry: one frame.
const MaxBody = 1<<20 - 16<<10

// Upstream is the live session to HKr; nil while disconnected.
type Upstream interface {
	HTTP(ctx context.Context, method, path string, h http.Header, body []byte) (*http.Response, error)
	DialTCP(ctx context.Context, runID, host string, port int) (io.ReadWriteCloser, error)
}

var forwarded = []string{"Authorization", "Content-Type", "Accept", "Content-Encoding"}

// HTTP forwards the run's routes; anything else is 404, and while HKr is
// unreachable every call is 503 so the run's spool retries.
func HTTP(up func() Upstream) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/runs/") {
			http.NotFound(w, r)
			return
		}
		u := up()
		if u == nil {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "HKr is unreachable; retry", http.StatusServiceUnavailable)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(body) > MaxBody {
			http.Error(w, "request too large to forward", http.StatusRequestEntityTooLarge)
			return
		}
		h := http.Header{}
		for _, k := range forwarded {
			if v := r.Header.Get(k); v != "" {
				h.Set(k, v)
			}
		}
		path := r.URL.Path
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		resp, err := u.HTTP(r.Context(), r.Method, path, h, body)
		if err != nil {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "HKr is unreachable; retry", http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()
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
			if err != nil {
				return
			}
		}
	})
}

// Connect serves CONNECT on l until it closes. HKr allows only the run's
// S3 bucket on 443; anything it refuses is 403 here.
func Connect(l net.Listener, up func() Upstream, runID func() string) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go serveConnect(c, up, runID)
	}
}

func serveConnect(c net.Conn, up func() Upstream, runID func() string) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		reply(c, "405 Method Not Allowed")
		return
	}
	host, portStr, err := net.SplitHostPort(req.Host)
	port, _ := strconv.Atoi(portStr)
	if err != nil || port == 0 {
		reply(c, "400 Bad Request")
		return
	}
	u := up()
	if u == nil {
		reply(c, "503 Service Unavailable")
		return
	}
	remote, err := u.DialTCP(context.Background(), runID(), host, port)
	if err != nil {
		if errors.Is(err, tunnel.ErrRefused) {
			reply(c, "403 Forbidden")
		} else {
			reply(c, "502 Bad Gateway")
		}
		slog.Warn("CONNECT refused", "host", host, "port", port, "error", err)
		return
	}
	defer remote.Close()
	_ = c.SetReadDeadline(time.Time{})
	reply(c, "200 Connection Established")

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, remote); done <- struct{}{} }()
	<-done
}

func reply(c net.Conn, status string) {
	_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\n\r\n")
}
