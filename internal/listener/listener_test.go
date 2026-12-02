package listener

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

type fakeUp struct {
	gotPath   string
	gotHeader http.Header
	gotBody   string
	dialed    string
	refuse    bool
}

func (f *fakeUp) HTTP(_ context.Context, method, path string, h http.Header, body []byte) (*http.Response, error) {
	f.gotPath, f.gotHeader, f.gotBody = path, h, string(body)
	return &http.Response{
		StatusCode: http.StatusAccepted,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"accepted":0}`)),
	}, nil
}

func (f *fakeUp) DialTCP(_ context.Context, runID, host string, port int) (io.ReadWriteCloser, error) {
	f.dialed = runID + "|" + host
	if f.refuse {
		return nil, tunnel.ErrRefused
	}
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(b, b) }() // echo
	return a, nil
}

func TestForwardsIngestPath(t *testing.T) {
	up := &fakeUp{}
	h := HTTP(func() Upstream { return up })
	req := httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", strings.NewReader(`{"events":[]}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 202 || rec.Body.String() != `{"accepted":0}` {
		t.Fatalf("got %d %q", rec.Code, rec.Body)
	}
	if up.gotPath != "/api/runs/r1/events" || up.gotHeader.Get("Authorization") != "Bearer tok" || up.gotBody != `{"events":[]}` {
		t.Fatalf("forwarded %q %v %q", up.gotPath, up.gotHeader, up.gotBody)
	}
}

func TestRefusesOtherPaths(t *testing.T) {
	up := &fakeUp{}
	rec := httptest.NewRecorder()
	HTTP(func() Upstream { return up }).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "GET", "/api/v1/me", nil))
	if rec.Code != 404 || up.gotPath != "" {
		t.Fatalf("got %d, forwarded %q", rec.Code, up.gotPath)
	}
}

func TestListenerReturns503WhileDown(t *testing.T) {
	rec := httptest.NewRecorder()
	HTTP(func() Upstream { return nil }).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", nil))
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
}

func TestRefusesATooLargeBody(t *testing.T) {
	rec := httptest.NewRecorder()
	body := strings.NewReader(strings.Repeat("x", MaxBody+1))
	HTTP(func() Upstream { return &fakeUp{} }).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", body))
	if rec.Code != 413 {
		t.Fatalf("got %d", rec.Code)
	}
}

func connect(t *testing.T, up Upstream, line string) (*bufio.Reader, net.Conn) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() { _ = Connect(l, func() Upstream { return up }, func() string { return "run1" }) }()
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_, _ = io.WriteString(c, line)
	return bufio.NewReader(c), c
}

func TestConnectSplicesBytes(t *testing.T) {
	up := &fakeUp{}
	r, c := connect(t, up, "CONNECT bucket.s3.us-east-1.amazonaws.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")

	status, _ := r.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	for line, _ := r.ReadString('\n'); line != "\r\n"; line, _ = r.ReadString('\n') {
	}
	_, _ = io.WriteString(c, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	if up.dialed != "run1|bucket.s3.us-east-1.amazonaws.com" {
		t.Fatalf("dialed %q", up.dialed)
	}
}

func TestConnectRefusedIs403(t *testing.T) {
	r, _ := connect(t, &fakeUp{refuse: true}, "CONNECT evil.example:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	status, _ := r.ReadString('\n')
	if !strings.Contains(status, "403") {
		t.Fatalf("status %q", status)
	}
}

func TestOnlyConnectIsProxied(t *testing.T) {
	r, _ := connect(t, &fakeUp{}, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	status, _ := r.ReadString('\n')
	if !strings.Contains(status, "405") {
		t.Fatalf("status %q", status)
	}
}

var _ = errors.New
