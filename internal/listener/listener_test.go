package listener

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

type fakeUp struct {
	gotPath   string
	gotHeader http.Header
	gotBody   string
	streamed  bool
}

func (f *fakeUp) HTTP(_ context.Context, method, path string, h http.Header, body []byte) (*http.Response, error) {
	f.gotPath, f.gotHeader, f.gotBody = path, h, string(body)
	return accepted(), nil
}

func (f *fakeUp) HTTPStream(_ context.Context, method, path string, h http.Header, body io.Reader) (*http.Response, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	f.gotPath, f.gotHeader, f.gotBody, f.streamed = path, h, string(raw), true
	return accepted(), nil
}

func accepted() *http.Response {
	return &http.Response{
		StatusCode: http.StatusAccepted,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"accepted":0}`)),
	}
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

func TestAModelCallKeepsItsHeaders(t *testing.T) {
	up := &fakeUp{}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/runs/r1/model/v1/messages", strings.NewReader("{}"))
	want := http.Header{
		"X-Api-Key":         {"tok"},
		"Anthropic-Version": {"2023-06-01"},
		"Anthropic-Beta":    {"one", "two"},
	}
	req.Header = want.Clone()
	req.Header.Set("Cookie", "left behind")
	serve(HTTP(func() Upstream { return up }), req)
	if !reflect.DeepEqual(up.gotHeader, want) {
		t.Fatalf("forwarded %v, want %v", up.gotHeader, want)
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

func TestListenerReturns503WhileDownPastTheHold(t *testing.T) {
	rec := httptest.NewRecorder()
	h := HTTP(func() Upstream { return nil }).(handler)
	h.hold = 100 * time.Millisecond
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", nil))
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func put(body io.Reader, size int64) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/runs/r1/archive/evidence/a.tar", body)
	req.ContentLength = size
	return req
}

func TestASmallBodyGoesInline(t *testing.T) {
	up := &fakeUp{}
	body := strings.Repeat("x", InlineBody)
	rec := serve(HTTP(func() Upstream { return up }), put(strings.NewReader(body), int64(len(body))))
	if rec.Code != http.StatusAccepted || up.streamed || up.gotBody != body {
		t.Fatalf("got %d, streamed %v, %d bytes", rec.Code, up.streamed, len(up.gotBody))
	}
}

func TestABigOrChunkedBodyStreams(t *testing.T) {
	for name, size := range map[string]int64{"big": InlineBody + 1, "chunked": -1} {
		up := &fakeUp{}
		body := strings.Repeat("x", InlineBody+1)
		rec := serve(HTTP(func() Upstream { return up }), put(strings.NewReader(body), size))
		if rec.Code != http.StatusAccepted || !up.streamed || up.gotBody != body {
			t.Fatalf("%s: got %d, streamed %v, %d bytes", name, rec.Code, up.streamed, len(up.gotBody))
		}
	}
}

func TestABodyOverTheCapIs413(t *testing.T) {
	const capBytes = 1 << 20
	h := handler{up: func() Upstream { return &fakeUp{} }, maxStream: capBytes, slots: make(chan struct{}, 1), bodyIdle: time.Minute}
	if rec := serve(h, put(strings.NewReader(""), capBytes+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared over the cap: %d", rec.Code)
	}
	over := strings.NewReader(strings.Repeat("x", capBytes+1))
	if rec := serve(h, put(over, -1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked over the cap: %d", rec.Code)
	}
}

func TestTheDefaultCapIsTwoGiB(t *testing.T) {
	if MaxStreamBody != 2<<30 {
		t.Fatalf("MaxStreamBody %d", MaxStreamBody)
	}
}

// blockingUp holds every call until released.
type blockingUp struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingUp) HTTP(ctx context.Context, _, _ string, _ http.Header, _ []byte) (*http.Response, error) {
	b.entered <- struct{}{}
	<-b.release
	return accepted(), nil
}

func (b *blockingUp) HTTPStream(ctx context.Context, m, p string, h http.Header, body io.Reader) (*http.Response, error) {
	if _, err := io.ReadAll(body); err != nil {
		return nil, err
	}
	return b.HTTP(ctx, m, p, h, nil)
}

// The toolbox may hold only so many calls open at once: past that it is
// told to retry, and the root daemon's memory stays bounded.
func TestCallsPastTheLimitAreToldToRetry(t *testing.T) {
	up := &blockingUp{entered: make(chan struct{}, MaxCalls), release: make(chan struct{})}
	h := HTTP(func() Upstream { return up })
	done := make(chan struct{}, MaxCalls)
	for range MaxCalls {
		go func() {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", strings.NewReader("{}")))
			done <- struct{}{}
		}()
	}
	for range MaxCalls {
		<-up.entered
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", strings.NewReader("{}")))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("call %d got %d", MaxCalls+1, rec.Code)
	}
	close(up.release)
	for range MaxCalls {
		<-done
	}
}

// A body that stops arriving is given up on, so a stalled call does not
// hold its buffers for good.
func TestAStalledBodyIsGivenUpOn(t *testing.T) {
	up := &fakeUp{}
	h := handler{up: func() Upstream { return up }, maxStream: MaxStreamBody, slots: make(chan struct{}, 1), bodyIdle: 200 * time.Millisecond}
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "POST /api/runs/r1/archive/a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	reply, _ := io.ReadAll(conn)
	if !strings.Contains(string(reply), "503") && !strings.Contains(string(reply), "400") {
		t.Fatalf("a stalled body got %q", reply)
	}
}

// cutUp answers with part of a body, then breaks.
type cutUp struct{ fakeUp }

func (cutUp) HTTP(context.Context, string, string, http.Header, []byte) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(io.MultiReader(
		strings.NewReader("part of it"), iotest.ErrReader(errors.New("session closed"))))}, nil
}

// An answer cut off on the way from HKr reaches the toolbox broken, never
// as a whole one.
func TestACutAnswerReachesTheToolboxBroken(t *testing.T) {
	srv := httptest.NewServer(HTTP(func() Upstream { return &cutUp{} }))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/runs/r1/events", strings.NewReader("{}"))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("a cut answer read as complete")
	}
}

// A call made while HKr is briefly unreachable waits for the session to
// come back, rather than failing the agent's turn; past the hold it is
// told to retry.
func TestACallWaitsOutAShortOutage(t *testing.T) {
	up := &fakeUp{}
	var connected atomic.Bool
	h := handler{up: func() Upstream {
		if connected.Load() {
			return up
		}
		return nil
	}, maxStream: MaxStreamBody, slots: make(chan struct{}, 1), bodyIdle: time.Minute, hold: 2 * time.Second}
	time.AfterFunc(300*time.Millisecond, func() { connected.Store(true) })
	rec := serve(h, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/model/v1/messages", strings.NewReader("{}")))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("a call during a short outage got %d", rec.Code)
	}

	connected.Store(false)
	h.hold = 200 * time.Millisecond
	rec = serve(h, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/events", strings.NewReader("{}")))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("past the hold: %d", rec.Code)
	}
}

// droppedUp is a session that ends before answering.
type droppedUp struct{ fakeUp }

func (*droppedUp) HTTP(context.Context, string, string, http.Header, []byte) (*http.Response, error) {
	return nil, tunnel.ErrClosed
}

// A call whose session dropped before any answer is sent again on the next
// session, within the hold: its body is held whole, so nothing is lost.
func TestACallCutByADropIsSentAgain(t *testing.T) {
	again := &fakeUp{}
	var calls atomic.Int32
	h := handler{up: func() Upstream {
		if calls.Add(1) == 1 {
			return &droppedUp{}
		}
		return again
	}, maxStream: MaxStreamBody, slots: make(chan struct{}, 1), bodyIdle: time.Minute, hold: 2 * time.Second}
	rec := serve(h, httptest.NewRequestWithContext(context.Background(), "POST", "/api/runs/r1/model/v1/messages", strings.NewReader(`{"m":1}`)))
	if rec.Code != http.StatusAccepted || again.gotBody != `{"m":1}` {
		t.Fatalf("got %d, resent %q", rec.Code, again.gotBody)
	}
}
