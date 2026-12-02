package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/chrom-ar/hkr-connector/internal/frame"
)

// ErrRefused: HKr would not open that destination.
var ErrRefused = errors.New("tunnel: HKr refused the destination")

// maxBuffered is how much of a forwarded answer may wait unread; past it
// the call fails rather than hold memory or the socket.
const maxBuffered = 16 << 20

// httpCall is one request the connector forwards for the run inside
// (`http_req`), answered by an `http_res` head and `http_chunk` frames. Its
// body is buffered, never written from the socket's reader, so a slow
// reader cannot stall the heartbeat.
type httpCall struct {
	head chan *http.Response
	body *buffer
	once sync.Once
}

func (c *httpCall) receive(h frame.Header, body []byte) {
	switch frame.String(h, "t") {
	case "http_res":
		header := http.Header{}
		if pairs, ok := h["headers"].([]any); ok {
			for _, p := range pairs {
				if kv, ok := p.([]any); ok && len(kv) == 2 {
					k, _ := kv[0].(string)
					v, _ := kv[1].(string)
					header.Add(k, v)
				}
			}
		}
		resp := &http.Response{
			StatusCode: int(frame.Int(h, "status")), Header: header, Body: c.body,
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		}
		c.once.Do(func() { c.head <- resp })
	case "http_chunk":
		c.body.push(body, h["eof"] == true)
	}
}

func (c *httpCall) fail(err error) {
	c.once.Do(func() { close(c.head) })
	c.body.fail(err)
}

// buffer is an io.ReadCloser fed without blocking, up to maxBuffered.
type buffer struct {
	mu     sync.Mutex
	cond   *sync.Cond
	chunks [][]byte
	size   int
	eof    bool
	err    error
}

func newBuffer() *buffer {
	b := &buffer{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *buffer) push(p []byte, eof bool) {
	b.mu.Lock()
	if b.err == nil {
		if b.size+len(p) > maxBuffered {
			b.err = errors.New("forwarded answer too large to hold unread")
			b.chunks, b.size = nil, 0
		} else if len(p) > 0 {
			b.chunks = append(b.chunks, p)
			b.size += len(p)
		}
		b.eof = b.eof || eof
	}
	b.mu.Unlock()
	b.cond.Broadcast()
}

func (b *buffer) fail(err error) {
	b.mu.Lock()
	if b.err == nil && !b.eof {
		b.err = err
	}
	b.mu.Unlock()
	b.cond.Broadcast()
}

func (b *buffer) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.chunks) == 0 && !b.eof && b.err == nil {
		b.cond.Wait()
	}
	if len(b.chunks) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		return 0, io.EOF
	}
	n := copy(p, b.chunks[0])
	b.size -= n
	if n == len(b.chunks[0]) {
		b.chunks = b.chunks[1:]
	} else {
		b.chunks[0] = b.chunks[0][n:]
	}
	return n, nil
}

func (b *buffer) Close() error {
	b.fail(io.ErrClosedPipe)
	return nil
}

// HTTP forwards one request up the socket and returns HKr's answer, its
// body streaming as it arrives.
func (s *Session) HTTP(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error) {
	id := s.ownID()
	call := &httpCall{head: make(chan *http.Response, 1), body: newBuffer()}
	s.mu.Lock()
	s.https[id] = call
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		call.fail(ctx.Err())
	}()
	cleanup := func() {
		s.mu.Lock()
		delete(s.https, id)
		s.mu.Unlock()
	}

	var headers [][]string
	for k, vs := range header {
		for _, v := range vs {
			headers = append(headers, []string{k, v})
		}
	}
	err := s.Send(frame.Header{"t": "http_req", "id": id, "method": method, "path": path, "headers": headers}, body)
	if err != nil {
		cleanup()
		return nil, err
	}

	select {
	case resp, ok := <-call.head:
		if !ok {
			cleanup()
			return nil, errClosed
		}
		resp.Body = &cleanupBody{ReadCloser: resp.Body, cleanup: cleanup}
		return resp, nil
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	case <-s.done:
		cleanup()
		return nil, errClosed
	}
}

type cleanupBody struct {
	io.ReadCloser
	cleanup func()
	once    sync.Once
}

func (b *cleanupBody) Close() error {
	b.once.Do(b.cleanup)
	return b.ReadCloser.Close()
}

// tcpConn is one CONNECT spliced through HKr (`tcp_open`): the run's S3.
type tcpConn struct {
	s      *Session
	sid    int64
	opened chan error
	in     *inbox
	mu     sync.Mutex
	cond   *sync.Cond
	credit int
	closed bool
}

func (t *tcpConn) receive(h frame.Header, body []byte) {
	switch frame.String(h, "t") {
	case "tcp_open":
		select { // a repeated tcp_open must not block the socket's reader
		case t.opened <- nil:
		default:
		}
	case "tcp_data":
		t.in.push(body, false)
	case "tcp_window":
		t.mu.Lock()
		t.credit += int(frame.Int(h, "bytes"))
		t.mu.Unlock()
		t.cond.Broadcast()
	case "tcp_close":
		reason := frame.String(h, "reason")
		select {
		case t.opened <- fmt.Errorf("%w: %s", ErrRefused, reason):
		default:
		}
		t.remoteClose()
	}
}

func (t *tcpConn) remoteClose() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.cond.Broadcast()
	t.in.push(nil, true)
}

// DialTCP opens host:port through HKr for runID; HKr decides whether it may.
func (s *Session) DialTCP(ctx context.Context, runID, host string, port int) (io.ReadWriteCloser, error) {
	sid := s.ownID()
	t := &tcpConn{s: s, sid: sid, opened: make(chan error, 1), credit: Window}
	t.cond = sync.NewCond(&t.mu)
	t.in = newInbox(func(n int) {
		_ = s.Send(frame.Header{"t": "tcp_window", "sid": sid, "bytes": n}, nil)
	})
	s.mu.Lock()
	s.tcps[sid] = t
	s.mu.Unlock()

	if err := s.Send(frame.Header{"t": "tcp_open", "sid": sid, "host": host, "port": port, "run_id": runID}, nil); err != nil {
		t.forget()
		return nil, err
	}
	select {
	case err := <-t.opened:
		if err != nil {
			t.forget()
			return nil, err
		}
		return t, nil
	case <-ctx.Done():
		_ = t.Close()
		return nil, ctx.Err()
	case <-s.done:
		t.forget()
		return nil, errClosed
	}
}

func (t *tcpConn) Read(p []byte) (int, error) { return t.in.Read(p) }

func (t *tcpConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		t.mu.Lock()
		for t.credit <= 0 && !t.closed {
			t.cond.Wait()
		}
		if t.closed {
			t.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		n := min(len(p), t.credit, MaxChunk)
		t.credit -= n
		t.mu.Unlock()
		if err := t.s.Send(frame.Header{"t": "tcp_data", "sid": t.sid}, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (t *tcpConn) Close() error {
	t.mu.Lock()
	already := t.closed
	t.closed = true
	t.mu.Unlock()
	t.cond.Broadcast()
	if !already {
		_ = t.s.Send(frame.Header{"t": "tcp_close", "sid": t.sid}, nil)
	}
	t.forget()
	return nil
}

func (t *tcpConn) forget() {
	t.s.mu.Lock()
	delete(t.s.tcps, t.sid)
	t.s.mu.Unlock()
}
