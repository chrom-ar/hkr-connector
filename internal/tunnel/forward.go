package tunnel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/chrom-ar/hkr-connector/internal/frame"
)

// maxBuffered is how much of a forwarded answer may wait unread; past it
// the call fails rather than hold memory or the socket.
const maxBuffered = 16 << 20

// httpCall is one request the connector forwards for the run inside
// (`http_req`), answered by an `http_res` head and `http_chunk` frames. Its
// body is buffered, never written from the socket's reader, so a slow
// reader cannot stall the heartbeat. A streamed request's own body goes up
// in `http_body` frames, within the window HKr grants.
type httpCall struct {
	head chan *http.Response
	body *buffer
	once sync.Once

	mu       sync.Mutex
	cond     *sync.Cond
	credit   int
	answered bool
}

func newHTTPCall() *httpCall {
	c := &httpCall{head: make(chan *http.Response, 1), body: newBuffer(), credit: Window}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *httpCall) receive(h frame.Header, body []byte) {
	switch frame.String(h, "t") {
	case "http_window":
		c.mu.Lock()
		c.credit += int(frame.Int(h, "bytes"))
		c.mu.Unlock()
		c.cond.Broadcast()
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
		c.mu.Lock()
		c.answered = true
		c.mu.Unlock()
		c.cond.Broadcast()
		c.once.Do(func() { c.head <- resp })
	case "http_chunk":
		c.body.push(body, h["eof"] == true)
	}
}

func (c *httpCall) fail(err error) {
	c.mu.Lock()
	c.answered = true
	c.mu.Unlock()
	c.cond.Broadcast()
	c.once.Do(func() { close(c.head) })
	c.body.fail(err)
}

// take waits for up to want bytes of window; ok is false once the call was
// answered or failed, when nothing more should go up.
func (c *httpCall) take(want int) (n int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.credit <= 0 && !c.answered {
		c.cond.Wait()
	}
	if c.answered {
		return 0, false
	}
	n = min(want, c.credit)
	c.credit -= n
	return n, true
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

// HTTP forwards one request up the socket, its body inline, and returns
// HKr's answer, its body streaming as it arrives.
func (s *Session) HTTP(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error) {
	id, call := s.newCall()
	if err := s.send(s.normal, httpReq(id, method, path, header, false), body); err != nil {
		s.forgetCall(id)
		return nil, err
	}
	return s.await(ctx, id, call, nil)
}

// HTTPStream forwards one request whose body streams up as it is read, in
// `http_body` frames within HKr's window. An answer before the body ends,
// or a body that cannot be read, cancels the upload.
func (s *Session) HTTPStream(ctx context.Context, method, path string, header http.Header, body io.Reader) (*http.Response, error) {
	id, call := s.newCall()
	if err := s.send(s.normal, httpReq(id, method, path, header, true), nil); err != nil {
		s.forgetCall(id)
		return nil, err
	}
	uploaded := make(chan error, 1)
	go func() { uploaded <- s.upload(id, call, body) }()
	return s.await(ctx, id, call, uploaded)
}

// upload sends body in `http_body` frames; it answers nil once all of it
// went up, or once an answer made the rest pointless. Window is taken for
// bytes read, so the closing `eof` frame never waits for any.
func (s *Session) upload(id int64, call *httpCall, body io.Reader) error {
	buf := make([]byte, MaxChunk)
	var seq int64
	send := func(data []byte, eof bool) error {
		h := frame.Header{"t": "http_body", "id": id, "seq": seq}
		if eof {
			h["eof"] = true
		}
		seq++
		return s.send(s.normal, h, data)
	}
	for {
		n, err := io.ReadFull(body, buf)
		eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !eof {
			s.cancelCall(id)
			call.fail(err)
			return err
		}
		data := buf[:n]
		for len(data) > 0 {
			k, ok := call.take(len(data))
			if !ok {
				s.cancelCall(id)
				return nil
			}
			last := eof && k == len(data)
			if err := send(data[:k], last); err != nil {
				call.fail(err)
				return err
			}
			data = data[k:]
			if last {
				return nil
			}
		}
		if eof {
			if err := send(nil, true); err != nil {
				call.fail(err)
				return err
			}
			return nil
		}
	}
}

func httpReq(id int64, method, path string, header http.Header, stream bool) frame.Header {
	var headers [][]string
	for k, vs := range header {
		for _, v := range vs {
			headers = append(headers, []string{k, v})
		}
	}
	h := frame.Header{"t": "http_req", "id": id, "method": method, "path": path, "headers": headers}
	if stream {
		h["stream"] = true
	}
	return h
}

func (s *Session) newCall() (int64, *httpCall) {
	id := s.ownID()
	call := newHTTPCall()
	s.mu.Lock()
	s.https[id] = call
	s.mu.Unlock()
	return id, call
}

func (s *Session) forgetCall(id int64) {
	s.mu.Lock()
	delete(s.https, id)
	s.mu.Unlock()
}

func (s *Session) cancelCall(id int64) {
	_ = s.send(s.normal, frame.Header{"t": "http_cancel", "id": id}, nil)
}

// await waits for HKr's answer. A streamed call whose upload failed before
// any answer fails with the upload's error.
func (s *Session) await(ctx context.Context, id int64, call *httpCall, uploaded chan error) (*http.Response, error) {
	cleanup := func() { s.forgetCall(id) }
	streamed := uploaded != nil
	stop := context.AfterFunc(ctx, func() {
		if streamed {
			s.cancelCall(id)
		}
		call.fail(ctx.Err())
	})
	defer stop()
	for {
		select {
		case resp, ok := <-call.head:
			if !ok {
				cleanup()
				if uploaded != nil {
					if err := <-uploaded; err != nil {
						return nil, err
					}
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, errClosed
			}
			resp.Body = &cleanupBody{ReadCloser: resp.Body, cleanup: cleanup}
			return resp, nil
		case err := <-uploaded:
			if err != nil {
				cleanup()
				return nil, err
			}
			uploaded = nil
		case <-s.done:
			cleanup()
			call.fail(errClosed)
			return nil, errClosed
		}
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
