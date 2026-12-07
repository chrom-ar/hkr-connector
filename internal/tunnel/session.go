package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/seal"
)

const (
	// Window is how far a stream may run ahead of what the other side has
	// consumed, in bytes. HKr uses the same.
	Window = 4 << 20
	// MaxChunk keeps a chunk's frame, header included, under frame.MaxFrame.
	MaxChunk = frame.MaxFrame - 4096
)

// ErrClosed is the session ending, before or during a call.
var ErrClosed = errors.New("tunnel: session closed")

// Session is one authenticated socket to HKr. Pings and pongs go out ahead
// of everything else, so a long stream never starves the heartbeat; the
// connector's own frames go next, ahead of the toolbox's traffic. Frames
// are sealed by the writer, in wire order, because the sequence number in
// each tag is implicit.
type Session struct {
	ws           *websocket.Conn
	outbound     *seal.Stream
	onExclusions func(frame.Header)
	edits        latest
	handler      Handler
	prio         chan []byte
	control      chan []byte
	normal       chan []byte
	done         chan struct{}
	once         sync.Once

	mu       sync.Mutex
	requests map[int64]*Request // HKr's ids
	nextID   int64              // ours: http calls
	https    map[int64]*httpCall
}

func newSession(ws *websocket.Conn, h Handler, outbound *seal.Stream) *Session {
	return &Session{
		ws: ws, handler: h, outbound: outbound,
		prio: make(chan []byte, 16), control: make(chan []byte, 64), normal: make(chan []byte, 64),
		edits:    latest{ready: make(chan struct{}, 1)},
		done:     make(chan struct{}),
		requests: map[int64]*Request{}, https: map[int64]*httpCall{},
	}
}

func (s *Session) close() {
	s.once.Do(func() {
		close(s.done)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, r := range s.requests {
			r.abort()
		}
		for _, h := range s.https {
			h.fail(ErrClosed)
		}
	})
}

// Send queues a frame of the connector's own: violations, the boundary.
func (s *Session) Send(h frame.Header, body []byte) error {
	return s.send(s.control, h, body)
}

// Drained reports whether everything queued went out before ctx ended, so
// a last report is written before the session closes.
func (s *Session) Drained(ctx context.Context) bool {
	for len(s.prio)+len(s.control)+len(s.normal) > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-s.done:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return true
}

func (s *Session) send(ch chan []byte, h frame.Header, body []byte) error {
	b, err := frame.Encode(h, body)
	if err != nil {
		return err
	}
	select {
	case ch <- b:
		return nil
	case <-s.done:
		return ErrClosed
	}
}

// write sends what is queued, sealed, until the socket or ctx fails. Then
// it closes the session, since nothing will drain the queues.
func (s *Session) write(ctx context.Context) error {
	defer s.close()
	for {
		b, err := s.next(ctx)
		if err != nil {
			return err
		}
		if err := s.ws.Write(ctx, websocket.MessageBinary, s.outbound.Seal(b)); err != nil {
			return err
		}
	}
}

// next is the frame to send next: a ping or pong first, then the
// connector's own.
func (s *Session) next(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case b := <-s.prio:
		return b, nil
	default:
	}
	select {
	case b := <-s.control:
		return b, nil
	default:
	}
	select {
	case b := <-s.prio:
		return b, nil
	case b := <-s.control:
		return b, nil
	case b := <-s.normal:
		return b, nil
	case <-s.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Session) dispatch(ctx context.Context, h frame.Header, body []byte) {
	id := frame.Int(h, "id")
	switch frame.String(h, "t") {
	case "ping":
		_ = s.send(s.prio, frame.Header{"t": "pong", "id": id}, nil)
	case "pong":
	case "exclusions":
		s.edits.put(h)
	case "req":
		r := newRequest(s, id, h, body)
		s.mu.Lock()
		s.requests[id] = r
		s.mu.Unlock()
		go func() {
			s.handler.Handle(ctx, r)
			r.finish()
		}()
	case "chunk":
		if r := s.request(id); r != nil {
			r.input.push(body, h["eof"] == true)
		}
	case "window":
		if r := s.request(id); r != nil {
			r.grant(int(frame.Int(h, "bytes")))
		}
	case "cancel":
		if r := s.request(id); r != nil {
			r.abort()
		}
	case "http_res", "http_chunk", "http_window":
		s.mu.Lock()
		call := s.https[id]
		s.mu.Unlock()
		if call != nil {
			call.receive(h, body)
		}
	}
}

// applyEdits hands HKr's exclusion edits to onExclusions, off the reader
// and in order; an edit overtaken by a newer one is skipped.
func (s *Session) applyEdits() {
	for {
		select {
		case <-s.edits.ready:
			if h, ok := s.edits.take(); ok && s.onExclusions != nil {
				s.onExclusions(h)
			}
		case <-s.done:
			return
		}
	}
}

// latest holds the newest of a stream of values.
type latest struct {
	mu    sync.Mutex
	v     frame.Header
	ready chan struct{}
}

func (l *latest) put(v frame.Header) {
	l.mu.Lock()
	l.v = v
	l.mu.Unlock()
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

func (l *latest) take() (frame.Header, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := l.v
	l.v = nil
	return v, v != nil
}

func (s *Session) request(id int64) *Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[id]
}

func (s *Session) forget(id int64) {
	s.mu.Lock()
	delete(s.requests, id)
	s.mu.Unlock()
}

func (s *Session) ownID() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	return s.nextID
}

// Request is one call from HKr. A handler answers it once, with Respond or
// Fail; a streaming answer sends Chunks first. A `stream` request's data
// arrives on Input.
type Request struct {
	Op    string
	Args  map[string]any
	Body  []byte
	Input io.Reader

	s       *Session
	id      int64
	input   *inbox
	mu      sync.Mutex
	cond    *sync.Cond
	credit  int
	seq     int64
	aborted bool
	replied bool
}

func newRequest(s *Session, id int64, h frame.Header, body []byte) *Request {
	args, _ := h["args"].(map[string]any)
	if args == nil {
		args = map[string]any{}
	}
	r := &Request{Op: frame.String(h, "op"), Args: args, Body: body, s: s, id: id, credit: Window}
	r.cond = sync.NewCond(&r.mu)
	r.input = newInbox(func(n int) {
		_ = s.send(s.normal, frame.Header{"t": "window", "id": id, "bytes": n}, nil)
	})
	if h["stream"] == true {
		r.Input = r.input
	} else {
		r.input.push(nil, true)
		r.Input = r.input
	}
	return r
}

// Chunk sends part of a streamed answer, waiting for window as needed.
func (r *Request) Chunk(data []byte) error {
	for len(data) > 0 {
		r.mu.Lock()
		for r.credit <= 0 && !r.aborted {
			r.cond.Wait()
		}
		if r.aborted {
			r.mu.Unlock()
			return ErrClosed
		}
		n := min(len(data), r.credit, MaxChunk)
		r.credit -= n
		seq := r.seq
		r.seq++
		r.mu.Unlock()

		if err := r.s.send(r.s.normal, frame.Header{"t": "chunk", "id": r.id, "seq": seq}, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (r *Request) grant(n int) {
	r.mu.Lock()
	r.credit += n
	r.mu.Unlock()
	r.cond.Broadcast()
}

func (r *Request) abort() {
	r.mu.Lock()
	r.aborted = true
	r.mu.Unlock()
	r.cond.Broadcast()
	r.input.cut()
}

// inlineBody is the most of an answer sent inside its res frame; anything
// larger streams ahead of it as chunks, within the window.
const inlineBody = 256 << 10

// Respond answers the request.
func (r *Request) Respond(result map[string]any, body []byte) {
	if len(body) > inlineBody {
		if err := r.Chunk(body); err != nil {
			r.Fail("could not send the answer: " + err.Error())
			return
		}
		body = nil
	}
	r.reply(frame.Header{"t": "res", "id": r.id, "ok": true, "result": result}, body)
}

// Fail answers the request with an error HKr shows as the cause.
func (r *Request) Fail(message string) {
	r.reply(frame.Header{"t": "res", "id": r.id, "ok": false, "err": message}, nil)
}

// reply sends the one answer; a header that cannot be framed still gets a
// failure through, so HKr is never left waiting.
func (r *Request) reply(h frame.Header, body []byte) {
	r.mu.Lock()
	if r.replied {
		r.mu.Unlock()
		return
	}
	r.replied = true
	r.mu.Unlock()
	if err := r.s.send(r.s.normal, h, body); err != nil && !errors.Is(err, ErrClosed) {
		_ = r.s.send(r.s.normal, frame.Header{"t": "res", "id": r.id, "ok": false,
			"err": fmt.Sprintf("answer could not be sent: %v", err)}, nil)
	}
}

func (r *Request) finish() {
	r.mu.Lock()
	replied := r.replied
	r.mu.Unlock()
	if !replied {
		r.Fail("the connector did not answer")
	}
	r.s.forget(r.id)
}

// inbox is an io.Reader over chunks pushed as they arrive; every chunk read
// through is granted back as window. More than Window unread is HKr not
// keeping to the window: the request fails and nothing is kept.
type inbox struct {
	mu     sync.Mutex
	cond   *sync.Cond
	chunks [][]byte
	queued int
	eof    bool
	err    error // the stream broke: over the window, or cut off
	grant  func(int)
}

var errOverWindow = errors.New("tunnel: HKr sent past the window")

func newInbox(grant func(int)) *inbox {
	in := &inbox{grant: grant}
	in.cond = sync.NewCond(&in.mu)
	return in
}

// cut breaks a stream that has not had its last chunk.
func (in *inbox) cut() {
	in.mu.Lock()
	if !in.eof && in.err == nil {
		in.err, in.chunks, in.queued = io.ErrUnexpectedEOF, nil, 0
	}
	in.mu.Unlock()
	in.cond.Broadcast()
}

func (in *inbox) push(b []byte, eof bool) {
	in.mu.Lock()
	switch {
	case in.err != nil:
	case in.queued+len(b) > Window:
		in.err, in.chunks, in.queued = errOverWindow, nil, 0
	case len(b) > 0:
		in.chunks = append(in.chunks, b)
		in.queued += len(b)
	}
	in.eof = in.eof || eof
	in.mu.Unlock()
	in.cond.Broadcast()
}

func (in *inbox) Read(p []byte) (int, error) {
	in.mu.Lock()
	for len(in.chunks) == 0 && !in.eof && in.err == nil {
		in.cond.Wait()
	}
	if in.err != nil {
		in.mu.Unlock()
		return 0, in.err
	}
	if len(in.chunks) == 0 {
		in.mu.Unlock()
		return 0, io.EOF
	}
	n := copy(p, in.chunks[0])
	in.queued -= n
	whole := n == len(in.chunks[0])
	if whole {
		in.chunks = in.chunks[1:]
	} else {
		in.chunks[0] = in.chunks[0][n:]
	}
	in.mu.Unlock()
	if n > 0 {
		in.grant(n)
	}
	return n, nil
}
