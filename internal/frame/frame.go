// Package frame is the wire format of a connector's socket to HKr: a 4-byte
// big-endian header length, a JSON object header with its keys sorted, then
// the raw body. HKr's codec (Hkr.Connectors.Frame) produces the same bytes
// for the same frame; testdata holds the vectors both are tested against.
package frame

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// MaxFrame is the most a frame's header and body may hold together.
	MaxFrame = 1 << 20
	// MaxHeader is the most its JSON header may hold.
	MaxHeader = 64 << 10
)

var (
	// ErrTooLarge is a frame past MaxFrame.
	ErrTooLarge = errors.New("frame: too large")
	// ErrMalformed is bytes that are not a frame.
	ErrMalformed = errors.New("frame: malformed")
)

// Header is a frame's JSON object. Numbers decode as float64.
type Header = map[string]any

// Encode lays out one frame. encoding/json sorts map keys at every level,
// which is what makes the bytes HKr's.
func Encode(h Header, body []byte) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(h); err != nil {
		return nil, fmt.Errorf("frame: header: %w", err)
	}
	header := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	n, ok := headerLen(header)
	if !ok {
		return nil, ErrMalformed
	}
	if len(header)+len(body) > MaxFrame {
		return nil, ErrTooLarge
	}
	out := make([]byte, 4, 4+len(header)+len(body))
	binary.BigEndian.PutUint32(out, n)
	out = append(out, header...)
	return append(out, body...), nil
}

// headerLen is the header's length prefix; ok is false past MaxHeader.
func headerLen(header []byte) (uint32, bool) {
	if len(header) > MaxHeader {
		return 0, false
	}
	return uint32(len(header)), true // #nosec G115 -- at most MaxHeader
}

// Decode splits one frame into its header and body.
func Decode(b []byte) (Header, []byte, error) {
	if len(b) > MaxFrame+4 {
		return nil, nil, ErrTooLarge
	}
	if len(b) < 4 {
		return nil, nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint32(b))
	if n > MaxHeader || n > len(b)-4 {
		return nil, nil, ErrMalformed
	}
	var h Header
	if err := json.Unmarshal(b[4:4+n], &h); err != nil || h == nil {
		return nil, nil, ErrMalformed
	}
	return h, b[4+n:], nil
}

// Int reads an integer header field; 0 when absent or not a number.
func Int(h Header, key string) int64 {
	switch v := h[key].(type) {
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case int64:
		return v
	}
	return 0
}

// Strings reads a header field holding a list of strings; ok is false when
// it is absent or holds anything else.
func Strings(h Header, key string) (list []string, ok bool) {
	raw, ok := h[key].([]any)
	if !ok {
		return nil, false
	}
	list = make([]string, 0, len(raw))
	for _, v := range raw {
		s, isString := v.(string)
		if !isString {
			return nil, false
		}
		list = append(list, s)
	}
	return list, true
}

// String reads a string header field; "" when absent.
func String(h Header, key string) string {
	s, _ := h[key].(string)
	return s
}
