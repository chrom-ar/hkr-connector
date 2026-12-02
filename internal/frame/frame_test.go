package frame

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var update = flag.Bool("update", false, "write each vector's .bin from frames.json")

type vector struct {
	Name    string         `json:"name"`
	Header  map[string]any `json:"header"`
	BodyHex string         `json:"body_hex"`
	File    string         `json:"file"`
}

// The same vectors HKr's own codec is tested against: both sides produce
// the same bytes for the same frame.
func TestGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 4 {
		t.Fatalf("want at least 4 vectors, got %d", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			body, _ := hex.DecodeString(v.BodyHex)
			if *update {
				writeVector(t, v, body)
			}
			want, err := os.ReadFile(filepath.Join("testdata", v.File))
			if err != nil {
				t.Fatal(err)
			}

			got, err := Encode(v.Header, body)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encode:\n got %q\nwant %q", got, want)
			}

			header, gotBody, err := Decode(want)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(header, v.Header) || !bytes.Equal(gotBody, body) {
				t.Fatalf("decode: %v %q", header, gotBody)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	b, err := Encode(map[string]any{"t": "req", "id": 7, "op": "exec"}, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	h, body, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if h["op"] != "exec" || Int(h, "id") != 7 || !bytes.Equal(body, []byte{1, 2}) {
		t.Fatalf("got %v %v", h, body)
	}
}

func TestTooLarge(t *testing.T) {
	_, err := Encode(map[string]any{"t": "chunk"}, make([]byte, MaxFrame))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	big := append([]byte{0, 0, 0, 2, '{', '}'}, make([]byte, MaxFrame)...)
	if _, _, err := Decode(big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestMalformed(t *testing.T) {
	for _, b := range [][]byte{
		{0, 0},
		{0, 0, 0, 99, '{', '}'},
		{0, 0, 0, 2, '[', ']'},
		{0, 0, 0, 3, '{', 'x', '}'},
		append([]byte{0, 1, 0, 1}, make([]byte, 65537)...),
	} {
		if _, _, err := Decode(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%q: want ErrMalformed, got %v", b[:min(len(b), 8)], err)
		}
	}
}

func writeVector(t *testing.T, v vector, body []byte) {
	t.Helper()
	b, err := Encode(v.Header, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("testdata", v.File), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStrings(t *testing.T) {
	h := Header{"list": []any{"a", "b"}, "empty": []any{}, "mixed": []any{"a", 1.0}}
	if got, ok := Strings(h, "list"); !ok || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("list %v %v", got, ok)
	}
	if got, ok := Strings(h, "empty"); !ok || len(got) != 0 {
		t.Fatalf("empty %v %v", got, ok)
	}
	for _, key := range []string{"mixed", "absent"} {
		if _, ok := Strings(h, key); ok {
			t.Fatalf("%s read as a list", key)
		}
	}
}
