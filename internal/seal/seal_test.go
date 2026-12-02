package seal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/frame"
)

type vectors struct {
	KeyC2S string `json:"k_c2s_hex"`
	KeyS2C string `json:"k_s2c_hex"`
	Sealed []struct {
		Name    string `json:"name"`
		Dir     string `json:"dir"`
		Seq     uint64 `json:"seq"`
		Frame   string `json:"frame_hex"`
		Message string `json:"message_hex"`
	} `json:"sealed"`
	Rejected []struct {
		Name    string `json:"name"`
		Dir     string `json:"dir"`
		AtSeq   uint64 `json:"at_seq"`
		Message string `json:"message_hex"`
		Close   int    `json:"close"`
	} `json:"rejected"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../identity/testdata/handshake_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v vectors) key(t *testing.T, dir string) []byte {
	t.Helper()
	k := map[string]string{"c2s": v.KeyC2S, "s2c": v.KeyS2C}[dir]
	return unhex(t, k)
}

func streamAt(key []byte, seq uint64) *Stream {
	s := NewStream(key)
	s.seq = seq
	return s
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealsLikeTheVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.Sealed {
		key := v.key(t, c.Dir)
		got := streamAt(key, c.Seq).Seal(unhex(t, c.Frame))
		if hex.EncodeToString(got) != c.Message {
			t.Errorf("%s: sealed %x", c.Name, got)
		}
		opened, err := streamAt(key, c.Seq).Open(unhex(t, c.Message))
		if err != nil || !bytes.Equal(opened, unhex(t, c.Frame)) {
			t.Errorf("%s: opened %x, %v", c.Name, opened, err)
		}
	}
}

// The close code each rejection maps to: 4010 when the tag fails, 4002 when
// the tag holds but the frame inside does not decode.
func TestRejectsLikeTheVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.Rejected {
		frameBytes, err := streamAt(v.key(t, c.Dir), c.AtSeq).Open(unhex(t, c.Message))
		code := 0
		switch {
		case errors.Is(err, ErrBadMAC):
			code = 4010
		case err != nil:
			t.Fatalf("%s: %v", c.Name, err)
		default:
			if _, _, derr := frame.Decode(frameBytes); derr != nil {
				code = 4002
			}
		}
		if code != c.Close {
			t.Errorf("%s: closes %d, want %d", c.Name, code, c.Close)
		}
	}
}

func TestSequenceAdvancesPerMessage(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sender, receiver := NewStream(key), NewStream(key)
	first, second := sender.Seal([]byte("\x00\x00\x00\x02{}")), sender.Seal([]byte("\x00\x00\x00\x02{}"))

	if bytes.Equal(first, second) {
		t.Fatal("the same frame sealed twice gave the same message")
	}
	if _, err := receiver.Open(second); !errors.Is(err, ErrBadMAC) {
		t.Fatal("the second message opened first")
	}
	if _, err := receiver.Open(first); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Open(first); !errors.Is(err, ErrBadMAC) {
		t.Fatal("a replay opened")
	}
}

func TestSealDoesNotWriteIntoTheCallersBuffer(t *testing.T) {
	buf := make([]byte, 6, 64)
	copy(buf, "\x00\x00\x00\x02{}")
	tail := buf[:cap(buf)]

	NewStream(bytes.Repeat([]byte{7}, 32)).Seal(buf)
	if !bytes.Equal(tail[6:6+TagSize], make([]byte, TagSize)) {
		t.Fatal("Seal appended into the frame's spare capacity")
	}
}
