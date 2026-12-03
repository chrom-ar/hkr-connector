package frame

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func FuzzDecode(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.bin")
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		h, body, err := Decode(raw)
		if err != nil {
			return
		}
		again, err := Encode(h, body)
		if err != nil {
			return // escaping can make a header longer than the limit
		}
		h2, body2, err := Decode(again)
		if err != nil || !reflect.DeepEqual(h, h2) || !bytes.Equal(body, body2) {
			t.Fatalf("%v %q became %v %q (%v)", h, body, h2, body2, err)
		}
	})
}
