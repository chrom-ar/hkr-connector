package identity

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefusesUnpinnedServer(t *testing.T) {
	v := loadVectors(t)
	other, _ := NewKey()

	if other.Public().Verify(v.transcript().Message("server"), v.ServerSig) {
		t.Fatal("a signature by a key other than the pinned one verified")
	}
}

func TestAnOlderIdentityMustEnrollAgain(t *testing.T) {
	dir := t.TempDir()
	_ = SaveState(dir, State{ConnectorID: "c1", ServerPublicKey: make([]byte, 32)})
	_ = os.WriteFile(filepath.Join(dir, KeyFile), make([]byte, 32), 0o600)
	if _, _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "enroll again") {
		t.Fatalf("got %v", err)
	}
}

func TestNonceIs64LowercaseHex(t *testing.T) {
	n := Nonce()
	if len(n) != 64 || strings.ToLower(n) != n {
		t.Fatalf("nonce %q", n)
	}
}

func TestEnrollWritesStateWith0600(t *testing.T) {
	server, _ := NewKey()
	var got map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/connector/v1/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connector_id":      "c1",
			"server_public_key": server.Public().String(),
			"socket_url":        "wss://hkr.test/api/connector/v1/socket",
			"engagement": map[string]any{
				"id": "e1", "name": "HQ", "root_domain": "corp.internal",
				"lan_exclusions": []string{"10.0.5.0/24"},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	state, err := Enroll(t.Context(), srv.URL, "tok", "probe-1", "0.1.0", dir, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	if got["token"] != "tok" || got["hostname"] != "probe-1" {
		t.Fatalf("enroll body %v", got)
	}
	if key, _ := base64.StdEncoding.DecodeString(got["public_key"]); len(key) != publicKeySize {
		t.Fatalf("public key %q", got["public_key"])
	}
	if state.ConnectorID != "c1" || state.Engagement.RootDomain != "corp.internal" {
		t.Fatalf("state %+v", state)
	}

	for _, name := range []string{KeyFile, StateFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s is %v, want 0600", name, info.Mode().Perm())
		}
	}

	loaded, key, err := Load(dir)
	if err != nil || loaded.ConnectorID != "c1" || got["public_key"] != key.Public().String() {
		t.Fatalf("load: %+v %v", loaded, err)
	}
}

func TestEnrollRefusalIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"used"}`))
	}))
	defer srv.Close()

	_, err := Enroll(t.Context(), srv.URL, "tok", "h", "v", t.TempDir(), srv.Client())
	if err == nil || !strings.Contains(err.Error(), "used") {
		t.Fatalf("want the refusal, got %v", err)
	}
}

func TestEnrollRefusesPlainHTTPExceptLoopback(t *testing.T) {
	if _, err := Enroll(t.Context(), "http://hkr.example.com", "tok", "h", "v", t.TempDir(), http.DefaultClient); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("enrolled over plain HTTP: %v", err)
	}
}

func TestSaveStateReplacesItWith0600(t *testing.T) {
	dir := t.TempDir()
	want := State{ConnectorID: "c1", Engagement: Engagement{LanExclusions: []string{"10.0.0.9/32"}}}
	if err := SaveState(dir, want); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, StateFile))
	var got State
	if err := json.Unmarshal(raw, &got); err != nil || got.Engagement.LanExclusions[0] != "10.0.0.9/32" {
		t.Fatalf("state %s %v", raw, err)
	}
	info, _ := os.Stat(filepath.Join(dir, StateFile))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("left behind %v", entries)
	}
}
