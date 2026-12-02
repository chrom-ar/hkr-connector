package identity

import (
	"crypto/ed25519"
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
	v := loadV2Vectors(t)
	tr, _, _ := v2Transcript(t, v)
	other, _, _ := ed25519.GenerateKey(nil)

	if err := VerifyServer(other, tr, v.ServerSig); err == nil {
		t.Fatal("a signature by a key other than the pinned one verified")
	}
}

func TestServerSignatureIsNotAClientOne(t *testing.T) {
	v := loadV2Vectors(t)
	tr, _, _ := v2Transcript(t, v)
	clientPub, _ := base64.StdEncoding.DecodeString(v.ClientPublicKey)
	clientSig, _ := base64.StdEncoding.DecodeString(v.ClientSig)

	if ed25519.Verify(clientPub, tr.Message("server"), clientSig) {
		t.Fatal("the client's signature passed as the server's")
	}
}

func TestNonceIs64LowercaseHex(t *testing.T) {
	n := Nonce()
	if len(n) != 64 || strings.ToLower(n) != n {
		t.Fatalf("nonce %q", n)
	}
}

func TestEnrollWritesStateWith0600(t *testing.T) {
	serverPub, _, _ := ed25519.GenerateKey(nil)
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
			"server_public_key": base64.StdEncoding.EncodeToString(serverPub),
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
	if key, _ := base64.StdEncoding.DecodeString(got["public_key"]); len(key) != ed25519.PublicKeySize {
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
	if err != nil || loaded.ConnectorID != "c1" || len(key) != ed25519.PrivateKeySize {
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
