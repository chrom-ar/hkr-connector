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

type vector struct {
	ConnectorID     string `json:"connector_id"`
	ServerPublicKey string `json:"server_public_key"`
	ClientNonce     string `json:"client_nonce"`
	ServerNonce     string `json:"server_nonce"`
	ServerSig       string `json:"server_sig"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/handshake.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A signature HKr's own code produced with its test key.
func TestHandshakeAgainstElixirVector(t *testing.T) {
	v := loadVector(t)
	pin, _ := base64.StdEncoding.DecodeString(v.ServerPublicKey)

	if err := VerifyServer(pin, v.ConnectorID, v.ClientNonce, v.ServerNonce, v.ServerSig); err != nil {
		t.Fatalf("HKr's signature did not verify: %v", err)
	}
}

func TestRefusesUnpinnedServer(t *testing.T) {
	v := loadVector(t)
	other, _, _ := ed25519.GenerateKey(nil)

	if err := VerifyServer(other, v.ConnectorID, v.ClientNonce, v.ServerNonce, v.ServerSig); err == nil {
		t.Fatal("a signature by a key other than the pinned one verified")
	}
}

func TestServerSignatureIsNotAClientOne(t *testing.T) {
	v := loadVector(t)
	pin, _ := base64.StdEncoding.DecodeString(v.ServerPublicKey)

	if err := VerifyServer(pin, v.ConnectorID, v.ServerNonce, v.ClientNonce, v.ServerSig); err == nil {
		t.Fatal("swapped nonces verified")
	}
}

func TestClientSignatureMessage(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sig := SignClient(priv, "c1", "aa", "bb")
	raw, _ := base64.StdEncoding.DecodeString(sig)

	if !ed25519.Verify(pub, []byte("hkr-connector/v1|client|c1|aa|bb"), raw) {
		t.Fatal("client signature is not over HKr's message")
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
	state, err := Enroll(srv.URL, "tok", "probe-1", "0.1.0", dir, srv.Client())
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

	_, err := Enroll(srv.URL, "tok", "h", "v", t.TempDir(), srv.Client())
	if err == nil || !strings.Contains(err.Error(), "used") {
		t.Fatalf("want the refusal, got %v", err)
	}
}

func TestEnrollRefusesPlainHTTPExceptLoopback(t *testing.T) {
	if _, err := Enroll("http://hkr.example.com", "tok", "h", "v", t.TempDir(), http.DefaultClient); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("enrolled over plain HTTP: %v", err)
	}
}
