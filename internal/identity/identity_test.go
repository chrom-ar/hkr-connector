package identity

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

// enrollServer answers an enrollment as HKr does, with server's key.
func enrollServer(t *testing.T, server Key, got *map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/connector/v1/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if got != nil {
			_ = json.Unmarshal(body, got)
		}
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
	t.Cleanup(srv.Close)
	return srv
}

func request(srv *httptest.Server, trust Trust) Request {
	return Request{URL: srv.URL, Token: "tok", Hostname: "probe-1", Version: "0.1.0", Trust: trust}
}

func TestEnrollWritesStateWith0600(t *testing.T) {
	server, _ := NewKey()
	var got map[string]string
	srv := enrollServer(t, server, &got)

	dir := t.TempDir()
	state, err := Enroll(t.Context(), request(srv, Trust{Keys: []PublicKey{server.Public()}}), dir, srv.Client())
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

	_, err := Enroll(t.Context(), request(srv, Trust{}), t.TempDir(), srv.Client())
	if err == nil || !strings.Contains(err.Error(), "used") {
		t.Fatalf("want the refusal, got %v", err)
	}
}

func TestEnrollRefusesPlainHTTPExceptLoopback(t *testing.T) {
	if _, err := Enroll(t.Context(), Request{URL: "http://hkr.example.com", Token: "tok"}, t.TempDir(), http.DefaultClient); err == nil ||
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

// Signatures match the key agreement's strength: ML-DSA-65, NIST category 3.
func TestKeysAreEd25519AndMLDSA65(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign([]byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	if len(k.Public()) != 32+1952 || len(raw) != 64+3309 {
		t.Fatalf("public key %d bytes, signature %d", len(k.Public()), len(raw))
	}
}

// A proxy that terminates TLS at enrollment cannot get its own key pinned:
// the release names the keys it trusts.
func TestEnrollRefusesAKeyThisReleaseDoesNotTrust(t *testing.T) {
	server, _ := NewKey()
	trusted, _ := NewKey()
	dir := t.TempDir()
	_, err := Enroll(t.Context(), request(enrollServer(t, server, nil), Trust{Keys: []PublicKey{trusted.Public()}}), dir, http.DefaultClient)
	if err == nil || !strings.Contains(err.Error(), Fingerprint(server.Public())) || !strings.Contains(err.Error(), Fingerprint(trusted.Public())) {
		t.Fatalf("want a refusal naming both keys, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, StateFile)); err == nil {
		t.Fatal("an untrusted key was pinned")
	}
}

// Another HKr (a lab) is trusted only by naming its key's fingerprint.
func TestEnrollTrustsOnlyTheKeyTheOperatorNamed(t *testing.T) {
	server, _ := NewKey()
	other, _ := NewKey()
	srv := enrollServer(t, server, nil)
	if _, err := Enroll(t.Context(), request(srv, Trust{Named: Fingerprint(other.Public())}), t.TempDir(), srv.Client()); err == nil {
		t.Fatal("enrolled with a key other than the one named")
	}
	state, err := Enroll(t.Context(), request(srv, Trust{Named: strings.ToUpper(Fingerprint(server.Public()))}), t.TempDir(), srv.Client())
	if err != nil || !state.HKrKeyNamed {
		t.Fatalf("state %+v, %v", state, err)
	}
}

// A release can withdraw trust in a key: run refuses it, unless the
// operator named it at enrollment.
func TestRunTrustsOnlyAKeyStillBuiltIn(t *testing.T) {
	pinned, _ := NewKey()
	other, _ := NewKey()
	state := State{ConnectorID: "c1", ServerPublicKey: pinned.Public()}
	if err := state.Trusted([]PublicKey{pinned.Public(), other.Public()}); err != nil {
		t.Fatal(err)
	}
	err := state.Trusted([]PublicKey{other.Public()})
	if err == nil || !strings.Contains(err.Error(), Fingerprint(pinned.Public())) || !strings.Contains(err.Error(), Fingerprint(other.Public())) {
		t.Fatalf("want a refusal naming both keys, got %v", err)
	}
	state.HKrKeyNamed = true
	if err := state.Trusted(nil); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintIsTheSHA256OfTheWholeKey(t *testing.T) {
	k, _ := NewKey()
	sum := sha256.Sum256(k.Public())
	if Fingerprint(k.Public()) != hex.EncodeToString(sum[:]) {
		t.Fatal(Fingerprint(k.Public()))
	}
}

func TestBuiltInKeysAreWholeKeys(t *testing.T) {
	keys, err := parseKeys(builtInKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if len(k) != publicKeySize {
			t.Fatalf("a built-in key of %d bytes", len(k))
		}
	}
	if _, err := parseKeys("# a comment\nnot base64\n"); err == nil {
		t.Fatal("a bad line parsed")
	}
}

// The release carries HKr production's key, as HKr published its hash.
func TestTheReleaseTrustsHKrProduction(t *testing.T) {
	const production = "774f7e45d7c83980c9148d787d0d57b009a44a7860b2aff8a7ba9b49395a5ddf"
	for _, k := range HKrKeys() {
		if Fingerprint(k) == production {
			return
		}
	}
	t.Fatal("HKr production's key is not built in")
}

// Whatever answered the enrollment, a proxy included, cannot drive root's
// terminal with escape sequences or flood it.
func TestAnEnrollRefusalIsPrintedSafely(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("\x1b]52;c;cm0gLXJmIH4=\x07blocked " + strings.Repeat("x", 4096)))
	}))
	defer srv.Close()
	_, err := Enroll(t.Context(), request(srv, Trust{}), t.TempDir(), srv.Client())
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") || len(err.Error()) > 600 || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("printed %q", err)
	}
}
