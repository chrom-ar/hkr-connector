package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

const vectorsFile = "testdata/handshake_v4.json"

// vectors is shared byte for byte with HKr, which generates it; Go's
// standard library reproduces every value in it independently. Each key, signature and
// ephemeral value is its classical part, then its post-quantum part.
type vectors struct {
	Proto       int    `json:"proto"`
	ConnectorID string `json:"connector_id"`
	// Ed25519 seed, then ML-DSA-65 seed.
	ClientSeeds     string `json:"client_seeds_hex"`
	ClientPublicKey string `json:"client_public_key"`
	ServerSeeds     string `json:"server_seeds_hex"`
	ServerPublicKey string `json:"server_public_key"`
	ClientNonce     string `json:"client_nonce"`
	ServerNonce     string `json:"server_nonce"`
	// X25519 private key, then ML-KEM-768 seed.
	ClientEphPrivate string `json:"client_eph_private_hex"`
	ClientEph        string `json:"client_eph"`
	ServerX25519     string `json:"server_x25519_private_hex"`
	ServerEph        string `json:"server_eph"`
	Transcript       string `json:"transcript"`
	ServerMessage    string `json:"server_message"`
	ClientMessage    string `json:"client_message"`
	// The ML-DSA halves are one valid signature each: signing is randomized.
	ServerSig    string `json:"server_sig"`
	ClientSig    string `json:"client_sig"`
	KEMSecret    string `json:"mlkem_secret_hex"`
	X25519Secret string `json:"x25519_secret_hex"`
	Salt         string `json:"salt_hex"`
	KeyC2S       string `json:"k_c2s_hex"`
	KeyS2C       string `json:"k_s2c_hex"`
	// BadServerSigs must not verify over server_message, and so on.
	BadServerSigs []named       `json:"bad_server_sigs"`
	BadClientSigs []named       `json:"bad_client_sigs"`
	BadClientEph  []named       `json:"bad_client_eph"`
	BadServerEph  []named       `json:"bad_server_eph"`
	BadClose      int           `json:"bad_close"`
	Sealed        []sealedVec   `json:"sealed"`
	Rejected      []rejectedVec `json:"rejected"`
}

type named struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type sealedVec struct {
	Name    string `json:"name"`
	Dir     string `json:"dir"`
	Seq     uint64 `json:"seq"`
	Frame   string `json:"frame_hex"`
	Message string `json:"message_hex"`
}

// rejectedVec is a message the receiver gets when it expects seq AtSeq of
// direction Dir; it must close the socket with Close.
type rejectedVec struct {
	Name    string `json:"name"`
	Dir     string `json:"dir"`
	AtSeq   uint64 `json:"at_seq"`
	Message string `json:"message_hex"`
	Close   int    `json:"close"`
}

func TestVectors(t *testing.T) {
	v := loadVectors(t)
	if v.Proto != Protocol {
		t.Fatalf("vectors for protocol %d, speaking %d", v.Proto, Protocol)
	}
	tr := v.transcript()
	if got := string(tr.Message("server")); got != v.ServerMessage {
		t.Fatalf("server message %q", got)
	}
	if got := string(tr.Message("client")); got != v.ClientMessage {
		t.Fatalf("client message %q", got)
	}
	client, server := keyFrom(t, v.ClientSeeds), keyFrom(t, v.ServerSeeds)
	if client.Public().String() != v.ClientPublicKey || server.Public().String() != v.ServerPublicKey {
		t.Fatal("a public key does not follow from its seeds")
	}
	if !server.Public().Verify(tr.Message("server"), v.ServerSig) || !client.Public().Verify(tr.Message("client"), v.ClientSig) {
		t.Fatal("a fixed signature does not verify")
	}
	own, err := client.Sign(tr.Message("client"))
	if err != nil || !client.Public().Verify(tr.Message("client"), own) {
		t.Fatalf("own signature does not verify (%v)", err)
	}
	if classical := unb64(t, v.ClientSig)[:ed25519.SignatureSize]; !bytes.HasPrefix(unb64(t, own), classical) {
		t.Fatal("the Ed25519 half is not byte-exact")
	}

	eph := ephFrom(t, v.ClientEphPrivate)
	if eph.Public() != v.ClientEph {
		t.Fatal("client_eph does not follow from its private half")
	}
	secret, err := eph.Secret(v.ServerEph)
	if err != nil || hex.EncodeToString(secret) != v.KEMSecret+v.X25519Secret {
		t.Fatalf("secret %x %v", secret, err)
	}
	keys, err := tr.Keys(secret)
	if err != nil || hex.EncodeToString(keys.ClientToServer) != v.KeyC2S || hex.EncodeToString(keys.ServerToClient) != v.KeyS2C {
		t.Fatalf("keys %x %x %v", keys.ClientToServer, keys.ServerToClient, err)
	}
}

func TestBothSignaturesMustVerify(t *testing.T) {
	v := loadVectors(t)
	tr := v.transcript()
	for _, c := range []struct {
		signer PublicKey
		role   string
		bad    []named
	}{{unb64(t, v.ServerPublicKey), "server", v.BadServerSigs}, {unb64(t, v.ClientPublicKey), "client", v.BadClientSigs}} {
		if len(c.bad) == 0 {
			t.Fatalf("no bad %s signatures to try", c.role)
		}
		for _, b := range c.bad {
			if c.signer.Verify(tr.Message(c.role), b.Value) {
				t.Errorf("%s verified as the %s's", b.Name, c.role)
			}
		}
	}
}

func TestRefusesBadServerEphemerals(t *testing.T) {
	v := loadVectors(t)
	eph := ephFrom(t, v.ClientEphPrivate)
	if len(v.BadServerEph) == 0 {
		t.Fatal("nothing to try")
	}
	for _, b := range v.BadServerEph {
		if _, err := eph.Secret(b.Value); err == nil {
			t.Errorf("%s agreed on a secret", b.Name)
		}
	}
}

func TestTheTranscriptCoversEveryValue(t *testing.T) {
	v := loadVectors(t)
	server := PublicKey(unb64(t, v.ServerPublicKey))
	for name, change := range map[string]func(*Transcript){
		"connector id":      func(tr *Transcript) { tr.ConnectorID += "x" },
		"client nonce":      func(tr *Transcript) { tr.ClientNonce = tr.ServerNonce },
		"server nonce":      func(tr *Transcript) { tr.ServerNonce = tr.ClientNonce },
		"client eph":        func(tr *Transcript) { tr.ClientEph = tr.ServerEph },
		"server eph":        func(tr *Transcript) { tr.ServerEph = tr.ClientEph },
		"client public key": func(tr *Transcript) { tr.ClientPublicKey = tr.ServerPublicKey },
		"server public key": func(tr *Transcript) { tr.ServerPublicKey = tr.ClientPublicKey },
	} {
		tr := v.transcript()
		change(&tr)
		if server.Verify(tr.Message("server"), v.ServerSig) {
			t.Errorf("a changed %s verified", name)
		}
	}
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v vectors) transcript() Transcript {
	return Transcript{
		ConnectorID: v.ConnectorID, ClientNonce: v.ClientNonce, ServerNonce: v.ServerNonce,
		ClientEph: v.ClientEph, ServerEph: v.ServerEph,
		ClientPublicKey: v.ClientPublicKey, ServerPublicKey: v.ServerPublicKey,
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keyFrom(t *testing.T, seedsHex string) Key {
	t.Helper()
	k, err := KeyFromSeeds(unhex(t, seedsHex))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ephFrom(t *testing.T, privHex string) Ephemeral {
	t.Helper()
	raw := unhex(t, privHex)
	x, err := ecdh.X25519().NewPrivateKey(raw[:32])
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(raw[32:])
	if err != nil {
		t.Fatal(err)
	}
	return Ephemeral{x25519: x, mlkem: kem}
}
