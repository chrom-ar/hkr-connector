package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/seal"
)

var update = flag.Bool("update", false, "regenerate testdata/handshake_v3.json")

const vectorsFile = "testdata/handshake_v3.json"

// vectors is shared byte for byte with HKr. Each key, signature and
// ephemeral value is its classical part, then its post-quantum part.
type vectors struct {
	ConnectorID string `json:"connector_id"`
	// Ed25519 seed, then ML-DSA-44 seed.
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
	if *update {
		writeVectors(t)
	}
	v := loadVectors(t)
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

// fixedSig signs as Key.Sign does, but the same way every time, so that
// regenerating the file changes nothing.
func fixedSig(t *testing.T, seeds, message []byte) []byte {
	t.Helper()
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seeds[32:])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pq.SignDeterministic(message, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(ed25519.Sign(ed25519.NewKeyFromSeed(seeds[:32]), message), sig)
}

func badSigs(good, otherRole []byte) []named {
	b64 := base64.StdEncoding.EncodeToString
	flip := func(at int) string {
		out := bytes.Clone(good)
		out[at] ^= 0x01
		return b64(out)
	}
	return []named{
		{"ed25519_bad_mldsa_good", flip(0)},
		{"ed25519_good_mldsa_bad", flip(ed25519.SignatureSize + 10)},
		{"ed25519_only", b64(good[:ed25519.SignatureSize])},
		{"mldsa_only", b64(good[ed25519.SignatureSize:])},
		{"the_other_sides", b64(otherRole)},
	}
}

func writeVectors(t *testing.T) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	fill := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	clientSeeds, serverSeeds := slices.Concat(fill(0x01, 32), fill(0x11, 32)), slices.Concat(fill(0x02, 32), fill(0x12, 32))
	clientEphPrivate := slices.Concat(fill(0x03, 32), fill(0x13, 64))
	client, server := keyFrom(t, hex.EncodeToString(clientSeeds)), keyFrom(t, hex.EncodeToString(serverSeeds))
	eph := ephFrom(t, hex.EncodeToString(clientEphPrivate))

	serverX, err := ecdh.X25519().NewPrivateKey(fill(0x04, 32))
	if err != nil {
		t.Fatal(err)
	}
	kemSecret, ciphertext, err := mlkemtest.Encapsulate768(eph.mlkem.EncapsulationKey(), fill(0x14, 32))
	if err != nil {
		t.Fatal(err)
	}
	xSecret, err := serverX.ECDH(eph.x25519.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	serverEph := slices.Concat(serverX.PublicKey().Bytes(), ciphertext)
	tr := Transcript{
		ConnectorID: "c0nnect0r1", ClientNonce: hex.EncodeToString(fill(0xab, 32)), ServerNonce: hex.EncodeToString(fill(0xcd, 32)),
		ClientEph: eph.Public(), ServerEph: b64(serverEph),
		ClientPublicKey: client.Public().String(), ServerPublicKey: server.Public().String(),
	}
	keys, err := tr.Keys(slices.Concat(kemSecret, xSecret))
	if err != nil {
		t.Fatal(err)
	}
	salt := sha256.Sum256(tr.Message("keys"))

	encode := func(h frame.Header, body []byte) []byte {
		b, err := frame.Encode(h, body)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	reqExec, err := os.ReadFile("../frame/testdata/req_exec.bin")
	if err != nil {
		t.Fatal(err)
	}
	chunkEOF, err := os.ReadFile("../frame/testdata/chunk_eof.bin")
	if err != nil {
		t.Fatal(err)
	}
	s2c := []struct {
		name  string
		frame []byte
	}{
		{"ready", encode(frame.Header{"t": "ready", "heartbeat_s": 15}, nil)},
		{"req_exec", reqExec},
		{"ping", encode(frame.Header{"t": "ping", "id": 1}, nil)},
	}
	c2s := []struct {
		name  string
		frame []byte
	}{
		{"pong", encode(frame.Header{"t": "pong", "id": 1}, nil)},
		{"chunk_eof", chunkEOF},
	}

	var sealed []sealedVec
	s2cMessages := map[string][]byte{}
	sender := seal.NewStream(keys.ServerToClient)
	for i, f := range s2c {
		msg := sender.Seal(f.frame)
		s2cMessages[f.name] = msg
		sealed = append(sealed, sealedVec{f.name, "s2c", uint64(i), hex.EncodeToString(f.frame), hex.EncodeToString(msg)})
	}
	sender = seal.NewStream(keys.ClientToServer)
	for i, f := range c2s {
		msg := sender.Seal(f.frame)
		sealed = append(sealed, sealedVec{f.name, "c2s", uint64(i), hex.EncodeToString(f.frame), hex.EncodeToString(msg)})
	}

	flip := func(msg []byte, at int) []byte {
		out := bytes.Clone(msg)
		out[at] ^= 0x01
		return out
	}
	reqMsg := s2cMessages["req_exec"]
	undecodable := seal.NewStream(keys.ServerToClient).Seal([]byte("\x00\x00\x00\x05nope!"))
	rejected := []rejectedVec{
		{"tag_bit_flipped", "s2c", 1, hex.EncodeToString(flip(reqMsg, len(reqMsg)-1)), 4010},
		{"frame_bit_flipped", "s2c", 1, hex.EncodeToString(flip(reqMsg, 10)), 4010},
		{"seq_skipped", "s2c", 0, hex.EncodeToString(reqMsg), 4010},
		{"shorter_than_prefix_and_tag", "s2c", 0, hex.EncodeToString(reqMsg[:4+seal.TagSize-1]), 4010},
		{"tag_ok_frame_undecodable", "s2c", 0, hex.EncodeToString(undecodable), 4002},
	}

	serverSig, clientSig := fixedSig(t, serverSeeds, tr.Message("server")), fixedSig(t, clientSeeds, tr.Message("client"))
	clientEph := unb64(t, eph.Public())
	v := vectors{
		ConnectorID: tr.ConnectorID,
		ClientSeeds: hex.EncodeToString(clientSeeds), ClientPublicKey: tr.ClientPublicKey,
		ServerSeeds: hex.EncodeToString(serverSeeds), ServerPublicKey: tr.ServerPublicKey,
		ClientNonce: tr.ClientNonce, ServerNonce: tr.ServerNonce,
		ClientEphPrivate: hex.EncodeToString(clientEphPrivate), ClientEph: tr.ClientEph,
		ServerX25519: hex.EncodeToString(serverX.Bytes()), ServerEph: tr.ServerEph,
		Transcript: tr.String(), ServerMessage: string(tr.Message("server")), ClientMessage: string(tr.Message("client")),
		ServerSig: b64(serverSig), ClientSig: b64(clientSig),
		KEMSecret: hex.EncodeToString(kemSecret), X25519Secret: hex.EncodeToString(xSecret), Salt: hex.EncodeToString(salt[:]),
		KeyC2S: hex.EncodeToString(keys.ClientToServer), KeyS2C: hex.EncodeToString(keys.ServerToClient),
		BadServerSigs: badSigs(serverSig, clientSig), BadClientSigs: badSigs(clientSig, serverSig),
		BadClientEph: []named{
			{"v2_length", b64(clientEph[:32])},
			{"low_order_x25519", b64(slices.Concat(make([]byte, 32), clientEph[32:]))},
			{"mlkem_key_fails_its_check", b64(slices.Concat(clientEph[:32], fill(0xff, mlkem.EncapsulationKeySize768)))},
		},
		BadServerEph: []named{
			{"v2_length", b64(serverEph[:32])},
			{"low_order_x25519", b64(slices.Concat(make([]byte, 32), ciphertext))},
			{"short_mlkem_ciphertext", b64(serverEph[:len(serverEph)-1])},
		},
		BadClose: 4001, Sealed: sealed, Rejected: rejected,
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsFile, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
