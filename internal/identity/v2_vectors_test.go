package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/seal"
)

var update = flag.Bool("update", false, "regenerate testdata/handshake_v2.json")

const v2VectorsFile = "testdata/handshake_v2.json"

// v2Vectors is shared byte for byte with HKr
// (test/fixtures/connector/frames/handshake_v2.json).
type v2Vectors struct {
	ConnectorID      string        `json:"connector_id"`
	ClientKeySeed    string        `json:"client_key_seed_hex"`
	ClientPublicKey  string        `json:"client_public_key"`
	ServerKeySeed    string        `json:"server_key_seed_hex"`
	ServerPublicKey  string        `json:"server_public_key"`
	ClientNonce      string        `json:"client_nonce"`
	ServerNonce      string        `json:"server_nonce"`
	ClientEphPrivate string        `json:"client_eph_private_hex"`
	ClientEph        string        `json:"client_eph"`
	ServerEphPrivate string        `json:"server_eph_private_hex"`
	ServerEph        string        `json:"server_eph"`
	ServerTranscript string        `json:"server_transcript"`
	ClientTranscript string        `json:"client_transcript"`
	ServerSig        string        `json:"server_sig"`
	ClientSig        string        `json:"client_sig"`
	SharedSecret     string        `json:"shared_secret_hex"`
	KeyC2S           string        `json:"k_c2s_hex"`
	KeyS2C           string        `json:"k_s2c_hex"`
	LowOrderEph      []string      `json:"low_order_eph"`
	LowOrderClose    int           `json:"low_order_close"`
	Sealed           []sealedVec   `json:"sealed"`
	Rejected         []rejectedVec `json:"rejected"`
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

func TestV2Vectors(t *testing.T) {
	if *update {
		writeV2Vectors(t)
	}
	v := loadV2Vectors(t)
	tr, clientEph, serverEph := v2Transcript(t, v)

	if got := string(tr.Message("server")); got != v.ServerTranscript {
		t.Fatalf("server transcript %q", got)
	}
	if got := string(tr.Message("client")); got != v.ClientTranscript {
		t.Fatalf("client transcript %q", got)
	}
	pin, _ := base64.StdEncoding.DecodeString(v.ServerPublicKey)
	if err := VerifyServer(pin, tr, v.ServerSig); err != nil {
		t.Fatal(err)
	}
	if got := SignClient(seedKey(t, v.ClientKeySeed), tr); got != v.ClientSig {
		t.Fatalf("client sig %s", got)
	}

	fromClient, err := tr.Keys(clientEph, v.ServerEph)
	if err != nil {
		t.Fatal(err)
	}
	fromServer, err := tr.Keys(serverEph, v.ClientEph)
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range []SessionKeys{fromClient, fromServer} {
		if hex.EncodeToString(keys.ClientToServer) != v.KeyC2S || hex.EncodeToString(keys.ServerToClient) != v.KeyS2C {
			t.Fatalf("keys %x %x", keys.ClientToServer, keys.ServerToClient)
		}
	}
}

func TestV2RefusesLowOrderEphemeral(t *testing.T) {
	v := loadV2Vectors(t)
	tr, clientEph, _ := v2Transcript(t, v)
	for _, eph := range v.LowOrderEph {
		if _, err := tr.Keys(clientEph, eph); err == nil {
			t.Fatalf("low-order key %s agreed on keys", eph)
		}
	}
}

func TestV2SignatureCoversTheEphemeralKeys(t *testing.T) {
	v := loadV2Vectors(t)
	tr, _, _ := v2Transcript(t, v)
	pin, _ := base64.StdEncoding.DecodeString(v.ServerPublicKey)
	tr.ServerEph = v.ClientEph

	if err := VerifyServer(pin, tr, v.ServerSig); err == nil {
		t.Fatal("a swapped ephemeral key verified")
	}
}

func loadV2Vectors(t *testing.T) v2Vectors {
	t.Helper()
	raw, err := os.ReadFile(v2VectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v v2Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func v2Transcript(t *testing.T, v v2Vectors) (Transcript, *ecdh.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	tr := Transcript{v.ConnectorID, v.ClientNonce, v.ServerNonce, v.ClientEph, v.ServerEph}
	return tr, ephKey(t, v.ClientEphPrivate), ephKey(t, v.ServerEphPrivate)
}

func seedKey(t *testing.T, seedHex string) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func ephKey(t *testing.T, privHex string) *ecdh.PrivateKey {
	t.Helper()
	raw, err := hex.DecodeString(privHex)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writeV2Vectors(t *testing.T) {
	t.Helper()
	fill := func(b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	clientKey, serverKey := seedKey(t, fill(0x01)), seedKey(t, fill(0x02))
	clientEph, serverEph := ephKey(t, fill(0x03)), ephKey(t, fill(0x04))

	tr := Transcript{
		ConnectorID: "c0nnect0r1",
		ClientNonce: fill(0xab),
		ServerNonce: fill(0xcd),
		ClientEph:   EncodeEphemeral(clientEph.PublicKey()),
		ServerEph:   EncodeEphemeral(serverEph.PublicKey()),
	}
	secret, err := clientEph.ECDH(serverEph.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tr.Keys(clientEph, tr.ServerEph)
	if err != nil {
		t.Fatal(err)
	}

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

	lowOrderOne := make([]byte, 32)
	lowOrderOne[0] = 1
	v := v2Vectors{
		ConnectorID:      tr.ConnectorID,
		ClientKeySeed:    fill(0x01),
		ClientPublicKey:  base64.StdEncoding.EncodeToString(clientKey.Public().(ed25519.PublicKey)),
		ServerKeySeed:    fill(0x02),
		ServerPublicKey:  base64.StdEncoding.EncodeToString(serverKey.Public().(ed25519.PublicKey)),
		ClientNonce:      tr.ClientNonce,
		ServerNonce:      tr.ServerNonce,
		ClientEphPrivate: fill(0x03),
		ClientEph:        tr.ClientEph,
		ServerEphPrivate: fill(0x04),
		ServerEph:        tr.ServerEph,
		ServerTranscript: string(tr.Message("server")),
		ClientTranscript: string(tr.Message("client")),
		ServerSig:        base64.StdEncoding.EncodeToString(ed25519.Sign(serverKey, tr.Message("server"))),
		ClientSig:        SignClient(clientKey, tr),
		SharedSecret:     hex.EncodeToString(secret),
		KeyC2S:           hex.EncodeToString(keys.ClientToServer),
		KeyS2C:           hex.EncodeToString(keys.ServerToClient),
		LowOrderEph: []string{
			base64.StdEncoding.EncodeToString(make([]byte, 32)),
			base64.StdEncoding.EncodeToString(lowOrderOne),
		},
		LowOrderClose: 4001,
		Sealed:        sealed,
		Rejected:      rejected,
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2VectorsFile, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
