package accounts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuthenticator is a minimal platform authenticator for tests: one P-256
// key, "none" attestation, and the authenticator data and client data a
// browser would produce. Its responses go through the WebAuthn library's full
// verification, so the tests exercise the real checks.
type softAuthenticator struct {
	t      *testing.T
	origin string
	rpID   string

	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte // learned at registration
	count  uint32

	// Knobs for negative tests.
	skipUV  bool // leave the user-verified flag clear
	synced  bool // set the backup eligible and backed up flags
	forgeSD bool // corrupt the signature
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

var b64url = base64.RawURLEncoding

func newSoftAuthenticator(t *testing.T, origin, rpID string) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &softAuthenticator{t: t, origin: origin, rpID: rpID, key: key, id: id}
}

// optionsField pulls publicKey.<field> out of the options the server sent.
func optionsField(t *testing.T, options json.RawMessage, path ...string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(options, &v); err != nil {
		t.Fatal(err)
	}
	for _, p := range append([]string{"publicKey"}, path...) {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("options have no %v: %s", path, options)
		}
		v = m[p]
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("options field %v is %T, not a string", path, v)
	}
	return s
}

func (a *softAuthenticator) flags(extra byte) byte {
	f := byte(flagUP) | extra
	if !a.skipUV {
		f |= flagUV
	}
	if a.synced {
		f |= flagBE | flagBS
	}
	return f
}

func (a *softAuthenticator) clientData(kind, challenge string) []byte {
	b, err := json.Marshal(map[string]any{
		"type": kind, "challenge": challenge, "origin": a.origin, "crossOrigin": false,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

func (a *softAuthenticator) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	return append(out, attested...)
}

// register answers a navigator.credentials.create call.
func (a *softAuthenticator) register(options json.RawMessage) []byte {
	a.t.Helper()
	challenge := optionsField(a.t, options, "challenge")
	handle, err := b64url.DecodeString(optionsField(a.t, options, "user", "id"))
	if err != nil {
		a.t.Fatal(err)
	}
	a.handle = handle

	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		a.t.Fatal(err)
	}
	x := a.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := a.key.PublicKey.Y.FillBytes(make([]byte, 32))
	coseKey, err := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		a.t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID: all zeros for "none" attestation
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.id)))
	attested = append(attested, a.id...)
	attested = append(attested, coseKey...)

	attObj, err := enc.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(a.flags(flagAT), attested),
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return a.marshal(map[string]any{
		"id": b64url.EncodeToString(a.id), "rawId": b64url.EncodeToString(a.id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64url.EncodeToString(a.clientData("webauthn.create", challenge)),
			"attestationObject": b64url.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	})
}

// login answers a navigator.credentials.get call.
func (a *softAuthenticator) login(options json.RawMessage) []byte {
	a.t.Helper()
	challenge := optionsField(a.t, options, "challenge")
	a.count++
	cd := a.clientData("webauthn.get", challenge)
	ad := a.authData(a.flags(0), nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	if a.forgeSD {
		sig[len(sig)-1] ^= 1
	}
	return a.marshal(map[string]any{
		"id": b64url.EncodeToString(a.id), "rawId": b64url.EncodeToString(a.id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64url.EncodeToString(cd),
			"authenticatorData": b64url.EncodeToString(ad),
			"signature":         b64url.EncodeToString(sig),
			"userHandle":        b64url.EncodeToString(a.handle),
		},
	})
}

func (a *softAuthenticator) marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}
