package auth

import (
	"bytes"
	"strings"
	"testing"
)

func TestSessionToken(t *testing.T) {
	token, hash, err := NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 43 || len(hash) != 32 { // 32 bytes in unpadded base64url, and a SHA-256
		t.Fatalf("token has %d chars and hash %d bytes", len(token), len(hash))
	}
	if strings.ContainsAny(token, "+/=") {
		t.Fatalf("token %q is not cookie and URL safe", token)
	}
	got, ok := SessionTokenHash(token)
	if !ok || !bytes.Equal(got, hash) {
		t.Fatalf("SessionTokenHash does not give the stored hash: %v", ok)
	}
	if bytes.Contains(hash, []byte(token)) {
		t.Fatal("the hash contains the token")
	}

	other, otherHash, _ := NewSessionToken()
	if other == token || bytes.Equal(otherHash, hash) {
		t.Fatal("two tokens are equal")
	}
}

func TestSessionTokenHashRejectsMalformedTokens(t *testing.T) {
	good, _, _ := NewSessionToken()
	for _, bad := range []string{
		"", "short", good + "A", good[:len(good)-1], strings.Repeat("!", 43),
		good + "=", "../../etc/passwd", strings.Repeat("A", 4096),
	} {
		if h, ok := SessionTokenHash(bad); ok || h != nil {
			t.Errorf("SessionTokenHash(%.20q) = %x, %v; want nothing", bad, h, ok)
		}
	}
}
