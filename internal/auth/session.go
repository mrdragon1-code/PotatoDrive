package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

const sessionTokenBytes = 32

// NewSessionToken returns a random token for a browser cookie and the hash to
// store for it. The token has 256 bits of randomness, so a fast hash is enough
// and the server never keeps anything that could be replayed as a login.
func NewSessionToken() (token string, idHash []byte, err error) {
	raw := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(raw), sum[:], nil
}

// SessionTokenHash returns the hash to look up for a token from a cookie. It
// reports false for anything that is not a well-formed token, so garbage never
// reaches the database.
func SessionTokenHash(token string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != sessionTokenBytes {
		return nil, false
	}
	sum := sha256.Sum256(raw)
	return sum[:], true
}
