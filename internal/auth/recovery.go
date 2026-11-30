package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"strings"
)

const (
	recoveryCodeChars = 16 // 80 bits
	recoveryGroup     = 4
)

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRecoveryCodes returns n single-use codes to show the user once, and the
// hashes to store. The codes carry 80 bits of randomness, enough that a fast
// hash is safe to keep in the database.
func NewRecoveryCodes(n int) (codes []string, hashes [][]byte, err error) {
	for i := 0; i < n; i++ {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		plain := strings.ToLower(recoveryEncoding.EncodeToString(raw))
		var groups []string
		for j := 0; j < recoveryCodeChars; j += recoveryGroup {
			groups = append(groups, plain[j:j+recoveryGroup])
		}
		codes = append(codes, strings.Join(groups, "-"))
		hashes = append(hashes, HashRecoveryCode(plain))
	}
	return codes, hashes, nil
}

// normalizeRecoveryCode lowercases a code and drops every kind of whitespace
// and every dash, so it matches however the user typed or pasted it.
func normalizeRecoveryCode(code string) string {
	code = strings.Join(strings.Fields(strings.ToLower(code)), "")
	return strings.ReplaceAll(code, "-", "")
}

// HashRecoveryCode returns the hash to store for a code. Case, dashes and
// spaces are ignored, so the user can type it however it was printed.
func HashRecoveryCode(code string) []byte {
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	return sum[:]
}

// MatchRecoveryCode returns the index of the stored hash that code matches,
// or -1. Every hash is compared so timing does not reveal the position.
func MatchRecoveryCode(code string, hashes [][]byte) int {
	h := HashRecoveryCode(code)
	match := -1
	for i, stored := range hashes {
		if subtle.ConstantTimeCompare(h, stored) == 1 {
			match = i
		}
	}
	return match
}
