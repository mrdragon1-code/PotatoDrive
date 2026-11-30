package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 uses HMAC-SHA1, the variant every authenticator app supports; it is a keyed MAC, not a hash for passwords
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	totpDigits = 6
	totpPeriod = 30
	// TOTPSecretLen is the secret size in bytes, the 160 bits RFC 4226
	// recommends.
	TOTPSecretLen = 20
)

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a fresh random secret.
func NewTOTPSecret() ([]byte, error) {
	b := make([]byte, TOTPSecretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EncodeTOTPSecret returns the base32 text authenticator apps ask for.
func EncodeTOTPSecret(secret []byte) string { return secretEncoding.EncodeToString(secret) }

// TOTPCode returns the 6 digit code for the 30 second step number step
// (RFC 6238 with HMAC-SHA1, the variant every authenticator app supports).
func TOTPCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step)) // #nosec G115 -- step counts 30 second periods since 1970, which is never negative on a real clock
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	code := strconv.FormatUint(uint64(n%1_000_000), 10)
	return strings.Repeat("0", totpDigits-len(code)) + code
}

// TOTPStep returns the step number that contains t.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// VerifyTOTP checks code against the current step and the one on each side,
// which absorbs clock drift. A step at or below lastUsedStep is refused, so a
// code that was already accepted cannot be replayed; the caller stores the
// returned step as the new lastUsedStep.
func VerifyTOTP(secret []byte, code string, now time.Time, lastUsedStep int64) (step int64, ok bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	current := TOTPStep(now)
	matched := int64(-1)
	// Every candidate is compared, whatever the outcome, so timing does not
	// reveal which step matched.
	for s := current - 1; s <= current+1; s++ {
		if subtle.ConstantTimeCompare([]byte(code), []byte(TOTPCode(secret, s))) == 1 && s > lastUsedStep {
			matched = s
		}
	}
	return matched, matched >= 0
}

// TOTPProvisioningURI returns the otpauth:// link that authenticator apps read
// from a QR code.
func TOTPProvisioningURI(issuer, account string, secret []byte) (string, error) {
	if issuer == "" || account == "" || strings.ContainsRune(issuer, ':') {
		return "", errors.New("auth: issuer and account are required and the issuer must not contain a colon")
	}
	q := url.Values{}
	q.Set("secret", EncodeTOTPSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriod))
	// RawPath escapes a "/" inside the account so it cannot be read as a
	// path separator in the label.
	u := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + issuer + ":" + account,
		RawPath:  "/" + url.PathEscape(issuer) + ":" + url.PathEscape(account),
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}
