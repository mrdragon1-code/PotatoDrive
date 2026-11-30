package auth

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, HMAC-SHA1. The RFC prints 8 digits; ours are the last 6.
func TestTOTPCodeMatchesRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, v := range vectors {
		if got := TOTPCode(secret, TOTPStep(time.Unix(v.unix, 0))); got != v.code {
			t.Errorf("code at %d = %s, want %s", v.unix, got, v.code)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0)
	cur := TOTPStep(now)

	for _, tc := range []struct {
		name string
		step int64
		ok   bool
	}{
		{"current", cur, true},
		{"previous", cur - 1, true},
		{"next", cur + 1, true},
		{"two behind", cur - 2, false},
		{"two ahead", cur + 2, false},
	} {
		step, ok := VerifyTOTP(secret, TOTPCode(secret, tc.step), now, 0)
		if ok != tc.ok || (ok && step != tc.step) {
			t.Errorf("%s: VerifyTOTP = %d, %v; want step %d, ok %v", tc.name, step, ok, tc.step, tc.ok)
		}
	}

	// A step that was already accepted cannot be used again, nor an older one.
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, cur), now, cur); ok {
		t.Error("replay of the last used step was accepted")
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, cur-1), now, cur); ok {
		t.Error("a step older than the last used one was accepted")
	}
	if step, ok := VerifyTOTP(secret, TOTPCode(secret, cur+1), now, cur); !ok || step != cur+1 {
		t.Errorf("a newer step must still be accepted: %d, %v", step, ok)
	}

	for _, bad := range []string{"", "12345", "1234567", "abcdef", "081 04", TOTPCode(secret, cur) + " "} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("VerifyTOTP accepted %q", bad)
		}
	}
	other := []byte("abcdefghijklmnopqrst")
	if _, ok := VerifyTOTP(other, TOTPCode(secret, cur), now, 0); ok {
		t.Error("a code for another secret was accepted")
	}
}

func TestNewTOTPSecret(t *testing.T) {
	a, err := NewTOTPSecret()
	if err != nil || len(a) != TOTPSecretLen {
		t.Fatalf("NewTOTPSecret = %d bytes, %v", len(a), err)
	}
	b, _ := NewTOTPSecret()
	if string(a) == string(b) {
		t.Fatal("two secrets are equal")
	}
	back, err := secretEncoding.DecodeString(EncodeTOTPSecret(a))
	if err != nil || string(back) != string(a) {
		t.Fatalf("secret does not survive base32: %v", err)
	}
}

func TestTOTPProvisioningURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	raw, err := TOTPProvisioningURI("PotatoDrive", "alice@example.com", secret)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/PotatoDrive:alice@example.com" {
		t.Errorf("unexpected URI %q", raw)
	}
	q := u.Query()
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "PotatoDrive" ||
		q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("unexpected parameters in %q", raw)
	}
	for _, c := range [][2]string{{"", "a"}, {"p", ""}, {"a:b", "x"}} {
		if _, err := TOTPProvisioningURI(c[0], c[1], secret); err == nil {
			t.Errorf("TOTPProvisioningURI(%q, %q) accepted", c[0], c[1])
		}
	}

	// A slash in the account must stay inside the label.
	slashed, err := TOTPProvisioningURI("PotatoDrive", "a/b", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(slashed, "/PotatoDrive:a%2Fb?") {
		t.Errorf("slash in the account not escaped: %q", slashed)
	}
	if su, err := url.Parse(slashed); err != nil || su.Path != "/PotatoDrive:a/b" {
		t.Errorf("slashed URI parses to %q, %v", su.Path, err)
	}
	if !strings.HasPrefix(raw, "otpauth://totp/") {
		t.Errorf("URI must start with otpauth://totp/: %q", raw)
	}
}
