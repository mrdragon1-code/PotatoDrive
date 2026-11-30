package httpapi

import (
	"encoding/json"
	"testing"
	"time"

	"potatodrive/internal/auth"
)

func totpStatus(t *testing.T, c *client) (bool, int) {
	t.Helper()
	resp, body := c.do("GET", "/api/me/totp", nil, nil)
	expect(t, resp, body, 200, "")
	var s struct {
		Enabled           bool `json:"enabled"`
		RecoveryCodesLeft int  `json:"recoveryCodesLeft"`
	}
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatalf("%s", body)
	}
	return s.Enabled, s.RecoveryCodesLeft
}

func TestTOTPStatusFollowsTheLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	if resp, body := e.client().do("GET", "/api/me/totp", nil, nil); resp.StatusCode != 401 {
		t.Fatalf("without a session: %d %s", resp.StatusCode, body)
	}
	c := e.client().login("alice")
	if on, left := totpStatus(t, c); on || left != 0 {
		t.Fatalf("before starting: on=%v left=%d", on, left)
	}

	resp, body := c.do("POST", "/api/me/totp/begin", nil, nil)
	expect(t, resp, body, 200, "")
	var en struct{ Secret string }
	json.Unmarshal(body, &en)
	if on, _ := totpStatus(t, c); on {
		t.Fatal("an app that is started but not confirmed is reported as on")
	}

	secret, err := secretEncoding().DecodeString(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	resp, body = c.do("POST", "/api/me/totp/confirm", map[string]string{"code": auth.TOTPCode(secret, auth.TOTPStep(time.Now()))}, nil)
	expect(t, resp, body, 200, "")
	var conf struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	json.Unmarshal(body, &conf)
	if on, left := totpStatus(t, c); !on || left != len(conf.RecoveryCodes) || left == 0 {
		t.Fatalf("after confirming: on=%v left=%d, want on with %d codes", on, left, len(conf.RecoveryCodes))
	}

	// Signing in with a recovery code uses it up.
	fresh := e.client()
	resp, body = fresh.do("POST", "/api/login", map[string]string{"name": "alice", "password": pw, "code": conf.RecoveryCodes[0]}, nil)
	expect(t, resp, body, 200, "")
	if _, left := totpStatus(t, fresh); left != len(conf.RecoveryCodes)-1 {
		t.Fatalf("after using a recovery code: %d left, want %d", left, len(conf.RecoveryCodes)-1)
	}

	resp, body = fresh.do("POST", "/api/me/totp/disable", map[string]string{"password": pw}, nil)
	expect(t, resp, body, 204, "")
	if on, left := totpStatus(t, fresh); on || left != 0 {
		t.Fatalf("after turning off: on=%v left=%d", on, left)
	}
}
