package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/store"
)

// sessionCookie is the cookie that carries the session token. The __Host-
// prefix makes the browser refuse it unless it is Secure, has Path=/ and no
// Domain, so a sibling subdomain cannot plant or overwrite it.
const sessionCookie = "__Host-pd_session"

func (s *Server) setSession(w http.ResponseWriter, l accounts.Login) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: l.Token, Path: "/",
		Expires: l.ExpiresAt, MaxAge: int(time.Until(l.ExpiresAt) / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// session is the signed-in caller of a request.
type session struct {
	who   accounts.Identity
	token string
}

// authed lets a request through only with a valid session.
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Sign in to continue")
			return
		}
		who, err := s.acc.Authenticate(r.Context(), c.Value)
		if err != nil {
			// Only a session the server rejected is dropped; a passing
			// server error must not sign the user out.
			if errors.Is(err, accounts.ErrSessionInvalid) {
				clearSession(w)
			}
			s.fail(w, r, err)
			return
		}
		h(w, r, session{who: who, token: c.Value})
	}
}

type userJSON struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
}

func userOf(who accounts.Identity) userJSON {
	return userJSON{ID: who.ID, Name: who.Name, Admin: who.IsAdmin}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	l, err := s.acc.Login(r.Context(), accounts.LoginRequest{
		Name: req.Name, Password: req.Password, Code: req.Code, IP: clientIP(r),
	})
	// A failed attempt records the name that was tried, not an account id,
	// so the log does not reveal which names exist.
	actor := accounts.Identity{Name: req.Name}
	if err == nil {
		actor = l.Identity
	}
	s.record(r, actor, "login.password", "", outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSession(w, l)
	writeJSON(w, http.StatusOK, map[string]any{"user": userOf(l.Identity)})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		who, _ := s.acc.Authenticate(r.Context(), c.Value)
		if err := s.acc.Logout(r.Context(), c.Value); err != nil {
			s.fail(w, r, err)
			return
		}
		if who.ID > 0 {
			s.record(r, who, "logout", "", "ok", "")
		}
	}
	clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, sess session) {
	writeJSON(w, http.StatusOK, map[string]any{"user": userOf(sess.who)})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	err := s.acc.ChangePassword(r.Context(), sess.who.ID, sess.token, req.Current, req.New)
	s.record(r, sess.who, "password.change", "", outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTOTPStatus says whether the user's authenticator app is on, and how
// many recovery codes are left. An app that was started but not confirmed is
// not on: it does not ask for a code at sign-in.
func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request, sess session) {
	t, err := s.st.TOTPOf(r.Context(), sess.who.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !t.Confirmed) {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "recoveryCodesLeft": 0})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	codes, err := s.st.UnusedRecoveryCodes(r.Context(), sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "recoveryCodesLeft": len(codes)})
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request, sess session) {
	e, err := s.acc.BeginTOTP(r.Context(), sess.who)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": e.Secret, "uri": e.URI})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	codes, err := s.acc.ConfirmTOTP(r.Context(), sess.who.ID, req.Code)
	s.record(r, sess.who, "totp.enable", "", outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	err := s.acc.DisableTOTP(r.Context(), sess.who.ID, req.Password)
	s.record(r, sess.who, "totp.disable", "", outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type ceremonyJSON struct {
	Ceremony string          `json:"ceremony"`
	Options  json.RawMessage `json:"options"`
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	opts, id, err := s.acc.BeginPasskeyLogin(clientIP(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyJSON{Ceremony: id, Options: opts})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ceremony string          `json:"ceremony"`
		Response json.RawMessage `json:"response"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	l, err := s.acc.FinishPasskeyLogin(r.Context(), req.Ceremony, req.Response, clientIP(r))
	s.record(r, l.Identity, "login.passkey", "", outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSession(w, l)
	writeJSON(w, http.StatusOK, map[string]any{"user": userOf(l.Identity)})
}

type passkeyJSON struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	Synced     bool       `json:"synced"`
}

func passkeyOf(p accounts.PasskeyInfo) passkeyJSON {
	out := passkeyJSON{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt, Synced: p.Synced}
	if !p.LastUsedAt.IsZero() {
		out.LastUsedAt = &p.LastUsedAt
	}
	return out
}

func (s *Server) handlePasskeyList(w http.ResponseWriter, r *http.Request, sess session) {
	list, err := s.acc.ListPasskeys(r.Context(), sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]passkeyJSON, len(list))
	for i, p := range list {
		out[i] = passkeyOf(p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	opts, id, err := s.acc.BeginPasskeyRegistration(r.Context(), sess.who.ID, req.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyJSON{Ceremony: id, Options: opts})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Ceremony string          `json:"ceremony"`
		Name     string          `json:"name"`
		Response json.RawMessage `json:"response"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	info, err := s.acc.FinishPasskeyRegistration(r.Context(), sess.who.ID, req.Ceremony, req.Name, req.Response)
	s.record(r, sess.who, "passkey.add", req.Name, outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, passkeyOf(info))
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusNotFound, "not_found", "Nothing was found at that location")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	err = s.acc.DeletePasskey(r.Context(), sess.who.ID, id, req.Password)
	s.record(r, sess.who, "passkey.delete", "#"+strconv.FormatInt(id, 10), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
