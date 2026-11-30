package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/store"
)

type credentialJSON struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Token       string     `json:"token,omitempty"` // app tokens, only when just created
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  *time.Time `json:"lastUsedAt"`
}

func credentialOf(c store.Credential) credentialJSON {
	out := credentialJSON{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt}
	if !c.LastUsedAt.IsZero() {
		out.LastUsedAt = &c.LastUsedAt
	}
	return out
}

func (s *Server) handleSSHKeys(w http.ResponseWriter, r *http.Request, sess session) {
	keys, err := s.acc.SSHKeys(r.Context(), sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]credentialJSON, len(keys))
	for i, k := range keys {
		out[i] = credentialOf(k.Credential)
		out[i].Fingerprint = k.Fingerprint
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": out})
}

func (s *Server) handleSSHKeyAdd(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Name     string `json:"name"`
		Key      string `json:"key"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	k, err := s.acc.AddSSHKey(r.Context(), sess.who.ID, req.Password, req.Name, req.Key)
	s.record(r, sess.who, "sshkey.add", req.Name, outcomeOf(err), k.Fingerprint)
	if errors.Is(err, accounts.ErrBadKey) {
		writeError(w, http.StatusBadRequest, "bad_key",
			"Paste one public key line, such as the content of id_ed25519.pub. RSA keys need at least 3072 bits")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := credentialOf(k.Credential)
	out.Fingerprint = k.Fingerprint
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleSSHKeyDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.acc.DeleteSSHKey(r.Context(), sess.who.ID, id)
	s.record(r, sess.who, "sshkey.delete", "#"+strconv.FormatInt(id, 10), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppTokens(w http.ResponseWriter, r *http.Request, sess session) {
	tokens, err := s.acc.AppTokens(r.Context(), sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]credentialJSON, len(tokens))
	for i, c := range tokens {
		out[i] = credentialOf(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) handleAppTokenCreate(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	token, c, err := s.acc.CreateAppToken(r.Context(), sess.who.ID, req.Password, req.Name)
	s.record(r, sess.who, "apptoken.create", req.Name, outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := credentialOf(c)
	out.Token = token
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleAppTokenDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.acc.DeleteAppToken(r.Context(), sess.who.ID, id)
	s.record(r, sess.who, "apptoken.delete", "#"+strconv.FormatInt(id, 10), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
