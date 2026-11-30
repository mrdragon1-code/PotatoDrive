package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/auth"
	"potatodrive/internal/store"
	"potatodrive/internal/vfs"
)

// maxJSONBody bounds every JSON request body. Passkey responses are the
// largest legitimate ones and stay far below it.
const maxJSONBody = 64 << 10

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: code, Message: message})
}

// decodeJSON reads a JSON request body into dst. It insists on the JSON
// content type, which a form on another site cannot send without the browser
// asking this server first, and refuses unknown fields, trailing data and
// bodies over maxJSONBody.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "json_required", "Send the request as JSON")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "The request is too large")
		} else {
			writeError(w, http.StatusBadRequest, "bad_json", "The request could not be read")
		}
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_json", "The request could not be read")
		return false
	}
	return true
}

// clientIP is the address the connection came from. Headers such as
// X-Forwarded-For are ignored: anyone can send them.
func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// fail answers with the response that matches err. Errors it does not know
// are logged and reported as a generic server error, so internal details such
// as file system paths never reach the client.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var limited *accounts.RateLimitedError
	switch {
	case errors.As(err, &limited):
		secs := int(limited.RetryAfter.Round(time.Second) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(max(1, secs)))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Wait a moment and try again")
	case errors.Is(err, accounts.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "The name, password or code is not right")
	case errors.Is(err, accounts.ErrSecondFactorRequired):
		writeError(w, http.StatusUnauthorized, "second_factor_required", "Enter the code from your authenticator app")
	case errors.Is(err, accounts.ErrSessionInvalid):
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Your session has ended. Sign in again")
	case errors.Is(err, accounts.ErrInvalidPasskey):
		writeError(w, http.StatusUnauthorized, "invalid_passkey", "This passkey could not be verified. Try again or use your password")
	case errors.Is(err, accounts.ErrCeremonyExpired):
		writeError(w, http.StatusBadRequest, "ceremony_expired", "The request took too long. Start again")
	case errors.Is(err, accounts.ErrInvalidCode):
		writeError(w, http.StatusBadRequest, "invalid_code", "That code did not match. Check the time on your device and try the next code")
	case errors.Is(err, accounts.ErrInvalidName):
		writeError(w, http.StatusBadRequest, "invalid_name", "Use a name of up to 64 characters")
	case errors.Is(err, accounts.ErrPasskeysDisabled):
		writeError(w, http.StatusNotFound, "passkeys_disabled", "Passkeys are not set up on this server")
	case errors.Is(err, accounts.ErrBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "busy", "The server is busy. Try again in a few seconds")
	case errors.Is(err, auth.ErrPasswordShort), errors.Is(err, auth.ErrPasswordLong):
		writeError(w, http.StatusBadRequest, "weak_password",
			"Use a password of at least "+strconv.Itoa(auth.MinPasswordRunes)+" characters")
	case errors.Is(err, store.ErrLimit):
		writeError(w, http.StatusConflict, "limit_reached", "You have reached the most allowed. Remove one you no longer use first")
	case errors.Is(err, store.ErrLastAdmin):
		writeError(w, http.StatusConflict, "last_admin", "Keep at least one active administrator")
	case errors.Is(err, store.ErrExists), errors.Is(err, fs.ErrExist):
		writeError(w, http.StatusConflict, "exists", "Something with that name already exists")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, "not_found", "Nothing was found at that location")
	case errors.Is(err, store.ErrInvalid), errors.Is(err, vfs.ErrInvalidPath):
		writeError(w, http.StatusBadRequest, "invalid_name",
			"That name cannot be used. Avoid \\ : * ? \" < > |, a trailing dot or space, and names like CON or NUL")
	case errors.Is(err, vfs.ErrLink):
		writeError(w, http.StatusForbidden, "link_refused", "Links to other folders cannot be opened here")
	case errors.Is(err, vfs.ErrNotRegular):
		writeError(w, http.StatusBadRequest, "not_a_file", "That is a folder or a special file, not a regular file")
	case errors.Is(err, vfs.ErrRoot):
		writeError(w, http.StatusBadRequest, "root_protected", "The top folder of a share cannot be changed")
	case errors.Is(err, fs.ErrPermission):
		s.log.Warn("file system permission denied", "path", logPath(r), "err", err)
		writeError(w, http.StatusForbidden, "os_permission", "The server is not allowed to change this file. Ask an administrator")
	default:
		s.log.Error("request failed", "method", r.Method, "path", logPath(r), "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "Something went wrong on the server. Try again")
	}
}

// logPath is the request path as it may be logged: a share link token works
// like a password, so it is replaced.
func logPath(r *http.Request) string {
	p := r.URL.Path
	if rest, ok := strings.CutPrefix(p, "/api/public/"); ok {
		_, tail, _ := strings.Cut(rest, "/")
		return "/api/public/[token]/" + tail
	}
	return p
}
