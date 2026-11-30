// Package httpapi serves PotatoDrive's JSON API over HTTPS: sign in with a
// password, a one-time code or a passkey, manage one's own credentials, and
// work with the files of the shares one has access to.
//
// Every file operation goes through the vfs package, after the caller's
// level in the share has been checked against the store.
package httpapi

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/audit"
	"potatodrive/internal/store"
)

// Config tunes the API.
type Config struct {
	// MaxUploadBytes caps one uploaded file.
	MaxUploadBytes int64
	// SessionTTL is how long the session cookie is kept by the browser. It
	// should match the session lifetime of the accounts service.
	SessionTTL time.Duration
	// TransferIdleTimeout drops an upload or download that moves no data for
	// this long.
	TransferIdleTimeout time.Duration
	// ShareRoots lists the folders under which administrators may publish
	// shares from the web. With none, shares can only be made with the CLI,
	// so a stolen admin session cannot publish system folders.
	ShareRoots []string
	// DAV, when set, serves WebDAV under /dav/ behind the same security
	// layers, with transfer idle timeouts.
	DAV http.Handler
	// Info describes the server on the sign-in page.
	Info ServerInfo
	// UI, when set, serves the web interface at every path the API does not
	// use.
	UI http.Handler
	// ShareCreated, when set, is called after an administrator creates a
	// share, so its size can be measured without waiting for the next scan.
	ShareCreated func()
}

// DefaultConfig accepts files up to 16 GiB and drops transfers idle for two
// minutes.
var DefaultConfig = Config{
	MaxUploadBytes:      16 << 30,
	SessionTTL:          accounts.DefaultConfig.SessionTTL,
	TransferIdleTimeout: 2 * time.Minute,
}

// Server holds what the handlers need.
type Server struct {
	acc     *accounts.Service
	st      *store.Store
	audit   *audit.Log
	cfg     Config
	log     *slog.Logger
	grants  linkGrants
	uploads busyUploads
}

// New returns a Server.
func New(acc *accounts.Service, st *store.Store, auditLog *audit.Log, cfg Config, log *slog.Logger) *Server {
	return &Server{acc: acc, st: st, audit: auditLog, cfg: cfg, log: log}
}

// record writes an audit event for the request. A failure to record does not
// fail the request; it is logged, since a full disk must not lock everyone
// out.
func (s *Server) record(r *http.Request, who accounts.Identity, action, target, outcome, detail string) {
	e := audit.Event{ActorID: who.ID, Actor: who.Name, Action: action, Target: target, Outcome: outcome, Detail: detail}
	if ip := clientIP(r); ip.IsValid() {
		e.IP = ip.String()
	}
	if err := s.audit.Record(r.Context(), e); err != nil {
		s.log.Error("audit record failed", "action", action, "err", err)
	}
}

// outcomeOf names the audit outcome of an operation's error.
func outcomeOf(err error) string {
	switch {
	case err == nil:
		return audit.OK
	case errors.Is(err, accounts.ErrInvalidCredentials), errors.Is(err, accounts.ErrInvalidPasskey),
		errors.Is(err, accounts.ErrSecondFactorRequired), errors.As(err, new(*accounts.RateLimitedError)):
		return audit.Denied
	}
	return audit.Failed
}

// Short requests must finish their body and response within this time;
// transfers set their own.
const shortDeadline = 30 * time.Second

// Handler returns the API with its security layers: response headers, a
// cross-origin check on every state-changing request, and per-request
// deadlines.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	short := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, withDeadline(shortDeadline, h))
	}

	short("POST /api/login", s.handleLogin)
	short("POST /api/logout", s.handleLogout)
	short("GET /api/server", s.handleServer)
	short("POST /api/passkeys/login/begin", s.handlePasskeyLoginBegin)
	short("POST /api/passkeys/login/finish", s.handlePasskeyLoginFinish)

	short("GET /api/me", s.authed(s.handleMe))
	short("GET /api/overview", s.authed(s.handleOverview))
	short("POST /api/me/password", s.authed(s.handleChangePassword))
	short("GET /api/me/totp", s.authed(s.handleTOTPStatus))
	short("POST /api/me/totp/begin", s.authed(s.handleTOTPBegin))
	short("POST /api/me/totp/confirm", s.authed(s.handleTOTPConfirm))
	short("POST /api/me/totp/disable", s.authed(s.handleTOTPDisable))
	short("GET /api/me/passkeys", s.authed(s.handlePasskeyList))
	short("POST /api/me/passkeys/begin", s.authed(s.handlePasskeyRegisterBegin))
	short("POST /api/me/passkeys/finish", s.authed(s.handlePasskeyRegisterFinish))
	short("POST /api/me/passkeys/{id}/delete", s.authed(s.handlePasskeyDelete))

	short("GET /api/shares", s.authed(s.handleShares))
	short("GET /api/shares/{share}/list/{path...}", s.authed(s.handleList))
	short("POST /api/shares/{share}/mkdir", s.authed(s.handleMkdir))
	short("POST /api/shares/{share}/move", s.authed(s.handleMove))
	short("DELETE /api/shares/{share}/files/{path...}", s.authed(s.handleDelete))
	// Transfers can take hours, so instead of a fixed deadline they are cut
	// only when no byte moves for TransferIdleTimeout.
	idle := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, withIdleTimeout(s.cfg.TransferIdleTimeout, h))
	}
	idle("GET /api/shares/{share}/download/{path...}", s.authed(s.handleDownload))
	idle("PUT /api/shares/{share}/files/{path...}", s.authed(s.handleUpload))

	short("POST /api/shares/{share}/uploads", s.authed(s.handleUploadStart))
	short("GET /api/uploads/{id}", s.authed(s.handleUploadStatus))
	idle("PATCH /api/uploads/{id}", s.authed(s.handleUploadChunk))
	short("DELETE /api/uploads/{id}", s.authed(s.handleUploadCancel))

	short("POST /api/shares/{share}/links", s.authed(s.handleLinkCreate))
	short("GET /api/shares/{share}/links", s.authed(s.handleLinkList))
	short("POST /api/shares/{share}/links/{id}/revoke", s.authed(s.handleLinkRevoke))
	short("GET /api/public/{token}", s.handlePublicInfo)
	short("POST /api/public/{token}/unlock", s.handlePublicUnlock)
	short("GET /api/public/{token}/list/{path...}", s.handlePublicList)
	idle("GET /api/public/{token}/download/{path...}", s.handlePublicDownload)
	idle("PUT /api/public/{token}/files/{name}", s.handlePublicUpload)

	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, session)) {
		short(pattern, s.authed(s.adminOnly(h)))
	}
	admin("GET /api/admin/users", s.handleAdminUsers)
	admin("POST /api/admin/users", s.handleAdminUserCreate)
	admin("POST /api/admin/users/{id}/disable", s.handleAdminUserDisable)
	admin("POST /api/admin/users/{id}/enable", s.handleAdminUserEnable)
	admin("POST /api/admin/users/{id}/password", s.handleAdminUserPassword)
	admin("DELETE /api/admin/users/{id}", s.handleAdminUserDelete)
	admin("GET /api/admin/groups", s.handleAdminGroups)
	admin("POST /api/admin/groups", s.handleAdminGroupCreate)
	admin("DELETE /api/admin/groups/{id}", s.handleAdminGroupDelete)
	admin("POST /api/admin/groups/{id}/members", s.handleAdminMemberAdd)
	admin("DELETE /api/admin/groups/{id}/members/{user}", s.handleAdminMemberRemove)
	admin("GET /api/admin/shares", s.handleAdminShares)
	admin("POST /api/admin/shares", s.handleAdminShareCreate)
	admin("DELETE /api/admin/shares/{id}", s.handleAdminShareDelete)
	admin("GET /api/admin/shares/{id}/acl", s.handleAdminACL)
	admin("POST /api/admin/shares/{id}/acl", s.handleAdminACLSet)
	admin("POST /api/admin/shares/{id}/acl/remove", s.handleAdminACLRemove)
	admin("GET /api/admin/audit", s.handleAdminAudit)

	short("GET /api/me/sshkeys", s.authed(s.handleSSHKeys))
	short("POST /api/me/sshkeys", s.authed(s.handleSSHKeyAdd))
	short("POST /api/me/sshkeys/{id}/delete", s.authed(s.handleSSHKeyDelete))
	short("GET /api/me/apptokens", s.authed(s.handleAppTokens))
	short("POST /api/me/apptokens", s.authed(s.handleAppTokenCreate))
	short("POST /api/me/apptokens/{id}/delete", s.authed(s.handleAppTokenDelete))

	if s.cfg.DAV != nil {
		mux.Handle("/dav/", withIdleTimeout(s.cfg.TransferIdleTimeout, s.cfg.DAV))
		mux.Handle("/dav", http.RedirectHandler("/dav/", http.StatusMovedPermanently))
	}

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no_such_endpoint", "There is no such API endpoint")
	})
	if s.cfg.UI != nil {
		mux.Handle("/", s.cfg.UI)
	}

	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "cross_origin", "This request came from another site and was blocked")
	}))
	return securityHeaders(cop.Handler(mux))
}

// withDeadline bounds how long reading the request and writing the response
// may take, so a client that trickles bytes cannot hold a connection forever.
func withDeadline(d time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(d)
		_ = rc.SetReadDeadline(deadline)
		_ = rc.SetWriteDeadline(deadline)
		h.ServeHTTP(w, r)
	})
}

// withIdleTimeout pushes the connection's deadlines forward by d whenever
// the request body is read or the response is written, so a transfer may run
// as long as it keeps moving, and a client that stops is dropped after d.
func withIdleTimeout(d time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		extend := func() {
			t := time.Now().Add(d)
			_ = rc.SetReadDeadline(t)
			_ = rc.SetWriteDeadline(t)
		}
		extend()
		r.Body = &idleBody{ReadCloser: r.Body, extend: extend}
		h.ServeHTTP(&idleWriter{ResponseWriter: w, extend: extend}, r)
	})
}

type idleBody struct {
	io.ReadCloser
	extend func()
}

func (b *idleBody) Read(p []byte) (int, error) {
	b.extend()
	return b.ReadCloser.Read(p)
}

type idleWriter struct {
	http.ResponseWriter
	extend func()
}

func (w *idleWriter) Write(p []byte) (int, error) {
	w.extend()
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *idleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// securityHeaders sets the headers every response carries. The content
// security policy allows only this server's own scripts, styles and
// connections, and no framing.
func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "+
			"img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; "+
			"form-action 'self'; frame-ancestors 'none'")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.ServeHTTP(w, r)
	})
}
