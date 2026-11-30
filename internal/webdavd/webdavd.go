// Package webdavd serves the shares over WebDAV, so they can be mounted as a
// drive from Windows Explorer, macOS Finder or Linux (davfs2, GVfs, rclone).
//
// Clients sign in with HTTP Basic: the user name and an app token, never the
// account password, which stays behind passkeys and second factors. Every
// response is a sandboxed, non-rendered download, so a file uploaded here
// cannot run script on the server's origin.
package webdavd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"potatodrive/internal/accounts"
	"potatodrive/internal/audit"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

// Prefix is where the drive is served.
const Prefix = "/dav"

// Handler serves WebDAV.
type Handler struct {
	acc   *accounts.Service
	st    *store.Store
	audit *audit.Log
	log   *slog.Logger
	locks webdav.LockSystem
	// maxUpload caps one uploaded file, as for the HTTPS API.
	maxUpload int64
}

// New returns the WebDAV handler.
func New(acc *accounts.Service, st *store.Store, auditLog *audit.Log, maxUpload int64, log *slog.Logger) *Handler {
	return &Handler{acc: acc, st: st, audit: auditLog, log: log, locks: newBoundedLocks(webdav.NewMemLS()), maxUpload: maxUpload}
}

func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (h *Handler) record(r *http.Request, who accounts.Identity, action, target, outcome string) {
	e := audit.Event{ActorID: who.ID, Actor: who.Name, Action: action, Target: target, Outcome: outcome}
	if ip := clientIP(r); ip.IsValid() {
		e.IP = ip.String()
	}
	if err := h.audit.Record(r.Context(), e); err != nil {
		h.log.Error("audit record failed", "action", action, "err", err)
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	// Whatever is served from here is data, never a page of this site.
	hd.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	hd.Set("X-Content-Type-Options", "nosniff")

	name, token, ok := r.BasicAuth()
	if !ok {
		hd.Set("WWW-Authenticate", `Basic realm="PotatoDrive", charset="UTF-8"`)
		http.Error(w, "Sign in with your user name and an app token", http.StatusUnauthorized)
		return
	}
	who, err := h.acc.AuthenticateAppToken(r.Context(), name, token, clientIP(r))
	var limited *accounts.RateLimitedError
	switch {
	case errors.As(err, &limited):
		hd.Set("Retry-After", strconv.Itoa(max(1, int(limited.RetryAfter/time.Second))))
		http.Error(w, "Too many attempts. Wait a moment and try again", http.StatusTooManyRequests)
		return
	case errors.Is(err, accounts.ErrInvalidCredentials):
		h.record(r, accounts.Identity{Name: name}, "login.dav", "", audit.Denied)
		hd.Set("WWW-Authenticate", `Basic realm="PotatoDrive", charset="UTF-8"`)
		http.Error(w, "The user name or app token is not right", http.StatusUnauthorized)
		return
	case err != nil:
		h.log.Error("webdav sign-in failed", "err", err)
		http.Error(w, "Something went wrong on the server. Try again", http.StatusInternalServerError)
		return
	}

	view := userfs.New(h.st, who.ID)
	defer view.Close()
	dfs := &davFS{fs: view, record: func(action, target, outcome string) { h.record(r, who, action, target, outcome) }}

	// A lock keeps others from writing, so only someone who may write there
	// can take one.
	if r.Method == "LOCK" {
		if _, err := view.Writable(r.Context(), webdavPath(r.URL.Path)); err != nil {
			http.Error(w, "You cannot change this", http.StatusForbidden)
			return
		}
	}
	// The WebDAV handler deletes an existing destination before it moves or
	// copies, so check everything first: a refused move must not cost the
	// file that was at the destination.
	if r.Method == "MOVE" || r.Method == "COPY" {
		if err := checkTransfer(r, view); err != nil {
			h.record(r, who, "dav."+strings.ToLower(r.Method), r.URL.Path, audit.Denied)
			http.Error(w, "You cannot "+strings.ToLower(r.Method)+" this there", http.StatusForbidden)
			return
		}
	}
	// A listing of a whole tree costs a lookup per file; clients walk folder
	// by folder instead (RFC 4918 lets a server refuse infinite depth).
	if r.Method == "PROPFIND" {
		if d := r.Header.Get("Depth"); d != "0" && d != "1" {
			http.Error(w, "Ask for one folder at a time (Depth: 0 or 1)", http.StatusForbidden)
			return
		}
	}
	ctx := r.Context()
	if r.Method == http.MethodPut {
		// The size must be known, so a cut-off upload can be told from a
		// finished one and never replaces the file that was there.
		if r.ContentLength < 0 {
			http.Error(w, "Send the file size with the upload", http.StatusLengthRequired)
			return
		}
		if r.ContentLength > h.maxUpload {
			http.Error(w, "This file is larger than the server accepts", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, h.maxUpload)
		ctx = context.WithValue(ctx, putSizeKey{}, r.ContentLength)
		r = r.WithContext(ctx)
	}

	dav := &webdav.Handler{Prefix: Prefix, FileSystem: dfs, LockSystem: h.locks}
	dav.ServeHTTP(&downloadWriter{ResponseWriter: w, method: r.Method}, r)
}

// checkTransfer checks a MOVE or COPY before anything is touched. A move
// needs write access at both ends, within one share; a copy needs to read
// the source and write the destination.
func checkTransfer(r *http.Request, view *userfs.FS) error {
	u, err := url.Parse(r.Header.Get("Destination"))
	if err != nil || !strings.HasPrefix(u.Path, Prefix+"/") {
		return fs.ErrPermission
	}
	src, dst := webdavPath(r.URL.Path), webdavPath(u.Path)
	to, err := view.Writable(r.Context(), dst)
	if err != nil {
		return err
	}
	if r.Method == "COPY" {
		from, err := view.Resolve(r.Context(), src)
		if err != nil || from.Root {
			return fs.ErrPermission
		}
		return nil
	}
	from, err := view.Writable(r.Context(), src)
	if err != nil {
		return err
	}
	if from.Share.ID != to.Share.ID {
		return userfs.ErrCrossShare
	}
	return nil
}

func webdavPath(urlPath string) string {
	if len(urlPath) >= len(Prefix) {
		return urlPath[len(Prefix):]
	}
	return "/"
}

// downloadWriter makes every GET an attachment of an opaque type, whatever
// type the WebDAV handler guessed from the name or content.
type downloadWriter struct {
	http.ResponseWriter
	method string
	wrote  bool
}

func (d *downloadWriter) WriteHeader(code int) {
	if !d.wrote {
		d.wrote = true
		if (d.method == http.MethodGet || d.method == http.MethodHead) && code < 300 {
			d.Header().Set("Content-Type", "application/octet-stream")
			d.Header().Set("Content-Disposition", "attachment")
		}
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d *downloadWriter) Write(p []byte) (int, error) {
	if !d.wrote {
		d.WriteHeader(http.StatusOK)
	}
	return d.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the real writer.
func (d *downloadWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// davFS adapts a user's view to webdav.FileSystem.
type davFS struct {
	fs     *userfs.FS
	record func(action, target, outcome string)
}

// permission turns the reasons a change is refused into the error WebDAV
// answers with 403.
func permission(err error) error {
	if errors.Is(err, userfs.ErrReadOnly) || errors.Is(err, vfs.ErrInvalidPath) || errors.Is(err, vfs.ErrLink) ||
		errors.Is(err, vfs.ErrRoot) || errors.Is(err, userfs.ErrCrossShare) {
		return fmt.Errorf("%w: %v", fs.ErrPermission, err)
	}
	return err
}

func outcome(err error) string {
	switch {
	case err == nil:
		return audit.OK
	case errors.Is(err, fs.ErrPermission):
		return audit.Denied
	}
	return audit.Failed
}

func place(pl userfs.Place) string { return pl.Share.Name + ":" + pl.Path }

func (d *davFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	info, err := d.fs.Stat(ctx, name)
	return info, permission(err)
}

func (d *davFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	pl, err := d.fs.Writable(ctx, name)
	if err == nil {
		err = pl.FS.Mkdir(pl.Path, 0o755)
	}
	err = permission(err)
	d.record("dav.mkdir", place(pl), outcome(err))
	return err
}

func (d *davFS) RemoveAll(ctx context.Context, name string) error {
	pl, err := d.fs.Writable(ctx, name)
	if err == nil {
		err = pl.FS.RemoveAll(pl.Path)
	}
	err = permission(err)
	d.record("dav.delete", place(pl), outcome(err))
	return err
}

func (d *davFS) Rename(ctx context.Context, oldName, newName string) error {
	src, _, err := d.fs.Rename(ctx, oldName, newName)
	err = permission(err)
	d.record("dav.move", place(src), outcome(err))
	return err
}

const writeFlags = os.O_WRONLY | os.O_RDWR | os.O_CREATE | os.O_TRUNC | os.O_APPEND

// putSizeKey carries the declared size of a PUT body to OpenFile.
type putSizeKey struct{}

// atomicFile receives a PUT into a temporary file and moves it into place on
// Close only if every declared byte arrived, so an interrupted upload leaves
// the old file as it was.
type atomicFile struct {
	*os.File
	pl      userfs.Place
	tmp     string
	want    int64
	written int64
}

func (a *atomicFile) Write(p []byte) (int, error) {
	n, err := a.File.Write(p)
	a.written += int64(n)
	return n, err
}

// ReadFrom counts too: io.Copy prefers it to Write, and the one promoted from
// *os.File would bypass the count.
func (a *atomicFile) ReadFrom(r io.Reader) (int64, error) {
	n, err := a.File.ReadFrom(r)
	a.written += n
	return n, err
}

func (a *atomicFile) Close() error {
	err := a.File.Close()
	if err == nil && a.written == a.want {
		err = userfs.Replace(a.pl.FS, a.tmp, a.pl.Path, true)
		if err == nil {
			return nil
		}
	}
	_ = a.pl.FS.Remove(a.tmp)
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func (d *davFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if flag&writeFlags != 0 {
		pl, err := d.fs.Writable(ctx, name)
		if err != nil {
			err = permission(err)
			d.record("dav.write", name, outcome(err))
			return nil, err
		}
		// A PUT replaces the whole file: write it aside and swap it in.
		if size, ok := ctx.Value(putSizeKey{}).(int64); ok && flag&os.O_TRUNC != 0 {
			if info, err := pl.FS.Stat(pl.Path); err == nil && info.IsDir() {
				return nil, fmt.Errorf("%w: a folder has that name", fs.ErrPermission)
			}
			tmp := userfs.NewTempName(pl.Path)
			f, err := pl.FS.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
			err = permission(err)
			d.record("dav.write", place(pl), outcome(err))
			if err != nil {
				return nil, err
			}
			return &atomicFile{File: f, pl: pl, tmp: tmp, want: size}, nil
		}
		// O_APPEND would conflict with the handler's own offsets.
		f, err := pl.FS.OpenFile(pl.Path, flag&^os.O_APPEND, 0o644)
		err = permission(err)
		d.record("dav.write", place(pl), outcome(err))
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	pl, err := d.fs.Resolve(ctx, name)
	if err != nil {
		return nil, permission(err)
	}
	if pl.Root {
		return &dirFile{fs: d.fs, ctx: ctx, name: "/", info: userfs.RootInfo{}}, nil
	}
	if pl.Path == "." {
		return &dirFile{fs: d.fs, ctx: ctx, name: name, info: userfs.ShareInfo{Share: pl.Share}}, nil
	}
	info, err := pl.FS.Stat(pl.Path)
	if err != nil {
		return nil, permission(err)
	}
	if info.IsDir() {
		return &dirFile{fs: d.fs, ctx: ctx, name: name, info: info}, nil
	}
	f, err := pl.FS.Open(pl.Path)
	if err != nil {
		return nil, permission(err)
	}
	return f, nil
}

// dirFile is an open folder: it can be listed and described, not read.
type dirFile struct {
	fs   *userfs.FS
	ctx  context.Context
	name string
	info fs.FileInfo

	list []fs.FileInfo
	pos  int
	read bool
}

var errIsDir = errors.New("webdavd: is a folder")

func (f *dirFile) Close() error                   { return nil }
func (f *dirFile) Read([]byte) (int, error)       { return 0, errIsDir }
func (f *dirFile) Write([]byte) (int, error)      { return 0, errIsDir }
func (f *dirFile) Seek(int64, int) (int64, error) { return 0, errIsDir }
func (f *dirFile) Stat() (fs.FileInfo, error)     { return f.info, nil }
func (f *dirFile) Readdir(count int) ([]fs.FileInfo, error) {
	if !f.read {
		list, err := f.fs.List(f.ctx, f.name)
		if err != nil {
			return nil, permission(err)
		}
		f.list, f.read = list, true
	}
	rest := f.list[f.pos:]
	if count <= 0 {
		f.pos = len(f.list)
		return rest, nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	n := min(count, len(rest))
	f.pos += n
	return rest[:n], nil
}

// boundedLocks caps the number of live WebDAV locks and their length, so
// lock requests cannot grow memory without end.
type boundedLocks struct {
	webdav.LockSystem
	mu      sync.Mutex
	expires map[string]time.Time
}

const (
	maxLocks        = 10_000
	maxLockDuration = time.Hour
)

var errTooManyLocks = errors.New("webdavd: too many locks")

func newBoundedLocks(inner webdav.LockSystem) *boundedLocks {
	return &boundedLocks{LockSystem: inner, expires: make(map[string]time.Time)}
}

func capDuration(d time.Duration) time.Duration {
	if d <= 0 || d > maxLockDuration {
		return maxLockDuration
	}
	return d
}

func (b *boundedLocks) Create(now time.Time, details webdav.LockDetails) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for tok, exp := range b.expires {
		if !now.Before(exp) {
			delete(b.expires, tok)
		}
	}
	if len(b.expires) >= maxLocks {
		return "", errTooManyLocks
	}
	details.Duration = capDuration(details.Duration)
	tok, err := b.LockSystem.Create(now, details)
	if err == nil {
		b.expires[tok] = now.Add(details.Duration)
	}
	return tok, err
}

func (b *boundedLocks) Refresh(now time.Time, token string, duration time.Duration) (webdav.LockDetails, error) {
	duration = capDuration(duration)
	ld, err := b.LockSystem.Refresh(now, token, duration)
	if err == nil {
		b.mu.Lock()
		b.expires[token] = now.Add(duration)
		b.mu.Unlock()
	}
	return ld, err
}

func (b *boundedLocks) Unlock(now time.Time, token string) error {
	err := b.LockSystem.Unlock(now, token)
	b.mu.Lock()
	delete(b.expires, token)
	b.mu.Unlock()
	return err
}
