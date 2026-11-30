package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/auth"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

const (
	// maxLinkLifetime bounds how far ahead a link may expire.
	maxLinkLifetime = 365 * 24 * time.Hour
	// grantTTL is how long unlocking a password-protected link lasts.
	grantTTL = time.Hour
	// maxGrants bounds the memory unlocked links can use.
	maxGrants = 10_000

	// Upload link quotas: the default when the creator names none, and the
	// most a link may allow.
	defaultLinkUploadMiB   = 1024
	defaultLinkUploadFiles = 100
	maxLinkUploadMiB       = 1 << 20
	maxLinkUploadFiles     = 100_000
)

// linkGrants remembers which browsers unlocked which password-protected
// links. The browser holds only a random value in a cookie.
type linkGrants struct {
	mu sync.Mutex
	m  map[string]grant
}

type grant struct {
	linkID  int64
	expires time.Time
}

func (g *linkGrants) add(linkID int64, now time.Time) (string, bool) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = make(map[string]grant)
	}
	if len(g.m) >= maxGrants {
		for k, v := range g.m {
			if !now.Before(v.expires) {
				delete(g.m, k)
			}
		}
		if len(g.m) >= maxGrants {
			return "", false
		}
	}
	g.m[id] = grant{linkID: linkID, expires: now.Add(grantTTL)}
	return id, true
}

// sweep drops expired grants.
func (g *linkGrants) sweep(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.m {
		if !now.Before(v.expires) {
			delete(g.m, k)
		}
	}
}

// SweepGrants forgets unlocked links whose hour has passed, so the table does
// not stay full of dead entries. The server runs it periodically.
func (s *Server) SweepGrants(now time.Time) { s.grants.sweep(now) }

func (g *linkGrants) valid(id string, linkID int64, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.m[id]
	return ok && v.linkID == linkID && now.Before(v.expires)
}

func grantCookie(linkID int64) string { return "__Host-pd_link_" + strconv.FormatInt(linkID, 10) }

// --- managing links (signed-in users with admin level in the share) ---

type linkJSON struct {
	ID          int64      `json:"id"`
	Token       string     `json:"token,omitempty"` // only when just created
	Path        string     `json:"path"`
	Kind        string     `json:"kind"`
	HasPassword bool       `json:"hasPassword"`
	ExpiresAt   *time.Time `json:"expiresAt"`
	// MaxDownloads limits requests that send file content, not files: a
	// resumed download and each file taken from a shared folder count.
	MaxDownloads   int64     `json:"maxDownloads"`
	Downloads      int64     `json:"downloads"`
	MaxUploadBytes int64     `json:"maxUploadBytes"`
	MaxUploadFiles int64     `json:"maxUploadFiles"`
	UploadedBytes  int64     `json:"uploadedBytes"`
	UploadedFiles  int64     `json:"uploadedFiles"`
	Revoked        bool      `json:"revoked"`
	CreatedBy      string    `json:"createdBy"`
	CreatedAt      time.Time `json:"createdAt"`
}

func linkOf(l store.ShareLink, creator string) linkJSON {
	out := linkJSON{ID: l.ID, Path: l.Path, Kind: l.Kind, HasPassword: l.PasswordHash != "",
		MaxDownloads: l.MaxDownloads, Downloads: l.Downloads,
		MaxUploadBytes: l.MaxUploadBytes, MaxUploadFiles: l.MaxUploadFiles,
		UploadedBytes: l.UploadedBytes, UploadedFiles: l.UploadedFiles,
		Revoked: l.Revoked, CreatedBy: creator, CreatedAt: l.CreatedAt}
	if !l.ExpiresAt.IsZero() {
		out.ExpiresAt = &l.ExpiresAt
	}
	return out
}

// shareForLinks returns the share named in the URL if the caller may manage
// its links, answering the request otherwise.
func (s *Server) shareForLinks(w http.ResponseWriter, r *http.Request, sess session) (store.Share, *vfs.FS, bool) {
	fsys, _, ok := s.openShare(w, r, sess, acl.Admin)
	if !ok {
		return store.Share{}, nil, false
	}
	sh, err := s.st.ShareByName(r.Context(), r.PathValue("share"))
	if err != nil {
		_ = fsys.Close()
		s.fail(w, r, err)
		return store.Share{}, nil, false
	}
	return sh, fsys, true
}

func (s *Server) handleLinkCreate(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Path           string `json:"path"`
		Kind           string `json:"kind"`
		Password       string `json:"password"`
		ExpiresInHours int64  `json:"expiresInHours"`
		MaxDownloads   int64  `json:"maxDownloads"`
		MaxUploadMiB   int64  `json:"maxUploadMiB"`
		MaxUploadFiles int64  `json:"maxUploadFiles"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Kind == "" {
		req.Kind = store.LinkDownload
	}
	if req.Kind != store.LinkDownload && req.Kind != store.LinkUpload {
		writeError(w, http.StatusBadRequest, "bad_kind", "Choose a download or an upload link")
		return
	}
	lifetime := time.Duration(req.ExpiresInHours) * time.Hour
	if req.ExpiresInHours < 0 || lifetime > maxLinkLifetime {
		writeError(w, http.StatusBadRequest, "bad_expiry", "Choose an expiry of up to one year")
		return
	}
	if req.MaxDownloads < 0 || (req.Kind == store.LinkUpload && req.MaxDownloads != 0) {
		writeError(w, http.StatusBadRequest, "bad_limit", "A download limit must be zero or more, and only applies to download links")
		return
	}
	if req.Kind == store.LinkDownload && (req.MaxUploadMiB != 0 || req.MaxUploadFiles != 0) {
		writeError(w, http.StatusBadRequest, "bad_limit", "An upload quota only applies to upload links")
		return
	}
	if req.Kind == store.LinkUpload {
		// Every upload link has a quota; these are the defaults.
		if req.MaxUploadMiB == 0 {
			req.MaxUploadMiB = defaultLinkUploadMiB
		}
		if req.MaxUploadFiles == 0 {
			req.MaxUploadFiles = defaultLinkUploadFiles
		}
		if req.MaxUploadMiB < 0 || req.MaxUploadMiB > maxLinkUploadMiB || req.MaxUploadFiles < 0 || req.MaxUploadFiles > maxLinkUploadFiles {
			writeError(w, http.StatusBadRequest, "bad_limit", "Choose an upload quota of up to 1 TiB and 100000 files")
			return
		}
	}
	target, err := userfs.CleanPath(req.Path)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sh, fsys, ok := s.shareForLinks(w, r, sess)
	if !ok {
		return
	}
	defer fsys.Close()
	info, err := fsys.Stat(target)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Kind == store.LinkUpload && !info.IsDir() {
		writeError(w, http.StatusBadRequest, "not_a_folder", "An upload link must point to a folder")
		return
	}

	l := store.ShareLink{ShareID: sh.ID, Path: target, Kind: req.Kind, CreatedBy: sess.who.ID, MaxDownloads: req.MaxDownloads,
		MaxUploadBytes: req.MaxUploadMiB << 20, MaxUploadFiles: req.MaxUploadFiles}
	if req.Password != "" {
		if l.PasswordHash, err = s.acc.HashLinkPassword(r.Context(), req.Password); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if lifetime > 0 {
		l.ExpiresAt = time.Now().Add(lifetime).UTC().Truncate(time.Second)
	}
	token, hash, err := auth.NewSessionToken()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	l.TokenHash = hash
	l, err = s.st.CreateShareLink(r.Context(), l)
	s.record(r, sess.who, "link.create", fileTarget(r, target), outcomeOf(err), req.Kind)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := linkOf(l, sess.who.Name)
	out.Token = token
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleLinkList(w http.ResponseWriter, r *http.Request, sess session) {
	sh, fsys, ok := s.shareForLinks(w, r, sess)
	if !ok {
		return
	}
	_ = fsys.Close()
	links, err := s.st.ShareLinksOf(r.Context(), sh.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names := map[int64]string{}
	out := make([]linkJSON, len(links))
	for i, l := range links {
		if _, ok := names[l.CreatedBy]; !ok {
			names[l.CreatedBy] = s.userTarget(r, l.CreatedBy)
		}
		out[i] = linkOf(l, names[l.CreatedBy])
	}
	writeJSON(w, http.StatusOK, map[string]any{"links": out})
}

func (s *Server) handleLinkRevoke(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	sh, fsys, ok := s.shareForLinks(w, r, sess)
	if !ok {
		return
	}
	_ = fsys.Close()
	err := s.st.RevokeShareLink(r.Context(), sh.ID, id)
	s.record(r, sess.who, "link.revoke", sh.Name+":#"+strconv.FormatInt(id, 10), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- using links (anyone holding the token) ---

// publicLink is a link that may be used right now.
type publicLink struct {
	link  store.ShareLink
	share store.Share
	fsys  *vfs.FS
	who   accounts.Identity // how the link appears in the audit log
}

func linkNotFound(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "link_not_found", "This link does not work. It may have expired or been turned off")
}

// openLink resolves the token in the URL. A link that does not exist, was
// revoked, has expired, or whose creator lost the access it relies on answers
// the same way. Unless unlockedOnly is false, a password-protected link also
// needs a grant cookie from unlocking it. The caller must Close pl.fsys.
func (s *Server) openLink(w http.ResponseWriter, r *http.Request, unlockedOnly bool) (*publicLink, bool) {
	hash, ok := auth.SessionTokenHash(r.PathValue("token"))
	if !ok {
		linkNotFound(w)
		return nil, false
	}
	l, err := s.st.ShareLinkByToken(r.Context(), hash)
	if errors.Is(err, store.ErrNotFound) {
		linkNotFound(w)
		return nil, false
	}
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	now := time.Now()
	if l.Revoked || (!l.ExpiresAt.IsZero() && !now.Before(l.ExpiresAt)) {
		linkNotFound(w)
		return nil, false
	}
	need := acl.Read
	if l.Kind == store.LinkUpload {
		need = acl.Write
	}
	level, err := s.st.ShareLevel(r.Context(), l.CreatedBy, l.ShareID)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	if !level.Allows(need) {
		linkNotFound(w)
		return nil, false
	}
	if unlockedOnly && l.PasswordHash != "" {
		c, err := r.Cookie(grantCookie(l.ID))
		if err != nil || !s.grants.valid(c.Value, l.ID, now) {
			writeError(w, http.StatusUnauthorized, "link_locked", "Enter the password for this link")
			return nil, false
		}
	}
	sh, err := s.st.ShareByID(r.Context(), l.ShareID)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	fsys, err := vfs.Open(sh.Root)
	if err != nil {
		s.log.Error("share root unavailable", "share", sh.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, "share_unavailable", "The shared folder cannot be reached right now. Try again later")
		return nil, false
	}
	return &publicLink{link: l, share: sh, fsys: fsys,
		who: accounts.Identity{Name: "link#" + strconv.FormatInt(l.ID, 10)}}, true
}

// within joins a client path to the link's own path. A link to a file only
// reaches that file.
func (pl *publicLink) within(raw string, isDir bool) (string, error) {
	sub, err := userfs.CleanPath(raw)
	if err != nil {
		return "", err
	}
	if sub == "." {
		return pl.link.Path, nil
	}
	if !isDir {
		return "", fs.ErrNotExist
	}
	if pl.link.Path == "." {
		return sub, nil
	}
	return pl.link.Path + "/" + sub, nil
}

func (pl *publicLink) target(name string) string { return pl.share.Name + ":" + name }

func (s *Server) handlePublicInfo(w http.ResponseWriter, r *http.Request) {
	pl, ok := s.openLink(w, r, false)
	if !ok {
		return
	}
	defer pl.fsys.Close()
	out := map[string]any{"kind": pl.link.Kind, "passwordRequired": pl.link.PasswordHash != ""}
	if !pl.link.ExpiresAt.IsZero() {
		out["expiresAt"] = pl.link.ExpiresAt
	}
	unlocked := pl.link.PasswordHash == ""
	if !unlocked {
		if c, err := r.Cookie(grantCookie(pl.link.ID)); err == nil {
			unlocked = s.grants.valid(c.Value, pl.link.ID, time.Now())
		}
	}
	out["unlocked"] = unlocked
	// Nothing about the content is shown before the password.
	if unlocked {
		info, err := pl.fsys.Stat(pl.link.Path)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		name := path.Base(pl.link.Path)
		if pl.link.Path == "." {
			name = pl.share.Name
		}
		out["name"], out["dir"] = name, info.IsDir()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePublicUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	pl, ok := s.openLink(w, r, false)
	if !ok {
		return
	}
	defer pl.fsys.Close()
	if pl.link.PasswordHash == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	err := s.acc.CheckLinkPassword(r.Context(), pl.link.ID, pl.link.PasswordHash, req.Password, clientIP(r))
	s.record(r, pl.who, "link.unlock", pl.target(pl.link.Path), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, ok := s.grants.add(pl.link.ID, time.Now())
	if !ok {
		s.fail(w, r, accounts.ErrBusy)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: grantCookie(pl.link.ID), Value: id, Path: "/", MaxAge: int(grantTTL / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePublicList(w http.ResponseWriter, r *http.Request) {
	pl, ok := s.openLink(w, r, true)
	if !ok {
		return
	}
	defer pl.fsys.Close()
	if pl.link.Kind != store.LinkDownload {
		linkNotFound(w) // a file drop never shows what is in it
		return
	}
	root, err := pl.fsys.Stat(pl.link.Path)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !root.IsDir() {
		linkNotFound(w) // a link to one file has nothing to list
		return
	}
	name, err := pl.within(r.PathValue("path"), root.IsDir())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	entries, err := pl.fsys.ReadDir(name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	entries = userfs.Visible(entries)
	out := make([]entryJSON, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		size := info.Size()
		if e.IsDir() {
			size = 0
		}
		out = append(out, entryJSON{Name: e.Name(), Dir: e.IsDir(), Size: size, Modified: info.ModTime().UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

func (s *Server) handlePublicDownload(w http.ResponseWriter, r *http.Request) {
	pl, ok := s.openLink(w, r, true)
	if !ok {
		return
	}
	defer pl.fsys.Close()
	if pl.link.Kind != store.LinkDownload {
		linkNotFound(w)
		return
	}
	root, err := pl.fsys.Stat(pl.link.Path)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name, err := pl.within(r.PathValue("path"), root.IsDir())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f, err := pl.fsys.Open(name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Every request that sends file content counts, ranges included: the
	// server cannot tell a resumed download from a fresh one, and not counting
	// ranges would let "bytes=1-" read the file without limit. HEAD sends none.
	if r.Method != http.MethodHead {
		allowed, err := s.st.CountLinkDownload(r.Context(), pl.link.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !allowed {
			s.record(r, pl.who, "link.download", pl.target(name), audit.Denied, "limit reached")
			writeError(w, http.StatusGone, "link_used_up", "This link has reached its download limit")
			return
		}
	}
	s.record(r, pl.who, "link.download", pl.target(name), audit.OK, "")
	serveFile(w, r, f, info, path.Base(name))
}

func (s *Server) handlePublicUpload(w http.ResponseWriter, r *http.Request) {
	pl, ok := s.openLink(w, r, true)
	if !ok {
		return
	}
	defer pl.fsys.Close()
	if pl.link.Kind != store.LinkUpload {
		linkNotFound(w)
		return
	}
	name, err := userfs.CleanPath(r.PathValue("name"))
	if err == nil && (name == "." || strings.Contains(name, "/")) {
		err = vfs.ErrInvalidPath // a file drop takes plain file names only
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	target := name
	if pl.link.Path != "." {
		target = pl.link.Path + "/" + name
	}
	// The size must be known up front so it can be booked against the link's
	// quota before a byte is written.
	if r.ContentLength < 0 {
		writeError(w, http.StatusLengthRequired, "length_required", "Send the file size with the upload")
		return
	}
	booked, err := s.st.ReserveLinkUpload(r.Context(), pl.link.ID, r.ContentLength)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !booked {
		s.record(r, pl.who, "link.upload", pl.target(target), audit.Denied, "quota reached")
		writeError(w, http.StatusInsufficientStorage, "link_quota_reached", "This link cannot take more files. Ask the person who shared it")
		return
	}
	// Files dropped through a link never replace anything.
	info, ok := s.receiveUpload(w, r, pl.fsys, target, false, func(err error) {
		s.record(r, pl.who, "link.upload", pl.target(target), outcomeOf(err), "")
	})
	if !ok {
		if err := s.st.ReleaseLinkUpload(context.WithoutCancel(r.Context()), pl.link.ID, r.ContentLength); err != nil {
			s.log.Error("could not release link quota", "link", pl.link.ID, "err", err)
		}
		return
	}
	writeJSON(w, http.StatusCreated, entryJSON{Name: name, Size: info.Size(), Modified: info.ModTime().UTC()})
}
