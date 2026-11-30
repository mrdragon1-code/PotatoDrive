package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

type shareJSON struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Level string `json:"level"`
}

func (s *Server) handleShares(w http.ResponseWriter, r *http.Request, sess session) {
	list, err := s.st.SharesOf(r.Context(), sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]shareJSON, len(list))
	for i, sa := range list {
		out[i] = shareJSON{ID: sa.Share.ID, Name: sa.Share.Name, Level: sa.Level.String()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

// openShare opens the share named in the URL if the caller has at least need
// in it. A share the caller cannot see answers exactly like one that does not
// exist, so share names do not leak. The caller must Close the result.
func (s *Server) openShare(w http.ResponseWriter, r *http.Request, sess session, need acl.Level) (*vfs.FS, acl.Level, bool) {
	sh, err := s.st.ShareByName(r.Context(), r.PathValue("share"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "share_not_found", "There is no share with that name, or it is not shared with you")
		return nil, acl.None, false
	}
	if err != nil {
		s.fail(w, r, err)
		return nil, acl.None, false
	}
	level, err := s.st.ShareLevel(r.Context(), sess.who.ID, sh.ID)
	if err != nil {
		s.fail(w, r, err)
		return nil, acl.None, false
	}
	if level == acl.None {
		writeError(w, http.StatusNotFound, "share_not_found", "There is no share with that name, or it is not shared with you")
		return nil, acl.None, false
	}
	if !level.Allows(need) {
		if need == acl.Admin {
			writeError(w, http.StatusForbidden, "not_share_admin", "Only people who manage this share can do that")
		} else {
			writeError(w, http.StatusForbidden, "read_only", "You can view this share but not change it")
		}
		return nil, acl.None, false
	}
	fsys, err := vfs.Open(sh.Root)
	if err != nil {
		s.log.Error("share root unavailable", "share", sh.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, "share_unavailable", "This share's folder cannot be reached on the server. Ask an administrator")
		return nil, acl.None, false
	}
	return fsys, level, true
}

type entryJSON struct {
	Name     string    `json:"name"`
	Dir      bool      `json:"dir"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// staleUploadAge is when a temporary upload file is taken to be left over
// from an upload that died with the server, rather than one in progress.
const staleUploadAge = 24 * time.Hour

// sweepStaleUploads removes leftover temporary upload files from one listed
// directory. Doing it here keeps the cost bounded to folders people open,
// instead of walking whole shares at start-up.
func sweepStaleUploads(fsys *vfs.FS, dir string, entries []fs.DirEntry, now time.Time) {
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), userfs.TempPrefix) || e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > staleUploadAge {
			_ = fsys.Remove(path.Join(dir, e.Name()))
		}
	}
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, sess session) {
	name, err := userfs.CleanPath(r.PathValue("path"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fsys, level, ok := s.openShare(w, r, sess, acl.Read)
	if !ok {
		return
	}
	defer fsys.Close()
	entries, err := fsys.ReadDir(name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sweepStaleUploads(fsys, name, entries, time.Now())
	entries = userfs.Visible(entries)
	out := make([]entryJSON, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue // removed while listing
		}
		size := info.Size()
		if e.IsDir() {
			size = 0
		}
		out = append(out, entryJSON{Name: e.Name(), Dir: e.IsDir(), Size: size, Modified: info.ModTime().UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"level": level.String(), "entries": out})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, sess session) {
	name, err := userfs.CleanPath(r.PathValue("path"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Read)
	if !ok {
		return
	}
	defer fsys.Close()
	f, err := fsys.Open(name)
	s.record(r, sess.who, "file.download", fileTarget(r, name), outcomeOf(err), "")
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
	serveFile(w, r, f, info, path.Base(name))
}

// serveFile sends an open file as a download. Files are never rendered by the
// browser as part of this site: they are always an attachment, of an opaque
// type, in a sandbox with no script, so an uploaded HTML or SVG file cannot
// run code here. Range requests are supported.
func serveFile(w http.ResponseWriter, r *http.Request, f io.ReadSeeker, info fs.FileInfo, name string) {
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "private, no-cache")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, sess session) {
	target, err := userfs.CleanPath(r.PathValue("path"))
	if err == nil && target == "." {
		err = vfs.ErrRoot
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Write)
	if !ok {
		return
	}
	defer fsys.Close()
	overwrite := r.URL.Query().Get("overwrite") == "1"
	detail := "new"
	if overwrite {
		detail = "overwrite"
	}
	info, ok := s.receiveUpload(w, r, fsys, target, overwrite, func(err error) {
		s.record(r, sess.who, "file.upload", fileTarget(r, target), outcomeOf(err), detail)
	})
	if ok {
		writeJSON(w, http.StatusCreated, entryJSON{Name: path.Base(target), Size: info.Size(), Modified: info.ModTime().UTC()})
	}
}

// receiveUpload streams the request body into target. It writes to a
// temporary file next to the target and renames it into place, so a failed
// or cut-off upload never leaves a half-written file under the real name.
// committed is called with the outcome of the final rename, for the audit
// log. On failure it answers the request itself and returns false; on
// success the caller answers.
func (s *Server) receiveUpload(w http.ResponseWriter, r *http.Request, fsys *vfs.FS, target string, overwrite bool, committed func(error)) (fs.FileInfo, bool) {
	if r.ContentLength > s.cfg.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "This file is larger than the server accepts")
		return nil, false
	}
	existing, err := fsys.Stat(target)
	switch {
	case err == nil && existing.IsDir():
		writeError(w, http.StatusConflict, "is_directory", "A folder with that name already exists")
		return nil, false
	case err == nil && !overwrite:
		writeError(w, http.StatusConflict, "exists", "A file with that name already exists")
		return nil, false
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		s.fail(w, r, err)
		return nil, false
	}

	tmp := path.Join(path.Dir(target), userfs.TempPrefix+randomHex(8))
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	done := false
	defer func() {
		if !done {
			_ = f.Close()
			_ = fsys.Remove(tmp)
		}
	}()
	written, err := io.Copy(f, http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "This file is larger than the server accepts")
			return nil, false
		}
		s.log.Warn("upload interrupted", "err", err)
		writeError(w, http.StatusBadRequest, "upload_interrupted", "The upload stopped before the whole file arrived. Try again")
		return nil, false
	}
	if r.ContentLength >= 0 && written != r.ContentLength {
		writeError(w, http.StatusBadRequest, "upload_interrupted", "The upload stopped before the whole file arrived. Try again")
		return nil, false
	}
	if err := f.Sync(); err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	if err := f.Close(); err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	err = userfs.Replace(fsys, tmp, target, overwrite)
	committed(err)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	done = true
	info, err := fsys.Stat(target)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	return info, true
}

// fileTarget names a file in the audit log as share:path.
func fileTarget(r *http.Request, name string) string { return r.PathValue("share") + ":" + name }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Path string `json:"path"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	name, err := userfs.CleanPath(req.Path)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Write)
	if !ok {
		return
	}
	defer fsys.Close()
	err = fsys.Mkdir(name, 0o755)
	s.record(r, sess.who, "file.mkdir", fileTarget(r, name), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	from, err := userfs.CleanPath(req.From)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	to, err := userfs.CleanPath(req.To)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if strings.HasPrefix(to+"/", from+"/") {
		writeError(w, http.StatusBadRequest, "move_into_itself", "A folder cannot be moved into itself")
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Write)
	if !ok {
		return
	}
	defer fsys.Close()
	err = fsys.Rename(from, to)
	s.record(r, sess.who, "file.move", fileTarget(r, from), outcomeOf(err), "to "+to)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDelete removes a file or an empty folder. A folder with content is
// only removed with ?recursive=1, so a slip cannot wipe a tree.
func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, sess session) {
	name, err := userfs.CleanPath(r.PathValue("path"))
	if err == nil && name == "." {
		err = vfs.ErrRoot
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Write)
	if !ok {
		return
	}
	defer fsys.Close()
	info, err := fsys.Stat(name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if info.IsDir() && r.URL.Query().Get("recursive") != "1" {
		entries, err := fsys.ReadDir(name)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if len(userfs.Visible(entries)) > 0 {
			writeError(w, http.StatusConflict, "folder_not_empty", "This folder is not empty. Confirm to delete it with everything inside")
			return
		}
	}
	err = fsys.RemoveAll(name)
	s.record(r, sess.who, "file.delete", fileTarget(r, name), outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
