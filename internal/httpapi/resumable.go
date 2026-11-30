package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"sync"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

// A resumable upload is started with its final size, then sent in pieces.
// Each piece names the offset it continues from (the Upload-Offset header),
// which must equal what the server already holds; a client that lost track
// asks with GET and continues from there. When the last byte arrives the
// file is moved into place like a normal upload.

// staleUploadAfter is when an unfinished resumable upload is given up.
const staleUploadAfter = 24 * time.Hour

// busyUploads keeps two requests from writing one upload at the same time.
type busyUploads struct {
	mu sync.Mutex
	m  map[string]bool
}

func (b *busyUploads) take(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = make(map[string]bool)
	}
	if b.m[id] {
		return false
	}
	b.m[id] = true
	return true
}

func (b *busyUploads) release(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, id)
}

type uploadJSON struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Offset int64  `json:"offset"`
}

func (s *Server) handleUploadStart(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Path      string `json:"path"`
		Size      int64  `json:"size"`
		Overwrite bool   `json:"overwrite"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	target, err := userfs.CleanPath(req.Path)
	if err == nil && target == "." {
		err = vfs.ErrRoot
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Size < 0 || req.Size > s.cfg.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "This file is larger than the server accepts")
		return
	}
	fsys, _, ok := s.openShare(w, r, sess, acl.Write)
	if !ok {
		return
	}
	defer fsys.Close()
	existing, err := fsys.Stat(target)
	switch {
	case err == nil && existing.IsDir():
		writeError(w, http.StatusConflict, "is_directory", "A folder with that name already exists")
		return
	case err == nil && !req.Overwrite:
		writeError(w, http.StatusConflict, "exists", "A file with that name already exists")
		return
	case err != nil && !errors.Is(err, os.ErrNotExist):
		s.fail(w, r, err)
		return
	}
	sh, err := s.st.ShareByName(r.Context(), r.PathValue("share"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tmp := path.Join(path.Dir(target), userfs.TempPrefix+randomHex(8))
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = f.Close()
	u, err := s.st.CreateUpload(r.Context(), store.Upload{
		ID: randomHex(16), UserID: sess.who.ID, ShareID: sh.ID, Target: target, Tmp: tmp, Size: req.Size, Overwrite: req.Overwrite,
	})
	if err != nil {
		_ = fsys.Remove(tmp)
		if errors.Is(err, store.ErrLimit) {
			writeError(w, http.StatusTooManyRequests, "too_many_uploads",
				"You have "+strconv.Itoa(store.MaxActiveUploads)+" unfinished uploads. Finish or cancel one first")
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, uploadJSON{ID: u.ID, Path: u.Target, Size: u.Size})
}

// ownUpload loads the upload in the URL if it belongs to the caller, who must
// still be able to write in its share. Anyone else gets the same answer as
// for an upload that does not exist. The caller must Close the returned FS.
func (s *Server) ownUpload(w http.ResponseWriter, r *http.Request, sess session) (store.Upload, *vfs.FS, bool) {
	u, err := s.st.UploadByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && u.UserID != sess.who.ID) {
		writeError(w, http.StatusNotFound, "upload_not_found", "This upload is unknown or has expired. Start it again")
		return store.Upload{}, nil, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Upload{}, nil, false
	}
	level, err := s.st.ShareLevel(r.Context(), sess.who.ID, u.ShareID)
	if err != nil {
		s.fail(w, r, err)
		return store.Upload{}, nil, false
	}
	if !level.Allows(acl.Write) {
		writeError(w, http.StatusNotFound, "upload_not_found", "This upload is unknown or has expired. Start it again")
		return store.Upload{}, nil, false
	}
	sh, err := s.st.ShareByID(r.Context(), u.ShareID)
	if err != nil {
		s.fail(w, r, err)
		return store.Upload{}, nil, false
	}
	fsys, err := vfs.Open(sh.Root)
	if err != nil {
		s.log.Error("share root unavailable", "share", sh.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, "share_unavailable", "This share's folder cannot be reached on the server. Ask an administrator")
		return store.Upload{}, nil, false
	}
	return u, fsys, true
}

func (s *Server) handleUploadStatus(w http.ResponseWriter, r *http.Request, sess session) {
	u, fsys, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	_ = fsys.Close()
	writeJSON(w, http.StatusOK, uploadJSON{ID: u.ID, Path: u.Target, Size: u.Size, Offset: u.Received})
}

func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request, sess session) {
	offset, err := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
	if err != nil || offset < 0 {
		writeError(w, http.StatusBadRequest, "bad_offset", "Send the Upload-Offset header with the byte position this piece starts at")
		return
	}
	// Hold the upload before reading it: a value read earlier could be stale
	// by the time this request writes, and a stale offset would truncate
	// bytes another request already stored.
	if !s.holdUpload(w, r) {
		return
	}
	defer s.uploads.release(r.PathValue("id"))
	u, fsys, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	defer fsys.Close()
	if offset != u.Received {
		w.Header().Set("Upload-Offset", strconv.FormatInt(u.Received, 10))
		writeError(w, http.StatusConflict, "offset_mismatch", "The server holds a different amount of this file. Continue from the offset it reports")
		return
	}

	f, err := fsys.OpenFile(u.Tmp, os.O_WRONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_ = s.st.DeleteUpload(r.Context(), u.ID)
			writeError(w, http.StatusNotFound, "upload_not_found", "This upload is unknown or has expired. Start it again")
			return
		}
		s.fail(w, r, err)
		return
	}
	// Bytes past what was recorded come from a piece that failed half way.
	if err := f.Truncate(u.Received); err != nil {
		_ = f.Close()
		s.fail(w, r, err)
		return
	}
	if _, err := f.Seek(u.Received, io.SeekStart); err != nil {
		_ = f.Close()
		s.fail(w, r, err)
		return
	}
	remaining := u.Size - u.Received
	n, copyErr := io.Copy(f, http.MaxBytesReader(w, r.Body, remaining))
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		s.fail(w, r, err)
		return
	}
	received := u.Received + n
	// Recorded even if the client hung up mid-piece, so the bytes that did
	// arrive count when it resumes.
	if err := s.st.SetUploadReceived(context.WithoutCancel(r.Context()), u.ID, u.Received, received); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// The upload was dropped while this piece arrived, with its user
			// or share; nothing else will remove the temporary file now.
			_ = fsys.Remove(u.Tmp)
			writeError(w, http.StatusNotFound, "upload_not_found", "This upload is unknown or has expired. Start it again")
			return
		}
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(received, 10))
	if copyErr != nil {
		var tooBig *http.MaxBytesError
		if errors.As(copyErr, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "piece_too_large", "This piece goes past the size given when the upload started")
			return
		}
		// What arrived is kept; the client continues from Upload-Offset.
		writeError(w, http.StatusBadRequest, "upload_interrupted", "Part of this piece arrived. Continue from the offset the server reports")
		return
	}
	if received < u.Size {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	err = userfs.Replace(fsys, u.Tmp, u.Target, u.Overwrite)
	detail := "resumable, new"
	if u.Overwrite {
		detail = "resumable, overwrite"
	}
	sh, _ := s.st.ShareByID(r.Context(), u.ShareID)
	s.record(r, sess.who, "file.upload", sh.Name+":"+u.Target, outcomeOf(err), detail)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.st.DeleteUpload(r.Context(), u.ID)
	info, err := fsys.Stat(u.Target)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, entryJSON{Name: path.Base(u.Target), Size: info.Size(), Modified: info.ModTime().UTC()})
}

// holdUpload takes the lock of the upload named in the URL, answering 409 if
// another request holds it. The caller releases it.
func (s *Server) holdUpload(w http.ResponseWriter, r *http.Request) bool {
	if !s.uploads.take(r.PathValue("id")) {
		writeError(w, http.StatusConflict, "upload_busy", "Another piece of this upload is still arriving")
		return false
	}
	return true
}

func (s *Server) handleUploadCancel(w http.ResponseWriter, r *http.Request, sess session) {
	if !s.holdUpload(w, r) {
		return
	}
	defer s.uploads.release(r.PathValue("id"))
	u, fsys, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	defer fsys.Close()
	if err := fsys.Remove(u.Tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DeleteUpload(r.Context(), u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SweepUploads gives up resumable uploads that received nothing for a day and
// removes their temporary files. The server runs it periodically.
func (s *Server) SweepUploads(ctx context.Context, now time.Time) error {
	stale, err := s.st.UploadsIdleSince(ctx, now.Add(-staleUploadAfter))
	if err != nil {
		return err
	}
	return s.dropUploads(ctx, stale, nil)
}

// dropUploads deletes uploads in progress and their temporary files. A share's
// folder is looked up in roots first, for a share that was just deleted, and
// otherwise in the store. An upload receiving a piece right now is skipped:
// that request removes its own temporary file when it finds the upload gone.
func (s *Server) dropUploads(ctx context.Context, uploads []store.Upload, roots map[int64]string) error {
	for _, u := range uploads {
		if !s.uploads.take(u.ID) {
			continue
		}
		root, ok := roots[u.ShareID]
		if !ok {
			if sh, err := s.st.ShareByID(ctx, u.ShareID); err == nil {
				root, ok = sh.Root, true
			}
		}
		if ok {
			if fsys, err := vfs.Open(root); err == nil {
				_ = fsys.Remove(u.Tmp)
				_ = fsys.Close()
			}
		}
		err := s.st.DeleteUpload(ctx, u.ID)
		s.uploads.release(u.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}
