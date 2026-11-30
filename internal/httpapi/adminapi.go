package httpapi

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/store"
)

// adminOnly lets a request through only for an administrator. Others get the
// same answer as for an unknown endpoint, so the admin API does not announce
// itself.
func (s *Server) adminOnly(h func(http.ResponseWriter, *http.Request, session)) func(http.ResponseWriter, *http.Request, session) {
	return func(w http.ResponseWriter, r *http.Request, sess session) {
		if !sess.who.IsAdmin {
			s.record(r, sess.who, "admin.access", r.URL.Path, audit.Denied, "")
			writeError(w, http.StatusNotFound, "no_such_endpoint", "There is no such API endpoint")
			return
		}
		h(w, r, sess)
	}
}

// pathID reads a positive numeric id from the URL, answering 404 if it is not one.
func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusNotFound, "not_found", "Nothing was found at that location")
		return 0, false
	}
	return id, true
}

// done records an admin action and answers it.
func (s *Server) done(w http.ResponseWriter, r *http.Request, sess session, action, target string, err error, status int, body any) {
	s.record(r, sess.who, action, target, outcomeOf(err), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if body == nil {
		w.WriteHeader(status)
		return
	}
	writeJSON(w, status, body)
}

type adminUserJSON struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Admin     bool      `json:"admin"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, sess session) {
	users, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]adminUserJSON, len(users))
	for i, u := range users {
		out[i] = adminUserJSON{ID: u.ID, Name: u.Name, Admin: u.IsAdmin, Disabled: u.Disabled, CreatedAt: u.CreatedAt}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleAdminUserCreate(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	who, err := s.acc.CreateUser(r.Context(), req.Name, req.Password, req.Admin)
	s.done(w, r, sess, "admin.user.create", req.Name, err, http.StatusCreated, userOf(who))
}

func (s *Server) userTarget(r *http.Request, id int64) string {
	if u, err := s.st.UserByID(r.Context(), id); err == nil {
		return u.Name
	}
	return "#" + strconv.FormatInt(id, 10)
}

func (s *Server) handleAdminUserDisable(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.st.SetUserDisabled(r.Context(), id, true)
	s.done(w, r, sess, "admin.user.disable", s.userTarget(r, id), err, http.StatusNoContent, nil)
}

func (s *Server) handleAdminUserEnable(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.st.SetUserDisabled(r.Context(), id, false)
	s.done(w, r, sess, "admin.user.enable", s.userTarget(r, id), err, http.StatusNoContent, nil)
}

func (s *Server) handleAdminUserPassword(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	err := s.acc.ResetPassword(r.Context(), id, req.Password)
	s.done(w, r, sess, "admin.user.password", s.userTarget(r, id), err, http.StatusNoContent, nil)
}

func (s *Server) handleAdminUserDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	target := s.userTarget(r, id)
	// Deleting the user drops their upload rows, so read them first, and
	// remove the temporary files only once the delete has gone through: a
	// refused delete, such as of the last admin, must not cost uploads.
	ups, listErr := s.st.UploadsOfUser(r.Context(), id)
	err := s.st.DeleteUser(r.Context(), id)
	if err == nil && listErr == nil {
		if err := s.dropUploads(r.Context(), ups, nil); err != nil {
			s.log.Warn("could not remove uploads of a deleted user", "err", err)
		}
	}
	s.done(w, r, sess, "admin.user.delete", target, err, http.StatusNoContent, nil)
}

type groupJSON struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

func (s *Server) handleAdminGroups(w http.ResponseWriter, r *http.Request, sess session) {
	groups, err := s.st.ListGroups(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]groupJSON, len(groups))
	for i, g := range groups {
		members, err := s.st.GroupMembers(r.Context(), g.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		names := make([]string, len(members))
		for j, m := range members {
			names[j] = m.Name
		}
		out[i] = groupJSON{ID: g.ID, Name: g.Name, Members: names}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (s *Server) handleAdminGroupCreate(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	g, err := s.st.CreateGroup(r.Context(), req.Name)
	s.done(w, r, sess, "admin.group.create", req.Name, err, http.StatusCreated, groupJSON{ID: g.ID, Name: g.Name, Members: []string{}})
}

func (s *Server) handleAdminGroupDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.st.DeleteGroup(r.Context(), id)
	s.done(w, r, sess, "admin.group.delete", "#"+strconv.FormatInt(id, 10), err, http.StatusNoContent, nil)
}

func (s *Server) handleAdminMemberAdd(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		User string `json:"user"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	u, err := s.st.UserByName(r.Context(), req.User)
	if err == nil {
		err = s.st.AddMember(r.Context(), u.ID, id)
	}
	s.done(w, r, sess, "admin.group.member.add", "#"+strconv.FormatInt(id, 10)+":"+req.User, err, http.StatusNoContent, nil)
}

func (s *Server) handleAdminMemberRemove(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	userID, ok := pathID(w, r, "user")
	if !ok {
		return
	}
	err := s.st.RemoveMember(r.Context(), userID, id)
	s.done(w, r, sess, "admin.group.member.remove", "#"+strconv.FormatInt(id, 10)+":"+s.userTarget(r, userID), err, http.StatusNoContent, nil)
}

type adminShareJSON struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Server) handleAdminShares(w http.ResponseWriter, r *http.Request, sess session) {
	shares, err := s.st.ListShares(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]adminShareJSON, len(shares))
	for i, sh := range shares {
		out[i] = adminShareJSON{ID: sh.ID, Name: sh.Name, Path: sh.Root, CreatedAt: sh.CreatedAt}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out, "roots": s.cfg.ShareRoots})
}

var (
	errNoShareRoots   = errors.New("httpapi: no share roots configured")
	errOutsideRoots   = errors.New("httpapi: folder outside the share roots")
	errNotAFolder     = errors.New("httpapi: not a folder")
	errNoACLPrincipal = errors.New("httpapi: exactly one of userId and groupId is required")
)

// allowedShareFolder resolves folder, following any links, and checks that it
// is an existing folder inside one of the configured share roots.
func (s *Server) allowedShareFolder(folder string) (string, error) {
	if len(s.cfg.ShareRoots) == 0 {
		return "", errNoShareRoots
	}
	if !filepath.IsAbs(folder) {
		return "", errOutsideRoots
	}
	real, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errNotAFolder
	}
	for _, root := range s.cfg.ShareRoots {
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(realRoot, real)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			continue
		}
		if linkBelow(realRoot, rel) {
			return "", errOutsideRoots
		}
		return real, nil
	}
	return "", errOutsideRoots
}

// linkBelow reports whether any folder from root down to root/rel is a link.
// EvalSymlinks does not follow Windows junctions, so a junction inside a share
// root would otherwise let a folder elsewhere pass for one inside it.
func linkBelow(root, rel string) bool {
	if rel == "." {
		return false
	}
	p := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return true
		}
	}
	return false
}

func (s *Server) handleAdminShareCreate(w http.ResponseWriter, r *http.Request, sess session) {
	var req struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	folder, err := s.allowedShareFolder(req.Path)
	switch {
	case errors.Is(err, errNoShareRoots):
		s.record(r, sess.who, "admin.share.create", req.Name, audit.Denied, req.Path)
		writeError(w, http.StatusForbidden, "share_roots_unset",
			"Shares can be created here only inside folders the server was started with (-share-root). Use the potatod command otherwise")
		return
	case errors.Is(err, errOutsideRoots):
		s.record(r, sess.who, "admin.share.create", req.Name, audit.Denied, req.Path)
		writeError(w, http.StatusForbidden, "outside_share_roots", "Choose a folder inside one of the allowed share folders")
		return
	case errors.Is(err, errNotAFolder):
		writeError(w, http.StatusBadRequest, "not_a_folder", "That path is a file, not a folder")
		return
	case err != nil:
		s.record(r, sess.who, "admin.share.create", req.Name, audit.Failed, req.Path)
		writeError(w, http.StatusBadRequest, "folder_unavailable", "That folder does not exist or cannot be opened")
		return
	}
	sh, err := s.st.CreateShare(r.Context(), req.Name, folder)
	s.record(r, sess.who, "admin.share.create", req.Name, outcomeOf(err), folder)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.cfg.ShareCreated != nil {
		s.cfg.ShareCreated()
	}
	writeJSON(w, http.StatusCreated, adminShareJSON{ID: sh.ID, Name: sh.Name, Path: sh.Root, CreatedAt: sh.CreatedAt})
}

func (s *Server) handleAdminShareDelete(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	target := "#" + strconv.FormatInt(id, 10)
	roots := map[int64]string{}
	if sh, err := s.st.ShareByID(r.Context(), id); err == nil {
		target, roots[id] = sh.Name, sh.Root
	}
	ups, listErr := s.st.UploadsInShare(r.Context(), id)
	err := s.st.DeleteShare(r.Context(), id)
	if err == nil && listErr == nil {
		// The share row is gone now, so its folder comes from roots.
		if err := s.dropUploads(r.Context(), ups, roots); err != nil {
			s.log.Warn("could not remove uploads into a deleted share", "err", err)
		}
	}
	s.done(w, r, sess, "admin.share.delete", target, err, http.StatusNoContent, nil)
}

type aclJSON struct {
	UserID  int64  `json:"userId,omitempty"`
	GroupID int64  `json:"groupId,omitempty"`
	Name    string `json:"name"`
	Level   string `json:"level"`
	Deny    bool   `json:"deny"`
}

func (s *Server) handleAdminACL(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.st.ShareByID(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	rules, err := s.st.ListACL(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]aclJSON, len(rules))
	for i, e := range rules {
		out[i] = aclJSON{UserID: e.Principal.UserID, GroupID: e.Principal.GroupID, Name: e.Name, Level: e.Level.String(), Deny: e.Deny}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

type aclRequest struct {
	UserID  int64  `json:"userId"`
	GroupID int64  `json:"groupId"`
	Level   string `json:"level"`
	Deny    bool   `json:"deny"`
}

func (req aclRequest) principal() (store.Principal, error) {
	if (req.UserID > 0) == (req.GroupID > 0) {
		return store.Principal{}, errNoACLPrincipal
	}
	return store.Principal{UserID: req.UserID, GroupID: req.GroupID}, nil
}

func aclTarget(shareID int64, p store.Principal) string {
	if p.UserID > 0 {
		return "#" + strconv.FormatInt(shareID, 10) + ":user#" + strconv.FormatInt(p.UserID, 10)
	}
	return "#" + strconv.FormatInt(shareID, 10) + ":group#" + strconv.FormatInt(p.GroupID, 10)
}

func (s *Server) handleAdminACLSet(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req aclRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	p, err := req.principal()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_principal", "Choose either a user or a group")
		return
	}
	level, ok := acl.Parse(req.Level)
	if !ok || level == acl.None {
		writeError(w, http.StatusBadRequest, "bad_level", "Choose read, write or admin")
		return
	}
	err = s.st.SetACL(r.Context(), id, p, level, req.Deny)
	verb := "allow "
	if req.Deny {
		verb = "deny "
	}
	s.record(r, sess.who, "admin.acl.set", aclTarget(id, p), outcomeOf(err), verb+level.String())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminACLRemove(w http.ResponseWriter, r *http.Request, sess session) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req aclRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	p, err := req.principal()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_principal", "Choose either a user or a group")
		return
	}
	err = s.st.RemoveACL(r.Context(), id, p)
	s.done(w, r, sess, "admin.acl.remove", aclTarget(id, p), err, http.StatusNoContent, nil)
}

type auditJSON struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	IP      string    `json:"ip"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail"`
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request, sess session) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.st.RecentAudit(r.Context(), before, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]auditJSON, len(rows))
	for i, row := range rows {
		out[i] = auditJSON{ID: row.ID, At: row.At, Actor: row.Actor, IP: row.IP, Action: row.Action,
			Target: row.Target, Outcome: row.Outcome, Detail: row.Detail}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}
