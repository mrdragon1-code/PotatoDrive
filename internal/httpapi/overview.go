package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	"potatodrive/internal/diskinfo"
	"potatodrive/internal/store"
)

// ServerInfo describes this server to the sign-in page, so a person can see
// what is listening and compare the certificate the first time they connect.
type ServerInfo struct {
	// Name is the host name clients use.
	Name string
	// WebPort and SFTPPort are the ports clients connect to. An empty SFTPPort
	// means SFTP is off.
	WebPort  string
	SFTPPort string
	// Fingerprint is the SHA-256 of the TLS certificate; SelfSigned says
	// whether the server made it itself.
	Fingerprint string
	SelfSigned  bool
	// Passkeys says whether signing in with a passkey is set up.
	Passkeys bool
}

// handleServer describes the server to someone who has not signed in: which
// services answer, and the certificate. Anyone who can reach this machine can
// find the ports and the certificate without asking; the version of the
// program is deliberately not part of it.
func (s *Server) handleServer(w http.ResponseWriter, r *http.Request) {
	i := s.cfg.Info
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     i.Name,
		"web":      map[string]any{"on": true, "port": i.WebPort},
		"sftp":     map[string]any{"on": i.SFTPPort != "", "port": i.SFTPPort},
		"webdav":   map[string]any{"on": s.cfg.DAV != nil, "path": "/dav/"},
		"passkeys": i.Passkeys,
		"certificate": map[string]any{
			"fingerprint": i.Fingerprint,
			"selfSigned":  i.SelfSigned,
		},
	})
}

type overviewShareJSON struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Level    string `json:"level"`
	Bytes    int64  `json:"bytes"`
	Files    int64  `json:"files"`
	Measured bool   `json:"measured"`
}

type activityJSON struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome"`
	IP      string    `json:"ip,omitempty"`
}

const (
	overviewActivity = 8
	weekDays         = 7
	monthDays        = 30
)

// handleOverview answers with what the first screen shows: the size of each
// share, the room on the disks that hold them, and recent activity. An
// administrator sees every share's size, since it is a fact about the server,
// but never a share's files without access to it. Everyone else sees only the
// shares they can open and their own activity.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, sess session) {
	ctx := r.Context()
	now := time.Now()

	levels := map[int64]string{}
	access, err := s.st.SharesOf(ctx, sess.who.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, a := range access {
		levels[a.Share.ID] = a.Level.String()
	}
	visible := make([]store.Share, 0, len(access))
	if sess.who.IsAdmin {
		if visible, err = s.st.ListShares(ctx); err != nil {
			s.fail(w, r, err)
			return
		}
	} else {
		for _, a := range access {
			visible = append(visible, a.Share)
		}
	}
	slices.SortFunc(visible, func(a, b store.Share) int { return cmp.Compare(a.ID, b.ID) })
	ids := make([]int64, len(visible))
	for i, sh := range visible {
		ids[i] = sh.ID
	}

	// The latest size there is, and the one from about a week ago: the newest
	// record from the week before last up to a week back.
	current, err := s.st.SpaceBetween(ctx, time.Time{}, now, ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	weekAgo, err := s.st.SpaceBetween(ctx, now.AddDate(0, 0, -2*weekDays), now.AddDate(0, 0, -weekDays), ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	newShares, err := s.st.CountSharesCreatedSince(ctx, now.AddDate(0, 0, -monthDays), ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	shares := make([]overviewShareJSON, len(visible))
	var used, capacity, free uint64
	var delta int64
	compared := false
	seenVolumes := map[string]bool{}
	tried := map[string]bool{}
	for i, sh := range visible {
		cur, measured := current[sh.ID]
		shares[i] = overviewShareJSON{ID: sh.ID, Name: sh.Name, Level: levels[sh.ID], Bytes: cur.Bytes, Files: cur.Files, Measured: measured}
		used += uint64(cur.Bytes) // #nosec G115 -- sizes are stored with CHECK (bytes >= 0)
		if old, ok := weekAgo[sh.ID]; ok {
			delta += cur.Bytes - old.Bytes
			compared = true
		}
		if tried[sh.Root] {
			continue // two shares in one folder: its disk was already asked about
		}
		tried[sh.Root] = true
		v, err := diskinfo.Of(sh.Root)
		if err != nil {
			// The share still shows; only the room on its disk is unknown.
			s.log.Debug("could not read the disk of a share", "share", sh.Name, "err", err)
			continue
		}
		if !seenVolumes[v.ID] {
			seenVolumes[v.ID] = true
			capacity += v.Total
			free += v.Free
		}
	}

	out := map[string]any{
		"shares":         shares,
		"usedBytes":      used,
		"capacityBytes":  capacity,
		"freeBytes":      free,
		"sharesNewMonth": newShares,
	}
	if compared {
		out["usedDeltaWeek"] = delta
	}

	var rows []store.AuditRow
	if sess.who.IsAdmin {
		var n int
		if n, err = s.acc.SignedIn(ctx); err != nil {
			s.fail(w, r, err)
			return
		}
		out["signedIn"] = n
		rows, err = s.st.RecentAudit(ctx, 0, overviewActivity)
	} else {
		rows, err = s.st.RecentAuditOf(ctx, sess.who.ID, overviewActivity)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	activity := make([]activityJSON, len(rows))
	for i, row := range rows {
		activity[i] = activityJSON{At: row.At, Actor: row.Actor, Action: row.Action, Target: row.Target, Outcome: row.Outcome}
		if sess.who.IsAdmin {
			activity[i].IP = row.IP
		}
	}
	out["activity"] = activity
	writeJSON(w, http.StatusOK, out)
}
