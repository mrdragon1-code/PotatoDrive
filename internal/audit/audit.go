// Package audit keeps a tamper-evident record of security-relevant events:
// sign-ins, credential changes, administration and changes to files.
//
// Each record carries an HMAC-SHA256, keyed with a secret derived from the
// server's key file, over the previous record's MAC and its own fields.
// Someone who can write the database but does not hold the key cannot change,
// insert or delete a record in the middle without Verify noticing. Removing
// records from the end cannot be detected from the log alone; Verify reports
// how many records it checked, so a copy of that count kept elsewhere reveals
// it.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode"

	"potatodrive/internal/store"
)

// Outcomes of an event.
const (
	OK     = "ok"
	Denied = "denied"
	Failed = "failed"
)

// Event is something worth recording.
type Event struct {
	ActorID int64  // 0 when nobody is signed in
	Actor   string // user name, or "" for anonymous
	IP      string
	Action  string // such as "login", "file.delete", "admin.user.create"
	Target  string // what was acted on, such as "docs:reports/q3.txt"
	Outcome string // OK, Denied or Failed
	Detail  string
}

// maxField bounds every text field, so a long file name cannot bloat the log.
const maxField = 512

// Log writes and checks the audit log.
type Log struct {
	st  *store.Store
	key []byte
	now func() time.Time
}

// New returns a Log whose MAC key is derived from serverKey, the key the
// server keeps in its key file.
func New(st *store.Store, serverKey []byte) *Log {
	m := hmac.New(sha256.New, serverKey)
	m.Write([]byte("potatodrive audit log v1"))
	return &Log{st: st, key: m.Sum(nil), now: time.Now}
}

// Record appends e. Control characters are replaced, so a crafted file name
// cannot forge extra lines in an exported log.
func (l *Log) Record(ctx context.Context, e Event) error {
	row := store.AuditRow{
		At: l.now().UTC().Truncate(time.Second), ActorID: e.ActorID,
		Actor: clean(e.Actor), IP: clean(e.IP), Action: clean(e.Action),
		Target: clean(e.Target), Outcome: clean(e.Outcome), Detail: clean(e.Detail),
	}
	_, err := l.st.AppendAudit(ctx, row, func(prev []byte) []byte { return l.mac(prev, row) })
	return err
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > maxField {
		// Cutting may split the last character; drop its broken bytes.
		s = strings.ToValidUTF8(s[:maxField], "")
	}
	return s
}

// mac computes a record's MAC. Every field is length-prefixed, so no two
// different records encode to the same bytes. The id is not included: it is
// implied by the chain, and the store assigns it in the same transaction.
func (l *Log) mac(prev []byte, r store.AuditRow) []byte {
	m := hmac.New(sha256.New, l.key)
	put := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		m.Write(n[:])
		m.Write(b)
	}
	var num [8]byte
	put(prev)
	binary.BigEndian.PutUint64(num[:], uint64(r.At.Unix())) // #nosec G115 -- the bit pattern of the timestamp is what is hashed; a negative time wraps the same way every time
	put(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(r.ActorID)) // #nosec G115 -- ids are never negative; zero stands for no actor
	put(num[:])
	for _, f := range []string{r.Actor, r.IP, r.Action, r.Target, r.Outcome, r.Detail} {
		put([]byte(f))
	}
	return m.Sum(nil)
}

// BrokenError says where the chain stops matching.
type BrokenError struct{ ID int64 }

func (e *BrokenError) Error() string {
	return fmt.Sprintf("audit: record %d does not match its MAC: the log was changed from here on", e.ID)
}

// Verify checks every record in order and returns how many it checked. It
// stops at the first record whose MAC does not match, with a *BrokenError.
func (l *Log) Verify(ctx context.Context) (int, error) {
	var prev []byte
	var after int64
	n := 0
	for {
		rows, err := l.st.AuditRows(ctx, after, 1000)
		if err != nil {
			return n, err
		}
		if len(rows) == 0 {
			return n, nil
		}
		for _, r := range rows {
			if r.ID != after+1 {
				return n, &BrokenError{ID: after + 1}
			}
			if !hmac.Equal(r.MAC, l.mac(prev, r)) {
				return n, &BrokenError{ID: r.ID}
			}
			prev, after = r.MAC, r.ID
			n++
		}
	}
}
