package audit

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"potatodrive/internal/store"

	_ "modernc.org/sqlite"
)

var ctx = context.Background()

func newLog(t *testing.T) (*Log, *store.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "potato.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st, []byte("server key for tests, 32 bytes!!")), st, path
}

func record(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Record(ctx, Event{ActorID: 1, Actor: "alice", IP: "203.0.113.1", Action: "file.upload",
			Target: "docs:a.txt", Outcome: OK}); err != nil {
			t.Fatal(err)
		}
	}
}

// tamper runs SQL straight on the database, as someone with file access could.
func tamper(t *testing.T, path, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAcceptsAnUntouchedLog(t *testing.T) {
	l, _, _ := newLog(t)
	if n, err := l.Verify(ctx); err != nil || n != 0 {
		t.Fatalf("empty log: %d, %v", n, err)
	}
	record(t, l, 2500) // more than one page of Verify
	if n, err := l.Verify(ctx); err != nil || n != 2500 {
		t.Fatalf("Verify = %d, %v; want 2500, nil", n, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	cases := map[string]struct {
		sql     string
		brokeAt int64
	}{
		"changed field":     {"UPDATE audit_log SET outcome = 'denied' WHERE id = 5", 5},
		"changed actor":     {"UPDATE audit_log SET actor = 'mallory' WHERE id = 3", 3},
		"changed time":      {"UPDATE audit_log SET at = at + 3600 WHERE id = 7", 7},
		"deleted in middle": {"DELETE FROM audit_log WHERE id = 4", 4},
		"deleted first":     {"DELETE FROM audit_log WHERE id = 1", 1},
		"swapped rows":      {"UPDATE audit_log SET target = CASE id WHEN 2 THEN 'docs:x' WHEN 6 THEN 'docs:a.txt' END WHERE id IN (2, 6)", 2},
		"copied MAC":        {"UPDATE audit_log SET actor = 'bob', mac = (SELECT mac FROM audit_log WHERE id = 1) WHERE id = 2", 2},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l, st, path := newLog(t)
			record(t, l, 10)
			st.Close()
			tamper(t, path, c.sql)
			reopened, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			l2 := New(reopened, []byte("server key for tests, 32 bytes!!"))
			_, err = l2.Verify(ctx)
			var broken *BrokenError
			if !errors.As(err, &broken) || broken.ID != c.brokeAt {
				t.Fatalf("Verify = %v, want broken at %d", err, c.brokeAt)
			}
		})
	}
}

// Without the key, a forger cannot make a record that verifies.
func TestAnotherKeyDoesNotVerify(t *testing.T) {
	l, st, _ := newLog(t)
	record(t, l, 3)
	other := New(st, []byte("a different key, also 32 bytes!!"))
	var broken *BrokenError
	if _, err := other.Verify(ctx); !errors.As(err, &broken) || broken.ID != 1 {
		t.Fatalf("Verify with another key = %v, want broken at 1", err)
	}
}

func TestFieldsAreCleaned(t *testing.T) {
	l, st, _ := newLog(t)
	long := strings.Repeat("\U0001F954", 400) // 4 bytes each: cut mid-character
	err := l.Record(ctx, Event{Actor: "alice", Action: "file.upload",
		Target: "docs:evil\nname\r\x00\U0000202Eexe", Detail: long, Outcome: OK})
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := st.AuditRows(ctx, 0, 10)
	r := rows[0]
	if strings.ContainsAny(r.Target, "\n\r\x00\U0000202E") || r.Target != "docs:evil?name???exe" {
		t.Errorf("target not cleaned: %q", r.Target)
	}
	if len(r.Detail) > maxField || !utf8.ValidString(r.Detail) {
		t.Errorf("detail is %d bytes, valid UTF-8 %v", len(r.Detail), utf8.ValidString(r.Detail))
	}
	if r.At.IsZero() || time.Since(r.At) > time.Minute {
		t.Errorf("unexpected time %v", r.At)
	}
	if _, err := l.Verify(ctx); err != nil {
		t.Fatalf("a cleaned record does not verify: %v", err)
	}
}
