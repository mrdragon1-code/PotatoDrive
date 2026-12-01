// Package store keeps PotatoDrive's metadata in one SQLite file: users,
// groups, shares and their access rules. File contents never go in here.
//
// The store opens a single connection. The server's database traffic is
// small, and one connection removes "database is locked" races between
// writers. The consequence is that code in this package must finish reading
// one query's rows before starting the next.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var (
	// ErrNotFound means the row, or a row it refers to, does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrExists means a row with the same unique value is already there.
	ErrExists = errors.New("store: already exists")
	// ErrInvalid means an argument failed validation before reaching the
	// database.
	ErrInvalid = errors.New("store: invalid value")
	// ErrLastAdmin means the change would leave the server without an enabled
	// administrator.
	ErrLastAdmin = errors.New("store: cannot remove the last administrator")
	// ErrLimit means a quota or a count limit was reached.
	ErrLimit = errors.New("store: limit reached")
)

// Store is a handle on the metadata database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens the database at path, creating it and applying any pending
// migration. It refuses a database written by a newer version of the server.
func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // Windows drive letter: C:/x becomes /C:/x
	}
	q := url.Values{}
	for _, pragma := range []string{
		"foreign_keys(1)",
		"journal_mode(WAL)",
		"synchronous(NORMAL)",
		"busy_timeout(5000)",
		"trusted_schema(0)",
		// Temporary tables and sorts stay in memory, never in /tmp: the
		// server may be confined to its own folders (see internal/sandbox).
		"temp_store(MEMORY)",
	} {
		q.Add("_pragma", pragma)
	}
	dsn := (&url.URL{Scheme: "file", Path: p, RawQuery: q.Encode()}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// migrate applies migrations/NNN_*.sql in order. The schema version lives in
// PRAGMA user_version, and each migration runs in its own transaction.
func (s *Store) migrate(ctx context.Context) error {
	var current int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	files, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	if current > len(files) {
		return fmt.Errorf("store: database schema version %d is newer than this build supports (%d)", current, len(files))
	}
	for i, f := range files {
		version := i + 1
		prefix, _, _ := strings.Cut(f.Name(), "_")
		if n, err := strconv.Atoi(prefix); err != nil || n != version {
			return fmt.Errorf("store: migration %q is out of sequence", f.Name())
		}
		if version <= current {
			continue
		}
		body, err := migrationFiles.ReadFile("migrations/" + f.Name())
		if err != nil {
			return err
		}
		if err := s.apply(ctx, version, string(body)); err != nil {
			return fmt.Errorf("store: migration %s: %w", f.Name(), err)
		}
	}
	return nil
}

func (s *Store) apply(ctx context.Context, version int, body string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(version)); err != nil {
		return err
	}
	return tx.Commit()
}

// mapErr turns SQLite constraint failures into the package's sentinel errors.
func mapErr(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
			return ErrExists
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			return ErrNotFound
		}
	}
	return err
}

// oneRow reports ErrNotFound for an empty result.
func oneRow(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// affected turns the outcome of an UPDATE or DELETE into an error, with
// ErrNotFound when no row matched.
func affected(res sql.Result, err error) error {
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ValidName reports whether s is acceptable as a user, group or share name.
func ValidName(s string) bool { return validName(s) }

// validName accepts the names users, groups and shares are given: 1 to 64
// ASCII letters, digits, dots, underscores and hyphens, starting with a
// letter or digit. The limit keeps names safe in URLs and SFTP paths and
// rules out look-alike Unicode names.
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}
