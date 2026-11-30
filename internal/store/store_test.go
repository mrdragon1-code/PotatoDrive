package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"potatodrive/internal/acl"
)

var ctx = context.Background()

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "potato.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func mustUser(t *testing.T, s *Store, name string) User {
	t.Helper()
	u, err := s.CreateUser(ctx, name, "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustShare(t *testing.T, s *Store, name string) Share {
	t.Helper()
	sh, err := s.CreateShare(ctx, name, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestOpenAppliesPragmasAndMigrations(t *testing.T) {
	s := newStore(t)
	var fk int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, %v; want 1", fk, err)
	}
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v; want wal", mode, err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 6 {
		t.Fatalf("user_version = %d, %v; want 6", version, err)
	}
}

func TestOpenPathWithSpecialCharacters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my data #1 %20 & more")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "potato.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, "alice", "hash", false); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("database not created where asked: %v", err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.UserByName(ctx, "alice"); err != nil {
		t.Fatalf("data lost across reopen: %v", err)
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	s := newStore(t)
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx); err == nil {
		t.Fatal("migrate accepted a database from a newer version")
	}
}

func TestUsers(t *testing.T) {
	s := newStore(t)
	alice, err := s.CreateUser(ctx, "Alice", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if !alice.IsAdmin || alice.Disabled || alice.PasswordHash != "hash" || alice.CreatedAt.IsZero() {
		t.Fatalf("unexpected user %+v", alice)
	}

	if _, err := s.CreateUser(ctx, "alice", "x", false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate name with other case: %v, want ErrExists", err)
	}
	for _, bad := range []string{"", ".hidden", "-x", "a b", "a/b", "a\\b", "cafÃ©", "a\x00b", strings.Repeat("a", 65)} {
		if _, err := s.CreateUser(ctx, bad, "x", false); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateUser(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	if !validName(strings.Repeat("a", 64)) {
		t.Error("a 64 character name must be accepted")
	}
	if _, err := s.CreateUser(ctx, "bob", "", false); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty password hash: %v, want ErrInvalid", err)
	}

	got, err := s.UserByName(ctx, "ALICE")
	if err != nil || got.ID != alice.ID {
		t.Fatalf("UserByName(ALICE) = %+v, %v", got, err)
	}
	if _, err := s.UserByName(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UserByName(nobody) = %v, want ErrNotFound", err)
	}

	bob := mustUser(t, s, "bob")
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].Name != "Alice" || users[1].Name != "bob" {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}

	if err := s.SetUserDisabled(ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.UserByID(ctx, bob.ID); !got.Disabled {
		t.Error("user not disabled")
	}
	if err := s.SetUserDisabled(ctx, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.UserByID(ctx, bob.ID); got.Disabled {
		t.Error("user not enabled again")
	}
	if err := s.SetUserDisabled(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabling a missing user: %v, want ErrNotFound", err)
	}
	if err := s.SetUserDisabled(ctx, 9999, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("enabling a missing user: %v, want ErrNotFound", err)
	}
	if err := s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}

	if err := s.SetPasswordHash(ctx, alice.ID, "newhash"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.UserByID(ctx, alice.ID); got.PasswordHash != "newhash" {
		t.Errorf("password hash = %q after SetPasswordHash", got.PasswordHash)
	}
	if err := s.SetPasswordHash(ctx, alice.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty hash: %v, want ErrInvalid", err)
	}
	if err := s.SetPasswordHash(ctx, 9999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v, want ErrNotFound", err)
	}

	// SetPasswordHashIf only replaces the hash it was told to expect.
	if ok, err := s.SetPasswordHashIf(ctx, alice.ID, "stale", "x"); err != nil || ok {
		t.Errorf("SetPasswordHashIf with a stale hash = %v, %v; want false, nil", ok, err)
	}
	if got, _ := s.UserByID(ctx, alice.ID); got.PasswordHash != "newhash" {
		t.Errorf("a stale compare-and-set changed the hash to %q", got.PasswordHash)
	}
	if ok, err := s.SetPasswordHashIf(ctx, alice.ID, "newhash", "newer"); err != nil || !ok {
		t.Errorf("SetPasswordHashIf with the current hash = %v, %v; want true, nil", ok, err)
	}
	if got, _ := s.UserByID(ctx, alice.ID); got.PasswordHash != "newer" {
		t.Errorf("hash = %q, want newer", got.PasswordHash)
	}
	if _, err := s.SetPasswordHashIf(ctx, alice.ID, "newer", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty new hash: %v, want ErrInvalid", err)
	}
}

func TestLastAdminIsProtected(t *testing.T) {
	s := newStore(t)
	first, err := s.CreateUser(ctx, "root", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	member := mustUser(t, s, "member")

	if err := s.SetUserDisabled(ctx, first.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disabling the only admin: %v, want ErrLastAdmin", err)
	}
	if err := s.DeleteUser(ctx, first.ID); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("deleting the only admin: %v, want ErrLastAdmin", err)
	}
	// A plain member is not protected, and removing one does not free the admin.
	if err := s.DeleteUser(ctx, member.ID); err != nil {
		t.Fatalf("deleting a member: %v", err)
	}
	if got, _ := s.UserByID(ctx, first.ID); got.Disabled {
		t.Fatal("the only admin was disabled")
	}

	second, err := s.CreateUser(ctx, "second", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, first.ID, true); err != nil {
		t.Fatalf("with a second admin, disabling the first: %v", err)
	}
	// The first admin is disabled now, so the second is the last enabled one.
	if err := s.DeleteUser(ctx, second.ID); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("deleting the last enabled admin: %v, want ErrLastAdmin", err)
	}
	if err := s.SetUserDisabled(ctx, second.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disabling the last enabled admin: %v, want ErrLastAdmin", err)
	}
	// A disabled admin is not counted, so it can be deleted.
	if err := s.DeleteUser(ctx, first.ID); err != nil {
		t.Errorf("deleting a disabled admin: %v", err)
	}
	if err := s.SetUserDisabled(ctx, second.ID, false); err != nil {
		t.Errorf("enabling an enabled admin: %v", err)
	}
}

func TestGroupsAndMembership(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	staff, err := s.CreateGroup(ctx, "staff")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGroup(ctx, "STAFF"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate group: %v, want ErrExists", err)
	}
	if _, err := s.CreateGroup(ctx, "no spaces"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid group name: %v, want ErrInvalid", err)
	}

	if err := s.AddMember(ctx, alice.ID, staff.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddMember(ctx, alice.ID, staff.ID); !errors.Is(err, ErrExists) {
		t.Errorf("adding twice: %v, want ErrExists", err)
	}
	if err := s.AddMember(ctx, 9999, staff.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v, want ErrNotFound", err)
	}
	if err := s.AddMember(ctx, alice.ID, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing group: %v, want ErrNotFound", err)
	}
	if err := s.RemoveMember(ctx, alice.ID, staff.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, alice.ID, staff.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing twice: %v, want ErrNotFound", err)
	}
	groups, err := s.ListGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].Name != "staff" {
		t.Fatalf("ListGroups = %+v, %v", groups, err)
	}
}

func TestShares(t *testing.T) {
	s := newStore(t)
	root := t.TempDir()
	sh, err := s.CreateShare(ctx, "Docs", root)
	if err != nil {
		t.Fatal(err)
	}
	if sh.Root != filepath.Clean(root) {
		t.Errorf("Root = %q, want %q", sh.Root, filepath.Clean(root))
	}
	if _, err := s.CreateShare(ctx, "docs", t.TempDir()); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate share: %v, want ErrExists", err)
	}
	for _, rel := range []string{"relative/dir", "", "."} {
		if _, err := s.CreateShare(ctx, "x", rel); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateShare(root=%q) = %v, want ErrInvalid", rel, err)
		}
	}
	got, err := s.ShareByName(ctx, "DOCS")
	if err != nil || got.ID != sh.ID {
		t.Fatalf("ShareByName = %+v, %v", got, err)
	}
	if _, err := s.ShareByName(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing share: %v, want ErrNotFound", err)
	}
	if err := s.DeleteShare(ctx, sh.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteShare(ctx, sh.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}
}

func TestShareLevelCombinesUserAndGroupRules(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	staff, _ := s.CreateGroup(ctx, "staff")
	if err := s.AddMember(ctx, alice.ID, staff.ID); err != nil {
		t.Fatal(err)
	}
	docs := mustShare(t, s, "docs")

	level := func() acl.Level {
		t.Helper()
		l, err := s.ShareLevel(ctx, alice.ID, docs.ID)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	setGroup := func(l acl.Level, deny bool) {
		t.Helper()
		if err := s.SetACL(ctx, docs.ID, Principal{GroupID: staff.ID}, l, deny); err != nil {
			t.Fatal(err)
		}
	}
	setUser := func(l acl.Level, deny bool) {
		t.Helper()
		if err := s.SetACL(ctx, docs.ID, Principal{UserID: alice.ID}, l, deny); err != nil {
			t.Fatal(err)
		}
	}

	if got := level(); got != acl.None {
		t.Fatalf("no rules: %v, want none", got)
	}
	setGroup(acl.Write, false)
	if got := level(); got != acl.Write {
		t.Fatalf("group allow write: %v, want write", got)
	}
	setUser(acl.Admin, false)
	if got := level(); got != acl.Admin {
		t.Fatalf("group write plus user admin: %v, want admin", got)
	}
	setUser(acl.Write, true) // user rule replaced by a deny of write
	if got := level(); got != acl.Read {
		t.Fatalf("user deny write over group write: %v, want read", got)
	}
	setUser(acl.Read, true)
	if got := level(); got != acl.None {
		t.Fatalf("user deny read: %v, want none", got)
	}

	if err := s.RemoveACL(ctx, docs.ID, Principal{UserID: alice.ID}); err != nil {
		t.Fatal(err)
	}
	if got := level(); got != acl.Write {
		t.Fatalf("after removing the user rule: %v, want write", got)
	}
	if err := s.RemoveMember(ctx, alice.ID, staff.ID); err != nil {
		t.Fatal(err)
	}
	if got := level(); got != acl.None {
		t.Fatalf("after leaving the group: %v, want none", got)
	}
}

func TestDisabledUserHasNoAccess(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	docs := mustShare(t, s, "docs")
	if err := s.SetACL(ctx, docs.ID, Principal{UserID: alice.ID}, acl.Admin, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ShareLevel(ctx, alice.ID, docs.ID); err != nil || got != acl.None {
		t.Fatalf("ShareLevel for a disabled user = %v, %v; want none", got, err)
	}
	if got, err := s.SharesOf(ctx, alice.ID); err != nil || len(got) != 0 {
		t.Fatalf("SharesOf for a disabled user = %v, %v; want none", got, err)
	}
}

func TestSharesOf(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	staff, _ := s.CreateGroup(ctx, "staff")
	s.AddMember(ctx, alice.ID, staff.ID)

	zeta := mustShare(t, s, "zeta")
	alpha := mustShare(t, s, "alpha")
	hidden := mustShare(t, s, "hidden")
	blocked := mustShare(t, s, "blocked")
	mustShare(t, s, "untouched")

	grant := func(sh Share, p Principal, l acl.Level, deny bool) {
		t.Helper()
		if err := s.SetACL(ctx, sh.ID, p, l, deny); err != nil {
			t.Fatal(err)
		}
	}
	grant(zeta, Principal{UserID: alice.ID}, acl.Read, false)
	grant(alpha, Principal{GroupID: staff.ID}, acl.Write, false)
	grant(alpha, Principal{UserID: alice.ID}, acl.Admin, true) // deny admin: write remains
	// A user allow that the group deny must override: without the deny alice
	// would have admin here, so only a working deny keeps this share hidden.
	grant(hidden, Principal{UserID: alice.ID}, acl.Admin, false)
	grant(hidden, Principal{GroupID: staff.ID}, acl.Read, true)
	grant(blocked, Principal{GroupID: staff.ID}, acl.Admin, false)
	grant(blocked, Principal{UserID: alice.ID}, acl.Read, true)

	got, err := s.SharesOf(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name  string
		level acl.Level
	}{{"alpha", acl.Write}, {"zeta", acl.Read}}
	if len(got) != len(want) {
		t.Fatalf("SharesOf = %+v, want %d shares", got, len(want))
	}
	for i, w := range want {
		if got[i].Share.Name != w.name || got[i].Level != w.level {
			t.Errorf("SharesOf[%d] = %s/%v, want %s/%v", i, got[i].Share.Name, got[i].Level, w.name, w.level)
		}
	}
}

func TestSetACLValidation(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	staff, _ := s.CreateGroup(ctx, "staff")
	docs := mustShare(t, s, "docs")

	cases := []struct {
		name  string
		p     Principal
		level acl.Level
		want  error
	}{
		{"no principal", Principal{}, acl.Read, ErrInvalid},
		{"both principals", Principal{UserID: alice.ID, GroupID: staff.ID}, acl.Read, ErrInvalid},
		{"level none", Principal{UserID: alice.ID}, acl.None, ErrInvalid},
		{"level above admin", Principal{UserID: alice.ID}, acl.Admin + 1, ErrInvalid},
		{"unknown user", Principal{UserID: 9999}, acl.Read, ErrNotFound},
		{"unknown group", Principal{GroupID: 9999}, acl.Read, ErrNotFound},
	}
	for _, c := range cases {
		if err := s.SetACL(ctx, docs.ID, c.p, c.level, false); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if err := s.SetACL(ctx, 9999, Principal{UserID: alice.ID}, acl.Read, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown share: %v, want ErrNotFound", err)
	}
	if err := s.RemoveACL(ctx, docs.ID, Principal{UserID: alice.ID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a rule that is not there: %v, want ErrNotFound", err)
	}
}

func TestDeletesCascade(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	staff, _ := s.CreateGroup(ctx, "staff")
	s.AddMember(ctx, alice.ID, staff.ID)
	docs := mustShare(t, s, "docs")
	s.SetACL(ctx, docs.ID, Principal{UserID: alice.ID}, acl.Read, false)
	s.SetACL(ctx, docs.ID, Principal{GroupID: staff.ID}, acl.Write, false)

	count := func(q string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if n := count("SELECT COUNT(*) FROM memberships"); n != 0 {
		t.Errorf("%d memberships left after deleting the user", n)
	}
	if n := count("SELECT COUNT(*) FROM share_acl WHERE user_id IS NOT NULL"); n != 0 {
		t.Errorf("%d user rules left after deleting the user", n)
	}
	if err := s.DeleteGroup(ctx, staff.ID); err != nil {
		t.Fatal(err)
	}
	if n := count("SELECT COUNT(*) FROM share_acl"); n != 0 {
		t.Errorf("%d rules left after deleting the group", n)
	}
}
