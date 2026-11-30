package store

import (
	"errors"
	"testing"

	"potatodrive/internal/acl"
)

func TestAdminLookups(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	staff, _ := s.CreateGroup(ctx, "Staff")
	s.AddMember(ctx, bob.ID, staff.ID)
	s.AddMember(ctx, alice.ID, staff.ID)
	docs := mustShare(t, s, "docs")
	s.SetACL(ctx, docs.ID, Principal{GroupID: staff.ID}, acl.Read, false)
	s.SetACL(ctx, docs.ID, Principal{UserID: bob.ID}, acl.Write, true)
	s.SetACL(ctx, docs.ID, Principal{UserID: alice.ID}, acl.Admin, false)

	rules, err := s.ListACL(ctx, docs.ID)
	if err != nil || len(rules) != 3 {
		t.Fatalf("ListACL = %+v, %v", rules, err)
	}
	want := []ACLEntry{
		{Principal{UserID: alice.ID}, "alice", acl.Admin, false},
		{Principal{UserID: bob.ID}, "bob", acl.Write, true},
		{Principal{GroupID: staff.ID}, "Staff", acl.Read, false},
	}
	for i := range want {
		if rules[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, rules[i], want[i])
		}
	}

	members, err := s.GroupMembers(ctx, staff.ID)
	if err != nil || len(members) != 2 || members[0].Name != "alice" || members[1].Name != "bob" {
		t.Fatalf("GroupMembers = %+v, %v", members, err)
	}
	if g, err := s.GroupByName(ctx, "staff"); err != nil || g.ID != staff.ID {
		t.Fatalf("GroupByName = %+v, %v", g, err)
	}
	if _, err := s.GroupByName(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing group: %v", err)
	}
	if sh, err := s.ShareByID(ctx, docs.ID); err != nil || sh.Name != "docs" {
		t.Fatalf("ShareByID = %+v, %v", sh, err)
	}
	if _, err := s.ShareByID(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing share: %v", err)
	}
}
