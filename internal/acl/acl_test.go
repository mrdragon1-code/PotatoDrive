package acl

import "testing"

func TestEffective(t *testing.T) {
	allow := func(l Level) Entry { return Entry{Level: l} }
	deny := func(l Level) Entry { return Entry{Level: l, Deny: true} }

	tests := []struct {
		name    string
		entries []Entry
		want    Level
	}{
		{"no rules", nil, None},
		{"allow read", []Entry{allow(Read)}, Read},
		{"highest allow wins", []Entry{allow(Read), allow(Admin), allow(Write)}, Admin},
		{"deny read blocks everything", []Entry{allow(Admin), deny(Read)}, None},
		{"deny write keeps read", []Entry{allow(Admin), deny(Write)}, Read},
		{"deny admin keeps write", []Entry{allow(Admin), deny(Admin)}, Write},
		{"deny below the grant changes nothing", []Entry{allow(Read), deny(Admin)}, Read},
		{"deny alone grants nothing", []Entry{deny(Write)}, None},
		{"deny wins regardless of order", []Entry{deny(Write), allow(Admin)}, Read},
		{"allow none is ignored", []Entry{allow(None)}, None},
		{"allow above admin is ignored", []Entry{allow(Admin + 1), allow(Level(-3))}, None},
		{"deny none fails closed", []Entry{allow(Admin), deny(None)}, None},
		{"deny above admin still denies admin", []Entry{allow(Admin), deny(Admin + 5)}, Write},
	}
	for _, tt := range tests {
		if got := Effective(tt.entries); got != tt.want {
			t.Errorf("%s: Effective = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestAllows(t *testing.T) {
	if !Write.Allows(Read) || !Write.Allows(Write) || Write.Allows(Admin) {
		t.Error("Write must allow Read and Write but not Admin")
	}
	if None.Allows(Read) {
		t.Error("None must not allow Read")
	}
}

func TestParseRoundTrip(t *testing.T) {
	for _, l := range []Level{None, Read, Write, Admin} {
		got, ok := Parse(l.String())
		if !ok || got != l {
			t.Errorf("Parse(%q) = %v, %v; want %v", l.String(), got, ok, l)
		}
	}
	if _, ok := Parse("root"); ok {
		t.Error("Parse accepted an unknown level")
	}
	if Level(9).String() != "invalid" {
		t.Error("an unknown level must print as invalid")
	}
}
