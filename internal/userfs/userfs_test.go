package userfs

import (
	"strings"
	"testing"

	"potatodrive/internal/vfs"
)

func TestCleanPathRefusesUploadTemporaries(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"", ".", true},
		{"a/b.txt", "a/b.txt", true},
		{"a/../b", "", false}, // ".." is never accepted, even when it stays inside
		{TempPrefix + "abc", "", false},
		{"dir/" + TempPrefix + "abc", "", false},
		{TempPrefix + "x/inner", "", false},
		{"a/" + TempPrefix, "", false},
		{"../x", "", false},
		{`a\b`, "", false},
	} {
		got, err := CleanPath(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("CleanPath(%q) = %q, %v; want %q, ok=%v", c.in, got, err, c.want, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "invalid") {
			t.Errorf("CleanPath(%q): unexpected error %v", c.in, err)
		}
	}
}

// FuzzCleanPath checks what the rest of the program relies on: a path that is
// accepted has no segment that names an upload temporary, and cleaning it
// again changes nothing.
func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{"", "a/b", TempPrefix + "x", "a/" + TempPrefix + "y/z", "../" + TempPrefix, "a/./b", `a\b`, "con"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := CleanPath(in)
		if err != nil {
			if got != "" {
				t.Fatalf("CleanPath(%q) = %q with an error", in, got)
			}
			return
		}
		for _, seg := range strings.Split(got, "/") {
			if strings.HasPrefix(seg, TempPrefix) {
				t.Fatalf("CleanPath(%q) = %q has a temporary upload segment", in, got)
			}
		}
		again, err := CleanPath(got)
		if err != nil || again != got {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", in, got, again, err)
		}
		if vc, err := vfs.Clean(in); err != nil || vc != got {
			t.Fatalf("CleanPath(%q) = %q but vfs.Clean says %q, %v", in, got, vc, err)
		}
	})
}
