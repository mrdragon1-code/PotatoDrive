package vfs

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	valid := map[string]string{
		"":                  ".",
		"/":                 ".",
		".":                 ".",
		"a":                 "a",
		"/a/b/c.txt":        "a/b/c.txt",
		"a//b/./c":          "a/b/c",
		"a/b/":              "a/b",
		".hidden":           ".hidden",
		"report 2026.pdf":   "report 2026.pdf",
		"città/è/ñ.txt":     "città/è/ñ.txt",
		"com10":             "com10",
		"console.log":       "console.log",
		"auxiliary":         "auxiliary",
		"lpt":               "lpt",
		"a-b_c(1)[2]{3}.md": "a-b_c(1)[2]{3}.md",
		// the joiners that emoji and Persian text need stay allowed
		"\U0001F468\U0000200D\U0001F469":                     "\U0001F468\U0000200D\U0001F469",
		"\U00000645\U000006CC\U0000200C\U0000062E\U00000648": "\U00000645\U000006CC\U0000200C\U0000062E\U00000648",
	}
	for in, want := range valid {
		got, err := Clean(in)
		if err != nil || got != want {
			t.Errorf("Clean(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}

	invalid := []string{
		// traversal
		"..", "../a", "a/..", "a/../b", "/../a", "a/b/../../..", "./..",
		// Windows separators and drive or stream markers
		`a\b`, `..\a`, `C:\Windows`, "C:", "file.txt:stream", "file::$DATA", "a/b:c",
		// Windows device names, any case, with or without extension
		"con", "CON", "Con.txt", "prn", "aux", "nul", "NUL.log", "com1", "COM9.bin",
		"lpt1", "LPT9", "com0", "COM¹", "lpt²", "CONIN$", "CONOUT$", "a/nul/b", "con .txt",
		// trailing dot or space is stripped by Windows
		"a.", "a ", "...", "dir./file", "dir /file",
		// characters Windows rejects, control characters, NUL
		"a*b", "a?b", `a"b`, "a<b", "a>b", "a|b", "a\x00b", "a\nb", "a\tb", "a\x7fb",
		// bidirectional override used for spoofed extensions
		"invoice\u202efdp.exe", "a\u2066b",
		// C1 controls and characters that render as nothing
		"a\u0085b", "a\u009fb", "a\u200bb", "a\u200eb", "a\u200fb", "a\u2028b", "a\u2060b", "a\ufeffb",
		// invalid UTF-8
		"a\xffb",
		// too long
		strings.Repeat("a", 256), strings.Repeat("a/", 2100),
	}
	for _, in := range invalid {
		if got, err := Clean(in); err == nil {
			t.Errorf("Clean(%q) = %q, nil; want an error", in, got)
		}
	}
}

func FuzzClean(f *testing.F) {
	for _, s := range []string{"", "a/b", "../x", `a\b`, "con", "a:b", "x/./y", "\u202e", "a.", strings.Repeat("a", 300)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Clean(in)
		if err != nil {
			return
		}
		if !utf8.ValidString(got) {
			t.Fatalf("Clean(%q) returned invalid UTF-8", in)
		}
		if got == "." {
			return
		}
		if strings.HasPrefix(got, "/") || strings.HasSuffix(got, "/") {
			t.Fatalf("Clean(%q) = %q: leading or trailing slash", in, got)
		}
		for _, seg := range strings.Split(got, "/") {
			if seg == "" || seg == "." || seg == ".." || !validSegment(seg) {
				t.Fatalf("Clean(%q) = %q: bad segment %q", in, got, seg)
			}
		}
		again, err := Clean(got)
		if err != nil || again != got {
			t.Fatalf("Clean is not idempotent: %q -> %q -> %q, %v", in, got, again, err)
		}
	})
}
