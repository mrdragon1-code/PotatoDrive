package vfs

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	maxSegmentBytes = 255
	maxPathBytes    = 4096
)

// ErrInvalidPath is returned for names the vfs refuses to resolve.
var ErrInvalidPath = errors.New("vfs: invalid path")

// forbiddenChars are rejected in every path segment on every operating
// system, so a share behaves the same on Windows and Linux. The backslash and
// the colon matter most: they are a path separator and an alternate data
// stream marker on Windows.
const forbiddenChars = `\:*?"<>|`

// Clean validates a client-supplied, slash-separated name and returns it in
// canonical form: segments joined by "/", no leading or trailing slash, and
// "." for the share root. Empty and "." segments are dropped. Any ".."
// segment is an error rather than being resolved, so traversal attempts never
// reach the filesystem.
func Clean(name string) (string, error) {
	if len(name) > maxPathBytes || !utf8.ValidString(name) {
		return "", ErrInvalidPath
	}
	segs := strings.Split(name, "/")
	kept := segs[:0]
	for _, s := range segs {
		switch s {
		case "", ".":
			continue
		case "..":
			return "", ErrInvalidPath
		}
		if !validSegment(s) {
			return "", ErrInvalidPath
		}
		kept = append(kept, s)
	}
	if len(kept) == 0 {
		return ".", nil
	}
	return strings.Join(kept, "/"), nil
}

func validSegment(s string) bool {
	if len(s) > maxSegmentBytes {
		return false
	}
	// Windows silently strips trailing dots and spaces, so "a." and "a"
	// would name the same file.
	if last := s[len(s)-1]; last == '.' || last == ' ' {
		return false
	}
	for _, r := range s {
		switch {
		case r < 0x20, r == 0x7f:
			return false
		case strings.ContainsRune(forbiddenChars, r):
			return false
		case isBidiControl(r), isInvisible(r):
			return false
		}
	}
	return !reservedName(s)
}

// isBidiControl reports Unicode bidirectional overrides (U+202A to U+202E and
// U+2066 to U+2069), which make a name display differently from how it is spelled.
func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// isInvisible reports C1 controls and format characters that render as
// nothing, so two different names can look identical. The zero width joiner
// and non-joiner stay allowed: emoji and Persian text need them.
func isInvisible(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x200b, r == 0x200e, r == 0x200f, r == 0x2028, r == 0x2029, r == 0x2060, r == 0xfeff:
		return true
	}
	return false
}

// reservedName reports Windows device names, which stay reserved when
// followed by an extension ("con.txt") and in any letter case.
func reservedName(s string) bool {
	base := s
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch rest := base[3:]; rest {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return true
		}
	}
	return false
}
