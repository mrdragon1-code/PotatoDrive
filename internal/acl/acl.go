// Package acl decides what a user may do in a share.
//
// Access is granted per share at one of three levels, to a user or to a
// group. A rule either allows a level or denies it, and a deny always wins.
// A server administrator has no implicit access to file contents: managing
// users and shares and reading files are separate powers, so an admin who
// needs a share must be granted it like anyone else.
package acl

// Level is how much a user may do in a share. Each level includes the ones
// below it.
type Level int

const (
	// None grants nothing.
	None Level = iota
	// Read lists directories and downloads files.
	Read
	// Write adds Read plus creating, changing, renaming and deleting files.
	Write
	// Admin adds Write plus managing the share's access rules and links.
	Admin
)

var names = [...]string{"none", "read", "write", "admin"}

// String returns the lowercase name of l, or "invalid" for an unknown level.
func (l Level) String() string {
	if l < None || l > Admin {
		return "invalid"
	}
	return names[l]
}

// Parse converts a level name back to a Level.
func Parse(s string) (Level, bool) {
	for l, n := range names {
		if n == s {
			return Level(l), true
		}
	}
	return None, false
}

// Allows reports whether l is enough for an operation that needs level need.
func (l Level) Allows(need Level) bool { return l >= need }

// Entry is one rule that applies to a user, either directly or through a
// group the user belongs to.
type Entry struct {
	Level Level
	// Deny turns the rule into a refusal of Level and every level above it.
	Deny bool
}

// Effective returns the level a user ends up with, given every rule that
// applies to them.
//
// Allow rules raise the level to the highest one listed. A deny rule removes
// its level and everything above it, whatever the allow rules say, so
// "allow admin" together with "deny write" leaves read. Malformed rules fail
// closed: an allow outside Read..Admin is ignored, and a deny outside that
// range is treated as the nearest valid level.
func Effective(entries []Entry) Level {
	granted := None
	ceiling := Admin
	for _, e := range entries {
		if e.Deny {
			ceiling = min(ceiling, clamp(e.Level)-1)
			continue
		}
		if e.Level >= Read && e.Level <= Admin {
			granted = max(granted, e.Level)
		}
	}
	return min(granted, ceiling)
}

func clamp(l Level) Level { return min(max(l, Read), Admin) }
