// Package privdir makes a directory private to the account the server runs
// as, together with what is already inside it. The server keeps its database,
// encryption key and TLS key there.
package privdir

// Restrict makes dir readable and writable only by the current account (and,
// on Windows, by SYSTEM and the Administrators group), replacing permissions
// inherited from the parent folder.
func Restrict(dir string) error { return restrict(dir) }
