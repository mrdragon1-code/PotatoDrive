package vfs

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// snapshot describes everything under root except the folder skip: each path
// with its kind, size, modification time and a hash of its content. Two equal
// snapshots mean nothing outside the share was created, changed or removed.
func snapshot(t testing.TB, root, skip string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == skip {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		desc := d.Type().String()
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			desc += " " + hex.EncodeToString(sum[:8]) + " " + info.ModTime().String()
		}
		out[rel] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func same(a, b map[string]string) (string, bool) {
	var keys []string
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if a[k] != b[k] {
			return k, false
		}
	}
	return "", true
}

// FuzzOperationsStayInside throws pairs of names at every operation of the
// package and checks that nothing outside the share is created, changed,
// removed or read. The names come from the fuzzer, and the seeds are the ones
// that matter: parent folders, absolute paths to the secret, backslashes,
// device names, alternate data streams, and links that point outside.
func FuzzOperationsStayInside(f *testing.F) {
	tmp := f.TempDir()
	shareDir := filepath.Join(tmp, "share")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(filepath.Join(outsideDir, "inner"), 0o755); err != nil {
		f.Fatal(err)
	}
	marker := make([]byte, 24)
	if _, err := rand.Read(marker); err != nil {
		f.Fatal(err)
	}
	secret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secret, marker, 0o644); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "inner", "deep.txt"), []byte("deep"), 0o644); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "sibling.txt"), []byte("sibling"), 0o644); err != nil {
		f.Fatal(err)
	}

	for _, s := range [][2]string{
		{"a", "b"},
		{"../outside/secret.txt", "x"},
		{"..\\outside\\secret.txt", "x"},
		{"a/../../outside/secret.txt", "..\\..\\sibling.txt"},
		{secret, "x"},
		{filepath.ToSlash(secret), "y"},
		{"\\\\?\\" + secret, "z"},
		{"/outside/secret.txt", "outside"},
		{"../sibling.txt", "../outside"},
		{"..", "../.."},
		{"link", "link/secret.txt"},
		{"linkfile", "linkfile"},
		{"x", "../outside/inner"},
		{"CON", "nul"},
		{"a:b", "secret.txt:stream"},
		{"a/./b/../c", "a//b"},
		{"\U0000202e", "..%2f..%2foutside"},
		{strings.Repeat("a/", 40), strings.Repeat("b", 300)},
	} {
		f.Add(s[0], s[1], []byte("data"))
	}

	f.Fuzz(func(t *testing.T, a, b string, data []byte) {
		// A fresh share for each input, with links that point outside where the
		// system lets this user make them.
		if err := os.RemoveAll(shareDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(shareDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink(outsideDir, filepath.Join(shareDir, "link"))
		_ = os.Symlink(secret, filepath.Join(shareDir, "linkfile"))
		before := snapshot(t, tmp, shareDir)

		fsys, err := Open(shareDir)
		if err != nil {
			t.Fatal(err)
		}
		defer fsys.Close()

		leaks := func(r io.Reader) {
			got, _ := io.ReadAll(io.LimitReader(r, 1<<16))
			if bytes.Contains(got, marker) {
				t.Fatalf("a read through %q / %q returned the secret that lives outside the share", a, b)
			}
		}
		for _, name := range []string{a, b} {
			_, _ = fsys.Stat(name)
			_, _ = fsys.ReadDir(name)
			if r, err := fsys.Open(name); err == nil {
				leaks(r)
				r.Close()
			}
		}
		_ = fsys.Mkdir(a, 0o755)
		_ = fsys.MkdirAll(b, 0o755)
		if w, err := fsys.Create(a); err == nil {
			w.Write(data)
			w.Close()
		}
		if w, err := fsys.OpenFile(b, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644); err == nil {
			w.Write(data)
			w.Close()
		}
		if r, err := fsys.OpenFile(a, os.O_RDWR, 0); err == nil {
			leaks(r)
			r.Close()
		}
		_ = fsys.Rename(a, b)
		_ = fsys.Rename(b, a)
		_ = fsys.Remove(a)
		_ = fsys.RemoveAll(b)
		_ = fsys.Remove(b)

		if where, ok := same(before, snapshot(t, tmp, shareDir)); !ok {
			t.Fatalf("with names %q and %q something outside the share changed: %s", a, b, where)
		}
	})
}
