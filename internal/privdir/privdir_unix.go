//go:build !windows

package privdir

import (
	"io/fs"
	"os"
	"path/filepath"
)

// restrict sets 0700 on directories and 0600 on files below dir. Links are
// left alone: chmod would follow them out of the directory.
func restrict(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return nil
		case d.IsDir():
			return os.Chmod(p, 0o700)
		default:
			return os.Chmod(p, 0o600)
		}
	})
}
