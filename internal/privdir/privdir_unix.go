//go:build !windows

package privdir

import (
	"io/fs"
	"os"
)

// restrict sets 0700 on directories and 0600 on files below dir, and on dir
// itself. It works through a handle on dir, so that a link planted while it
// walks cannot lead a chmod to something outside the folder; links already
// there are left alone.
func restrict(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return nil
		case d.IsDir():
			return root.Chmod(p, 0o700)
		default:
			return root.Chmod(p, 0o600)
		}
	})
}
