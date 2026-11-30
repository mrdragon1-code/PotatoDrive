//go:build linux

package diskinfo

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Of returns the volume that holds path.
func Of(path string) (Volume, error) {
	var fsStat unix.Statfs_t
	if err := unix.Statfs(path, &fsStat); err != nil {
		return Volume{}, err
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return Volume{}, err
	}
	bsize := uint64(fsStat.Bsize) // #nosec G115 -- a block size is a small positive number
	return Volume{
		// f_fsid is zero or shared on some file systems (FUSE, NFS, overlay),
		// so the device number is part of the identity too.
		ID:    fmt.Sprintf("%x-%x-%x", uint32(fsStat.Fsid.Val[0]), uint32(fsStat.Fsid.Val[1]), uint64(st.Dev)), // #nosec G115 -- the two halves of the id are bit patterns, shown in hex
		Total: fsStat.Blocks * bsize,
		Free:  fsStat.Bavail * bsize,
	}, nil
}
