//go:build linux

package diskinfo

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Of returns the volume that holds path.
func Of(path string) (Volume, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return Volume{}, err
	}
	bsize := uint64(st.Bsize)
	return Volume{
		ID:    fmt.Sprintf("%x-%x", uint32(st.Fsid.Val[0]), uint32(st.Fsid.Val[1])),
		Total: st.Blocks * bsize,
		Free:  st.Bavail * bsize,
	}, nil
}
