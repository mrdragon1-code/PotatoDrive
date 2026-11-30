//go:build windows

package diskinfo

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Of returns the volume that holds path.
func Of(path string) (Volume, error) {
	// A relative path is asked about as the absolute path it stands for, which
	// is also what the size of the buffer below is based on.
	abs, err := filepath.Abs(path)
	if err != nil {
		return Volume{}, err
	}
	p, err := windows.UTF16FromString(abs)
	if err != nil {
		return Volume{}, err
	}
	// A volume can be mounted on a folder, so its identity is the mount point
	// the path resolves to, not the drive letter. The answer is never longer
	// than the path it is asked about, so a buffer that size always fits.
	mount := make([]uint16, max(len(p), windows.MAX_PATH)+1)
	if err := windows.GetVolumePathName(&p[0], &mount[0], uint32(len(mount))); err != nil { // #nosec G115 -- the buffer is about the length of a Windows path, far below 4 billion
		return Volume{}, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(&p[0], &free, &total, &totalFree); err != nil {
		return Volume{}, err
	}
	return Volume{ID: windows.UTF16ToString(mount), Total: total, Free: free}, nil
}
