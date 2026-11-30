//go:build windows

package diskinfo

import (
	"golang.org/x/sys/windows"
)

// Of returns the volume that holds path.
func Of(path string) (Volume, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Volume{}, err
	}
	// A volume can be mounted on a folder, so its identity is the mount point
	// the path resolves to, not the drive letter.
	mount := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(p, &mount[0], uint32(len(mount))); err != nil {
		return Volume{}, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return Volume{}, err
	}
	return Volume{ID: windows.UTF16ToString(mount), Total: total, Free: free}, nil
}
