//go:build !linux && !windows

package diskinfo

// Of is not available on this system.
func Of(path string) (Volume, error) { return Volume{}, ErrUnsupported }
