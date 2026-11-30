// Package diskinfo reports the size of the volume a folder lives on, so the
// overview can say how much room is left.
package diskinfo

import "errors"

// Volume is a mounted file system.
type Volume struct {
	// ID is equal for two folders on the same volume.
	ID string
	// Total is the size of the volume, Free what a user of this server may
	// still write.
	Total, Free uint64
}

// ErrUnsupported is returned on systems this package has no code for.
var ErrUnsupported = errors.New("diskinfo: not supported on this system")
