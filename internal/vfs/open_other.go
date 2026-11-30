//go:build !unix

package vfs

// openNoBlock is only needed where named pipes can be opened by path.
const openNoBlock = 0
