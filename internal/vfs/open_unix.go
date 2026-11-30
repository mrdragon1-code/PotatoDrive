//go:build unix

package vfs

import "syscall"

// openNoBlock keeps open from waiting forever on a named pipe that replaced a
// regular file after the path was checked. It is harmless on regular files.
const openNoBlock = syscall.O_NONBLOCK
