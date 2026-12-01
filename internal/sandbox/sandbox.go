// Package sandbox confines the running server to the folders it needs, with
// the kernel's help, so that a bug that lets someone steer it still cannot
// reach anything else on the machine.
//
// On Linux this is Landlock. Once applied it cannot be lifted, it covers every
// thread of the process, and it is inherited by anything the process starts.
// Elsewhere Confine reports ErrUnavailable.
package sandbox

import "errors"

// ErrUnavailable means this system cannot confine the server: not Linux, or a
// kernel without Landlock (or with it turned off).
var ErrUnavailable = errors.New("confinement is not available on this system")

// MinABI is the oldest Landlock the server accepts. Version 2 (Linux 5.19) is
// the first that lets a file move from one folder to another inside the
// allowed ones; without it, moving a file between folders of a share would
// fail.
const MinABI = 2

// Paths says what the confined server may reach. Everything else on the file
// system is refused, reading included.
type Paths struct {
	// ReadWrite folders: the data folder, every share, every folder shares
	// may be created in. Files can be read, written, created, removed and
	// moved anywhere below them.
	ReadWrite []string
	// ReadOnly folders and files the program reads while it runs, such as
	// the time zone database. Ones that do not exist are skipped.
	ReadOnly []string
}

// Report says what was applied.
type Report struct {
	// ABI is the Landlock version of the running kernel.
	ABI int
}

// SystemReadOnly are the system files a running server may still read: time
// zones, and how the machine resolves names.
var SystemReadOnly = []string{
	"/usr/share/zoneinfo",
	"/etc/localtime",
	"/etc/hosts",
	"/etc/resolv.conf",
	"/etc/nsswitch.conf",
}
