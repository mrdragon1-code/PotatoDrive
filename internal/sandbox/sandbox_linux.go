//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsys "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// Confine applies the rules to the whole process. It fails, and applies
// nothing, if the kernel's Landlock is older than MinABI or missing: the
// library's best-effort mode would otherwise succeed while enforcing nothing,
// which is the one outcome a person who asked for confinement must not get.
func Confine(p Paths) (Report, error) {
	// The local time zone is read once and kept; reading it now means the
	// confined server never needs /etc/localtime.
	_ = time.Local.String()
	_ = time.Now().Local()

	abi, err := llsys.LandlockGetABIVersion()
	switch {
	case errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || (err == nil && abi < 1):
		return Report{}, fmt.Errorf("%w: this kernel has no Landlock, or it is turned off (see the lsm= boot option)", ErrUnavailable)
	case err != nil:
		// Something else stopped the question, such as a container's filter.
		return Report{}, fmt.Errorf("%w: asking the kernel for Landlock failed: %v", ErrUnavailable, err)
	}
	if abi < MinABI {
		return Report{ABI: abi}, fmt.Errorf("%w: Landlock %d is too old, version %d (Linux 5.19) or newer is needed", ErrUnavailable, abi, MinABI)
	}
	for _, dir := range p.ReadWrite {
		info, err := os.Stat(dir)
		if err != nil {
			return Report{ABI: abi}, fmt.Errorf("a folder to allow cannot be opened: %w", err)
		}
		if !info.IsDir() {
			return Report{ABI: abi}, fmt.Errorf("%s is not a folder", dir)
		}
	}

	// The newest version this program knows, lowered to what the kernel has:
	// the check above makes sure that is at least MinABI, so "best effort"
	// here can only drop rights added after version 2, never the whole thing.
	cfg := landlock.V7.BestEffort()
	// Landlock refuses rights on a file that only make sense for a folder, so
	// each read-only path gets the kind of rule that fits what it is.
	var roDirs, roFiles []string
	for _, p := range p.ReadOnly {
		switch info, err := os.Stat(p); {
		case err != nil:
			// Missing on this system: nothing to allow.
		case info.IsDir():
			roDirs = append(roDirs, p)
		default:
			roFiles = append(roFiles, p)
		}
	}
	var rules []landlock.Rule
	if len(roDirs) > 0 {
		rules = append(rules, landlock.RODirs(roDirs...))
	}
	if len(roFiles) > 0 {
		rules = append(rules, landlock.ROFiles(roFiles...))
	}
	if len(p.ReadWrite) > 0 {
		rules = append(rules, landlock.RWDirs(p.ReadWrite...).WithRefer())
	}
	if err := cfg.RestrictPaths(rules...); err != nil {
		return Report{ABI: abi}, fmt.Errorf("landlock: %w", err)
	}
	return Report{ABI: abi}, nil
}
