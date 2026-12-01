//go:build !linux

package sandbox

// Confine is not available outside Linux.
func Confine(Paths) (Report, error) {
	return Report{}, ErrUnavailable
}
