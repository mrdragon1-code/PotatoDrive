//go:build !linux

package sandbox

import (
	"errors"
	"testing"
)

func TestOutsideLinuxItSaysSo(t *testing.T) {
	if _, err := Confine(Paths{ReadWrite: []string{t.TempDir()}}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}
