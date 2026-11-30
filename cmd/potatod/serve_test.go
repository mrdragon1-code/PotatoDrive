package main

import (
	"math"
	"testing"
)

func TestUploadLimit(t *testing.T) {
	const most = math.MaxInt64 >> 20
	for _, c := range []struct {
		mib  int64
		want int64
		ok   bool
	}{
		{1, 1 << 20, true},
		{16 * 1024, 16 << 30, true},
		{most, most << 20, true},
		{0, 0, false},        // would mean "no file at all"
		{-1, 0, false},       // would wrap into an enormous limit
		{most + 1, 0, false}, // would wrap while shifting
		{math.MaxInt64, 0, false},
		{math.MinInt64, 0, false},
	} {
		got, err := uploadLimit(c.mib)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("uploadLimit(%d) = %d, %v; want %d, ok=%v", c.mib, got, err, c.want, c.ok)
		}
		if c.ok && got <= 0 {
			t.Errorf("uploadLimit(%d) = %d: a limit that is not positive", c.mib, got)
		}
	}
}
