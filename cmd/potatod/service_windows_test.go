//go:build windows

package main

import "testing"

func TestHasFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"-data", `C:\d`}, true},
		{[]string{"--data", `C:\d`}, true},
		{[]string{`-data=C:\d`}, true},
		{[]string{`--data=C:\d`}, true},
		{[]string{"-listen", ":8443"}, false},
		{[]string{"-database", "x"}, false},
		{nil, false},
	} {
		if got := hasFlag(c.args, "data"); got != c.want {
			t.Errorf("hasFlag(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}
