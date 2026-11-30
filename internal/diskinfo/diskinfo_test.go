package diskinfo

import (
	"runtime"
	"testing"
)

func TestOf(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("not supported here")
	}
	dir := t.TempDir()
	v, err := Of(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v.ID == "" || v.Total == 0 || v.Free > v.Total {
		t.Fatalf("implausible volume: %+v", v)
	}
	again, err := Of(dir)
	if err != nil || again.ID != v.ID {
		t.Fatalf("the same folder gave another volume: %+v, %v", again, err)
	}
	if _, err := Of(dir + string(rune(0)) + "x"); err == nil {
		t.Error("a path with a NUL byte was accepted")
	}
}
