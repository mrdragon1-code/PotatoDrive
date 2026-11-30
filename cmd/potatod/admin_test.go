package main

import (
	"strings"
	"testing"

	"potatodrive/internal/auth"
)

func TestReadPasswordLine(t *testing.T) {
	cases := map[string]string{
		"correct horse battery\n":               "correct horse battery",
		"correct horse battery\r\n":             "correct horse battery",
		"correct horse battery":                 "correct horse battery",
		"\xef\xbb\xbfcorrect horse battery\r\n": "correct horse battery", // PowerShell pipe
		"first line\nsecond line\n":             "first line",
		"  spaces kept  \n":                     "  spaces kept  ",
		"":                                      "",
	}
	for in, want := range cases {
		got, err := readPasswordLine(strings.NewReader(in))
		if err != nil || got != want {
			t.Errorf("readPasswordLine(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestReadPasswordLineIsBounded(t *testing.T) {
	got, err := readPasswordLine(strings.NewReader(strings.Repeat("a", 1<<20) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > auth.MaxPasswordBytes+8 {
		t.Fatalf("read %d bytes of a password line", len(got))
	}
	if auth.CheckPassword(got) == nil {
		t.Fatal("an overlong piped password passed the policy")
	}
}
