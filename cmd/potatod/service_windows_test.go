//go:build windows

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func value(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestServiceArgsAreAbsoluteAndComplete(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)
	if err := os.MkdirAll(filepath.Join("data", "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("shares", 0o755); err != nil {
		t.Fatal(err)
	}
	o, err := parseServe([]string{"-data", "data", "-share-root", "shares", "-domain", "nas.local",
		"-sftp-listen=", "-cert", `data\tls\c.pem`, "-key", `data\tls\k.pem`})
	if err != nil {
		t.Fatal(err)
	}
	args, err := serviceArgs(o)
	if err != nil {
		t.Fatal(err)
	}
	if args[0] != "serve" {
		t.Fatalf("args start with %q", args[0])
	}
	for _, flag := range []string{"-data", "-share-root", "-cert", "-key"} {
		if v := value(args, flag); !filepath.IsAbs(v) || !strings.HasPrefix(v, tmp) {
			t.Errorf("%s is %q, want an absolute path under %s", flag, v, tmp)
		}
	}
	if value(args, "-domain") != "nas.local" || !slices.Contains(args, "-sftp-listen=") {
		t.Errorf("options were lost: %q", args)
	}
	// What the service is registered with must parse back to the same options.
	back, err := parseServe(args[1:])
	if err != nil {
		t.Fatalf("the service's own arguments do not parse: %v", err)
	}
	if back.dir != o.dir || back.domain != o.domain || !slices.Equal(back.shareRoots, o.shareRoots) || back.sftpListen != "" {
		t.Errorf("parsed back differently: %+v vs %+v", back, o)
	}
}

func TestServiceArgsRefuseWhatTheServiceCouldNotUse(t *testing.T) {
	tmp := t.TempDir()
	data := filepath.Join(tmp, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"a certificate outside the data folder": {"-data", data, "-cert", filepath.Join(tmp, "c.pem"), "-key", filepath.Join(data, "k.pem")},
		"a key outside the data folder":         {"-data", data, "-cert", filepath.Join(data, "c.pem"), "-key", filepath.Join(tmp, "k.pem")},
		"a folder that only starts like it":     {"-data", data, "-cert", data + `x\c.pem`, "-key", filepath.Join(data, "k.pem")},
		"-landlock":                             {"-data", data, "-landlock"},
	} {
		o, err := parseServe(args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := serviceArgs(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
