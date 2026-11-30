package tlscert

import (
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"testing"
)

func TestLoadOrCreate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	cert, err := LoadOrCreate(dir, []string{"localhost", "drive.lan", "127.0.0.1", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{"localhost", "drive.lan"}) {
		t.Errorf("DNS names = %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 2 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("IP addresses = %v", leaf.IPAddresses)
	}
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Errorf("unexpected usage: CA=%v ext=%v", leaf.IsCA, leaf.ExtKeyUsage)
	}

	again, err := LoadOrCreate(dir, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(again) != Fingerprint(cert) {
		t.Fatal("a second start made a new certificate")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, "key.pem"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
		}
	}
	if !regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`).MatchString(Fingerprint(cert)) {
		t.Errorf("fingerprint %q has an unexpected form", Fingerprint(cert))
	}
}

func TestLoadOrCreateRefusesACorruptPair(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("garbage"), 0o644)
	os.WriteFile(filepath.Join(dir, "key.pem"), []byte("garbage"), 0o600)
	if _, err := LoadOrCreate(dir, []string{"localhost"}); err == nil {
		t.Fatal("a corrupt certificate was silently replaced")
	}
}

func TestNewNameGetsANewCertificate(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreate(dir, []string{"localhost", "drive.lan"})
	if err != nil {
		t.Fatal(err)
	}
	same, _ := LoadOrCreate(dir, []string{"drive.lan"})
	if Fingerprint(same) != Fingerprint(first) {
		t.Fatal("a subset of the names made a new certificate")
	}
	moved, err := LoadOrCreate(dir, []string{"localhost", "files.example"})
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(moved) == Fingerprint(first) {
		t.Fatal("a new domain kept a certificate that does not cover it")
	}
	if err := moved.Leaf.VerifyHostname("files.example"); err != nil {
		t.Fatalf("the new certificate does not cover the new name: %v", err)
	}
}

func TestStaleTemporaryKeyFileIsReplaced(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "key.pem.tmp"), []byte("leftover"), 0o666)
	if _, err := LoadOrCreate(dir, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "key.pem.tmp")); err == nil {
		t.Fatal("the leftover temporary key file is still there")
	}
}
