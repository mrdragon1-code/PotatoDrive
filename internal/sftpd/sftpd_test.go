package sftpd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"potatodrive/internal/accounts"
	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/auth"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
)

const pw = "correct horse battery"

var ctx = context.Background()

type env struct {
	t        *testing.T
	addr     string
	hostKey  ssh.PublicKey
	st       *store.Store
	acc      *accounts.Service
	shareDir string
	other    string
	outside  string
	keys     map[string]ssh.Signer
	cancel   context.CancelFunc
}

// newEnv serves "docs" (alice writes, bob reads, carol nothing) and "other"
// (alice writes) over SFTP. Each user has an Ed25519 key.
func newEnv(t *testing.T, mutate ...func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "potato.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hasher, _ := auth.NewHasher(auth.Params{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 4)
	box, _ := secretbox.New(bytes.Repeat([]byte{1}, secretbox.KeySize))
	acc, err := accounts.New(st, hasher, box, accounts.DefaultConfig)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, acc: acc, keys: map[string]ssh.Signer{},
		shareDir: filepath.Join(dir, "docs"), other: filepath.Join(dir, "other"), outside: filepath.Join(dir, "secret.txt")}
	os.Mkdir(e.shareDir, 0o755)
	os.Mkdir(e.other, 0o755)
	os.WriteFile(e.outside, []byte("top secret"), 0o644)
	os.WriteFile(filepath.Join(e.shareDir, "readme.txt"), []byte("hello"), 0o644)
	docs, _ := st.CreateShare(ctx, "docs", e.shareDir)
	other, _ := st.CreateShare(ctx, "other", e.other)
	for name, level := range map[string]acl.Level{"alice": acl.Write, "bob": acl.Read, "carol": acl.None} {
		u, err := acc.CreateUser(ctx, name, pw, false)
		if err != nil {
			t.Fatal(err)
		}
		if level != acl.None {
			st.SetACL(ctx, docs.ID, store.Principal{UserID: u.ID}, level, false)
		}
		if name == "alice" {
			st.SetACL(ctx, other.ID, store.Principal{UserID: u.ID}, acl.Write, false)
		}
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(priv)
		if _, err := acc.AddSSHKey(ctx, u.ID, pw, name+" laptop", string(ssh.MarshalAuthorizedKey(signer.PublicKey()))); err != nil {
			t.Fatal(err)
		}
		e.keys[name] = signer
	}

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPriv)
	e.hostKey = host.PublicKey()
	cfg := DefaultConfig
	cfg.IdleTimeout = 5 * time.Second
	cfg.KeyRecheck = 200 * time.Millisecond
	cfg.MaxFileBytes = 1 << 20
	for _, m := range mutate {
		m(&cfg)
	}
	srv := New(acc, st, audit.New(st, []byte("k")), host, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	e.cancel = cancel
	go srv.Serve(sctx, ln)
	e.addr = ln.Addr().String()
	return e
}

func (e *env) dial(user string, signer ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(e.hostKey),
		Timeout:         5 * time.Second,
	})
}

func (e *env) sftp(user string) *sftp.Client {
	e.t.Helper()
	conn, err := e.dial(user, e.keys[user])
	if err != nil {
		e.t.Fatalf("dial as %s: %v", user, err)
	}
	c, err := sftp.NewClient(conn)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close(); conn.Close() })
	return c
}

func names(t *testing.T, c *sftp.Client, dir string) []string {
	t.Helper()
	infos, err := c.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, i := range infos {
		out = append(out, i.Name())
	}
	sort.Strings(out)
	return out
}

func TestRootListsReachableShares(t *testing.T) {
	e := newEnv(t)
	if got := names(t, e.sftp("alice"), "/"); strings.Join(got, ",") != "docs,other" {
		t.Errorf("alice sees %v", got)
	}
	if got := names(t, e.sftp("bob"), "/"); strings.Join(got, ",") != "docs" {
		t.Errorf("bob sees %v", got)
	}
	carol := e.sftp("carol")
	if got := names(t, carol, "/"); len(got) != 0 {
		t.Errorf("carol sees %v", got)
	}
	if _, err := carol.Stat("/docs"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("carol stat /docs: %v, want not exist", err)
	}
}

func TestReadWriteFollowsTheACL(t *testing.T) {
	e := newEnv(t)
	alice := e.sftp("alice")
	f, err := alice.Create("/docs/notes/../report.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("quarterly"))
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "report.txt")); string(b) != "quarterly" {
		t.Fatalf("written file reads %q", b)
	}
	if err := alice.Mkdir("/docs/dir"); err != nil {
		t.Fatal(err)
	}
	if err := alice.Rename("/docs/report.txt", "/docs/dir/report.txt"); err != nil {
		t.Fatal(err)
	}

	bob := e.sftp("bob")
	r, err := bob.Open("/docs/readme.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hello" {
		t.Fatalf("bob read %q", b)
	}
	if _, err := bob.Create("/docs/bob.txt"); err == nil {
		t.Error("read-only bob created a file")
	}
	if err := bob.Remove("/docs/readme.txt"); err == nil {
		t.Error("read-only bob deleted a file")
	}
	if err := bob.Mkdir("/docs/b"); err == nil {
		t.Error("read-only bob made a folder")
	}
	if err := bob.Rename("/docs/readme.txt", "/docs/x.txt"); err == nil {
		t.Error("read-only bob renamed a file")
	}
	if _, err := os.Stat(filepath.Join(e.shareDir, "bob.txt")); err == nil {
		t.Fatal("bob's file exists on disk")
	}
}

func TestNothingOutsideTheShares(t *testing.T) {
	e := newEnv(t)
	alice := e.sftp("alice")
	for _, p := range []string{"/docs/../secret.txt", "/../secret.txt", "../../secret.txt", e.outside, "/docs/..\\secret.txt"} {
		if f, err := alice.Open(p); err == nil {
			b, _ := io.ReadAll(f)
			f.Close()
			t.Errorf("Open(%q) read %q", p, b)
		}
	}
	// The share list itself and the top of a share cannot be changed.
	for _, p := range []string{"/newshare", "/docs"} {
		if err := alice.Mkdir(p); err == nil {
			t.Errorf("Mkdir(%q) succeeded", p)
		}
	}
	if err := alice.Remove("/docs"); err == nil {
		t.Error("removed a share's top folder")
	}
	if err := alice.Rename("/docs/readme.txt", "/other/readme.txt"); err == nil {
		t.Error("moved a file between shares")
	}
	if err := alice.Symlink("/docs/readme.txt", "/docs/link"); err == nil {
		t.Error("made a symlink")
	}
	if err := alice.Remove("/docs/readme.txt"); err != nil {
		t.Fatalf("Remove of a file: %v", err)
	}
	// A folder with content is never removed: there is no recursive delete
	// over SFTP. (The client falls back from Remove to RemoveDirectory by
	// itself, so only the outcome on disk is checked.)
	alice.Mkdir("/docs/d")
	f, _ := alice.Create("/docs/d/keep.txt")
	f.Close()
	if err := alice.Remove("/docs/d"); err == nil {
		t.Error("removed a folder that is not empty")
	}
	if err := alice.RemoveDirectory("/docs/d"); err == nil {
		t.Error("RemoveDirectory removed a folder that is not empty")
	}
	if _, err := os.Stat(filepath.Join(e.shareDir, "d", "keep.txt")); err != nil {
		t.Fatal("the folder's content is gone")
	}
	alice.Remove("/docs/d/keep.txt")
	if err := alice.RemoveDirectory("/docs/d"); err != nil {
		t.Errorf("RemoveDirectory of an empty folder: %v", err)
	}
	if b, _ := os.ReadFile(e.outside); string(b) != "top secret" {
		t.Fatal("the file outside the shares changed")
	}
}

func TestTemporaryUploadFilesAreHidden(t *testing.T) {
	e := newEnv(t)
	os.WriteFile(filepath.Join(e.shareDir, ".pdupload-abc"), []byte("partial"), 0o644)
	alice := e.sftp("alice")
	for _, n := range names(t, alice, "/docs") {
		if strings.HasPrefix(n, ".pdupload-") {
			t.Fatal("a temporary upload file is listed")
		}
	}
	if _, err := alice.Open("/docs/.pdupload-abc"); err == nil {
		t.Error("opened a temporary upload file")
	}
	if _, err := alice.Create("/docs/.pdupload-new"); err == nil {
		t.Error("created a file with the temporary prefix")
	}
}

func TestOnlySFTPIsOffered(t *testing.T) {
	e := newEnv(t)
	conn, err := e.dial("alice", e.keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Run("cat /etc/passwd"); err == nil {
		t.Error("a command ran")
	}
	sess.Close()
	sess, _ = conn.NewSession()
	if err := sess.Shell(); err == nil {
		t.Error("a shell started")
	}
	sess.Close()
	if _, err := conn.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("port forwarding to the server's network worked")
	}
	if _, err := conn.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("remote port forwarding worked")
	}
}

func TestSignInRules(t *testing.T) {
	e := newEnv(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := ssh.NewSignerFromKey(priv)
	if _, err := e.dial("alice", stranger); err == nil {
		t.Error("an unknown key signed in")
	}
	// The key decides the account, not the name the client sends.
	conn, err := e.dial("bob", e.keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	c, _ := sftp.NewClient(conn)
	if got := names(t, c, "/"); strings.Join(got, ",") != "docs,other" {
		t.Errorf("alice's key with the name bob sees %v, want alice's shares", got)
	}
	c.Close()
	conn.Close()

	// Passwords are never accepted.
	_, err = ssh.Dial("tcp", e.addr, &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.FixedHostKey(e.hostKey), Timeout: 5 * time.Second})
	if err == nil {
		t.Error("a password signed in")
	}

	// Disabling a user locks out new connections and open ones.
	bob := e.sftp("bob")
	if _, err := bob.Stat("/docs/readme.txt"); err != nil {
		t.Fatal(err)
	}
	bobUser, _ := e.st.UserByName(ctx, "bob")
	e.st.SetUserDisabled(ctx, bobUser.ID, true)
	if _, err := bob.Stat("/docs/readme.txt"); err == nil {
		t.Error("an open connection of a disabled user still reads")
	}
	if _, err := e.dial("bob", e.keys["bob"]); err == nil {
		t.Error("a disabled user signed in")
	}
}

func TestKeyRules(t *testing.T) {
	e := newEnv(t)
	alice, _ := e.st.UserByName(ctx, "alice")
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	weakSigner, _ := ssh.NewSignerFromKey(weak)
	if _, err := e.acc.AddSSHKey(ctx, alice.ID, pw, "old", string(ssh.MarshalAuthorizedKey(weakSigner.PublicKey()))); !errors.Is(err, accounts.ErrBadKey) {
		t.Errorf("a 2048-bit RSA key: %v, want ErrBadKey", err)
	}
	for _, bad := range []string{"", "ssh-ed25519", "not a key", "ssh-dss AAAAB3NzaC1kc3MAAACBAP", strings.Repeat("A", 5000)} {
		if _, err := e.acc.AddSSHKey(ctx, alice.ID, pw, "x", bad); !errors.Is(err, accounts.ErrBadKey) {
			t.Errorf("AddSSHKey(%.20q) = %v, want ErrBadKey", bad, err)
		}
	}
	line := string(ssh.MarshalAuthorizedKey(e.keys["bob"].PublicKey()))
	if _, err := e.acc.AddSSHKey(ctx, alice.ID, pw, "stolen", line); !errors.Is(err, store.ErrExists) {
		t.Errorf("bob's key added to alice: %v, want store.ErrExists", err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	if _, err := e.acc.AddSSHKey(ctx, alice.ID, "wrong password!", "new", string(ssh.MarshalAuthorizedKey(s.PublicKey()))); !errors.Is(err, accounts.ErrInvalidCredentials) {
		t.Errorf("adding a key with a wrong password: %v", err)
	}
}

func TestConnectionLimitPerAddress(t *testing.T) {
	e := newEnv(t)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < DefaultConfig.MaxConnsPerIP; i++ {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond) // let the server count them
	if _, err := e.dial("alice", e.keys["alice"]); err == nil {
		t.Fatal("a connection past the per-address limit was served")
	}
	conns[0].Close()
	conns = conns[1:]
	time.Sleep(200 * time.Millisecond)
	c, err := e.dial("alice", e.keys["alice"])
	if err != nil {
		t.Fatalf("after one closed: %v", err)
	}
	c.Close()
}

func TestHostKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_host_ed25519_key")
	a, err := LoadOrCreateHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(a.PublicKey()) != ssh.FingerprintSHA256(b.PublicKey()) {
		t.Fatal("the host key changed between starts")
	}
	if a.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("host key type %s", a.PublicKey().Type())
	}
}

func TestFileSizeIsCapped(t *testing.T) {
	e := newEnv(t) // files up to 1 MiB
	alice := e.sftp("alice")
	f, err := alice.Create("/docs/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), 1<<20); err == nil {
		t.Error("a write past the size cap was accepted")
	}
	if _, err := f.WriteAt([]byte("x"), 1<<40); err == nil {
		t.Error("a sparse write far past the cap was accepted")
	}
	f.Close()
	if err := alice.Truncate("/docs/big.bin", 1<<30); err == nil {
		t.Error("truncate grew a file past the cap")
	}
	if fi, err := os.Stat(filepath.Join(e.shareDir, "big.bin")); err != nil || fi.Size() > 1<<20 {
		t.Fatalf("file on disk: %v, %v", fi, err)
	}
}

func TestSessionsPerConnectionAreCapped(t *testing.T) {
	e := newEnv(t)
	conn, err := e.dial("alice", e.keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var clients []*sftp.Client
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	for i := 0; i < maxSessionsPerConn; i++ {
		c, err := sftp.NewClient(conn)
		if err != nil {
			t.Fatalf("session %d: %v", i+1, err)
		}
		clients = append(clients, c)
	}
	if c, err := sftp.NewClient(conn); err == nil {
		c.Close()
		t.Fatal("a session past the per-connection cap was opened")
	}
}

// Requests sent on the channel after sftp starts are still answered, so a
// client cannot stall the connection by sending many.
func TestRequestsAfterSubsystemDoNotStall(t *testing.T) {
	e := newEnv(t)
	conn, err := e.dial("alice", e.keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ch, reqs, err := conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatalf("subsystem: %v, %v", ok, err)
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			ch.SendRequest("env", true, ssh.Marshal(struct{ K, V string }{"A", "B"}))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("requests after the subsystem went unanswered")
	}
}

func TestSubsystemNameMustBeExact(t *testing.T) {
	good := ssh.Marshal(struct{ Name string }{"sftp"})
	if !isSFTPSubsystem(good) {
		t.Fatal("sftp not recognised")
	}
	bad := [][]byte{nil, {0, 0, 0}, ssh.Marshal(struct{ Name string }{"sftp2"}), append([]byte{0, 0, 0, 9}, []byte("sftp")...)}
	for _, b := range bad {
		if isSFTPSubsystem(b) {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestDeletedKeyEndsOpenConnection(t *testing.T) {
	e := newEnv(t) // keys are re-checked every 200 ms
	alice := e.sftp("alice")
	if _, err := alice.Stat("/docs/readme.txt"); err != nil {
		t.Fatal(err)
	}
	u, _ := e.st.UserByName(ctx, "alice")
	keys, _ := e.acc.SSHKeys(ctx, u.ID)
	if err := e.acc.DeleteSSHKey(ctx, u.ID, keys[0].ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if _, err := alice.Stat("/docs/readme.txt"); err == nil {
		t.Fatal("a connection outlived the key that opened it")
	}
}

// Stopping the server closes open connections themselves, not only the
// operations on them.
func TestShutdownClosesConnections(t *testing.T) {
	e := newEnv(t)
	conn, err := e.dial("alice", e.keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Use the connection first, so the server has finished setting it up and
	// only the shutdown can close it.
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stat("/docs/readme.txt"); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { conn.Wait(); close(closed) }()
	e.cancel()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection stayed open after the server stopped")
	}
}

func TestTotalConnectionLimit(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxConns = 2; c.MaxConnsPerIP = 10 })
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := e.dial("alice", e.keys["alice"]); err == nil {
		t.Fatal("a connection past the total limit was served")
	}
}
