// Package sftpd serves the shares over SFTP. Clients sign in with an SSH key
// registered to their account; passwords are never accepted. Only the sftp
// subsystem is offered: no shell, no command execution, no port forwarding.
package sftpd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"potatodrive/internal/accounts"
	"potatodrive/internal/audit"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
)

// Config tunes the server.
type Config struct {
	// HandshakeTimeout bounds the time from connecting to signing in.
	HandshakeTimeout time.Duration
	// IdleTimeout drops a connection that sends nothing for this long.
	IdleTimeout time.Duration
	// MaxConns bounds open connections in all, MaxConnsPerIP from one address.
	MaxConns, MaxConnsPerIP int
	// MaxFileBytes caps the size a file may reach through SFTP writes.
	MaxFileBytes int64
	// KeyRecheck is how often an open connection checks that its key still
	// exists and its user is still enabled.
	KeyRecheck time.Duration
}

// DefaultConfig allows 30 s to sign in, 15 min of silence, 256 connections in
// all and 16 from one address, and files up to 16 GiB.
var DefaultConfig = Config{HandshakeTimeout: 30 * time.Second, IdleTimeout: 15 * time.Minute,
	MaxConns: 256, MaxConnsPerIP: 16, MaxFileBytes: 16 << 30, KeyRecheck: 30 * time.Second}

// Server accepts SFTP connections.
type Server struct {
	cfg   Config
	acc   *accounts.Service
	st    *store.Store
	audit *audit.Log
	log   *slog.Logger
	ssh   *ssh.ServerConfig

	mu    sync.Mutex
	total int
	perIP map[netip.Addr]int
}

const permUserID = "potatodrive-user-id"
const permKeyID = "potatodrive-key-id"

// New returns a server that signs with hostKey.
func New(acc *accounts.Service, st *store.Store, auditLog *audit.Log, hostKey ssh.Signer, cfg Config, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, acc: acc, st: st, audit: auditLog, log: log, perIP: make(map[netip.Addr]int)}
	sc := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519},
			Ciphers:      []string{ssh.CipherChaCha20Poly1305, ssh.CipherAES256GCM, ssh.CipherAES128GCM},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"},
		},
		MaxAuthTries:  6,
		ServerVersion: "SSH-2.0-PotatoDrive",
		// Called both when a client asks whether a key would do and after it
		// signed with it; the library grants the login only in the second case.
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			who, keyID, err := acc.SSHKeyIdentity(context.Background(), key)
			if err != nil {
				return nil, errors.New("key not accepted")
			}
			return &ssh.Permissions{Extensions: map[string]string{
				permUserID: strconv.FormatInt(who.ID, 10),
				permKeyID:  strconv.FormatInt(keyID, 10),
			}}, nil
		},
	}
	sc.AddHostKey(hostKey)
	s.ssh = sc
	return s
}

// Serve accepts connections on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handle(ctx, conn)
	}
}

func addrOf(c net.Conn) netip.Addr {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// admit counts a new connection and reports whether it fits the limits.
func (s *Server) admit(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= s.cfg.MaxConns || s.perIP[ip] >= s.cfg.MaxConnsPerIP {
		return false
	}
	s.total++
	s.perIP[ip]++
	return true
}

func (s *Server) leave(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

// idleConn pushes the connection's deadline forward whenever data moves, so
// a silent client is dropped after idle. Until the sign-in is done a fixed
// deadline also applies, so a client that trickles bytes cannot stretch the
// handshake forever.
type idleConn struct {
	net.Conn
	idle time.Duration
	hard atomic.Int64 // unix nanoseconds; 0 once signed in
}

func (c *idleConn) extend() {
	d := time.Now().Add(c.idle)
	if h := c.hard.Load(); h != 0 && time.Unix(0, h).Before(d) {
		d = time.Unix(0, h)
	}
	_ = c.Conn.SetDeadline(d)
}

func (c *idleConn) Read(p []byte) (int, error) {
	c.extend()
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	c.extend()
	return c.Conn.Write(p)
}

func (s *Server) handle(ctx context.Context, raw net.Conn) {
	ip := addrOf(raw)
	if !s.admit(ip) {
		_ = raw.Close()
		return
	}
	defer s.leave(ip)
	defer raw.Close()

	conn := &idleConn{Conn: raw, idle: s.cfg.IdleTimeout}
	conn.hard.Store(time.Now().Add(s.cfg.HandshakeTimeout).UnixNano())
	conn.extend()
	sconn, chans, reqs, err := ssh.NewServerConn(conn, s.ssh)
	if err != nil {
		return // failed or abandoned sign-in; the client learns nothing more
	}
	defer sconn.Close()
	conn.hard.Store(0) // signed in: only the idle timeout applies now
	conn.extend()

	userID, _ := strconv.ParseInt(sconn.Permissions.Extensions[permUserID], 10, 64)
	keyID, _ := strconv.ParseInt(sconn.Permissions.Extensions[permKeyID], 10, 64)
	u, err := s.st.UserByID(ctx, userID)
	if err != nil || u.Disabled {
		return
	}
	who := accounts.Identity{ID: u.ID, Name: u.Name, IsAdmin: u.IsAdmin}
	_ = s.acc.TouchSSHKey(ctx, keyID)
	record := func(action, target, outcome string) {
		if err := s.audit.Record(ctx, audit.Event{ActorID: who.ID, Actor: who.Name, IP: ip.String(),
			Action: action, Target: target, Outcome: outcome}); err != nil {
			s.log.Error("audit record failed", "action", action, "err", err)
		}
	}
	record("login.ssh", "", audit.OK)

	// End the connection when the server stops, or when the key that opened
	// it is removed or its user disabled.
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.watch(connCtx, sconn, keyID)

	go ssh.DiscardRequests(reqs) // global requests such as port forwarding: refused
	var sessions atomic.Int32
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "only sftp is offered")
			continue
		}
		if sessions.Load() >= maxSessionsPerConn {
			_ = nc.Reject(ssh.ResourceShortage, "too many sessions on one connection")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		sessions.Add(1)
		go func() {
			defer sessions.Add(-1)
			s.session(connCtx, ch, chReqs, who, record)
		}()
	}
}

// maxSessionsPerConn bounds the SFTP sessions one connection may run at once.
const maxSessionsPerConn = 4

// watch closes the connection when ctx ends or its key stops being valid.
func (s *Server) watch(ctx context.Context, conn ssh.Conn, keyID int64) {
	t := time.NewTicker(s.cfg.KeyRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return
		case <-t.C:
			if !s.acc.SSHKeyValid(ctx, keyID) {
				_ = conn.Close()
				return
			}
		}
	}
}

// isSFTPSubsystem reports whether a "subsystem" request payload names sftp:
// an SSH string, a 4-byte length followed by that many bytes.
func isSFTPSubsystem(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(payload)
	return uint64(n) == uint64(len(payload)-4) && string(payload[4:]) == "sftp" // #nosec G115 -- payload has at least 4 bytes here, so the length is not negative
}

// session waits for the sftp subsystem request and refuses everything else:
// shells, commands, terminals, environment variables, agent forwarding.
func (s *Server) session(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, who accounts.Identity, record func(string, string, string)) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "subsystem" || !isSFTPSubsystem(req.Payload) {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		_ = req.Reply(true, nil)
		// Later requests on this channel (window changes and the like) are
		// still read and refused, or the connection would stall.
		go ssh.DiscardRequests(reqs)
		view := userfs.New(s.st, who.ID)
		h := &handlers{ctx: ctx, fs: view, record: record, maxFile: s.cfg.MaxFileBytes}
		server := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h})
		if err := server.Serve(); err != nil && !errors.Is(err, os.ErrClosed) {
			s.log.Debug("sftp session ended", "user", who.Name, "err", err)
		}
		_ = server.Close()
		_ = view.Close()
		return
	}
}

// LoadOrCreateHostKey reads the server's Ed25519 host key from path, creating
// it on first start.
func LoadOrCreateHostKey(path string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the server's own host key file, in its data folder
	if err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "potatodrive host key")
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the server's own host key file, in its data folder
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("sftpd: %w", err)
	}
	return ssh.NewSignerFromKey(priv)
}
