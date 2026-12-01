package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"potatodrive/internal/accounts"
	"potatodrive/internal/httpapi"
	"potatodrive/internal/sandbox"
	"potatodrive/internal/sftpd"
	"potatodrive/internal/spacescan"
	"potatodrive/internal/tlscert"
	"potatodrive/internal/webdavd"
	"potatodrive/internal/webui"
)

// serveOptions are the flags of potatod serve. The Windows service is
// installed with the same ones, checked the same way.
type serveOptions struct {
	dir                                                   string
	listen, sftpListen, domain, origin, certFile, keyFile string
	maxUploadMiB                                          int64
	shareRoots                                            []string
	confine                                               bool
}

func parseServe(args []string) (*serveOptions, error) {
	o := &serveOptions{}
	dir, err := parse("serve", args, func(fs *flag.FlagSet) {
		fs.Func("share-root", "`folder` under which admins may create shares from the web; repeat for more",
			func(v string) error {
				abs, err := filepath.Abs(v)
				if err != nil {
					return err
				}
				if info, err := os.Stat(abs); err != nil || !info.IsDir() {
					return fmt.Errorf("%s is not an existing folder", abs)
				}
				o.shareRoots = append(o.shareRoots, abs)
				return nil
			})
		fs.StringVar(&o.listen, "listen", ":8443", "`address` for HTTPS and WebDAV")
		fs.StringVar(&o.sftpListen, "sftp-listen", ":2222", "`address` for SFTP; empty turns SFTP off")
		fs.StringVar(&o.domain, "domain", "localhost", "host `name` clients use; passkeys are bound to it")
		fs.StringVar(&o.origin, "origin", "", "full `URL` clients open, if not https://DOMAIN:PORT")
		fs.StringVar(&o.certFile, "cert", "", "TLS certificate `file`; a self-signed one is made if empty")
		fs.StringVar(&o.keyFile, "key", "", "TLS private key `file`, with -cert")
		fs.Int64Var(&o.maxUploadMiB, "max-upload", 16*1024, "largest accepted file in `MiB`")
		fs.BoolVar(&o.confine, "landlock", false,
			"Linux: let the kernel confine the server to its data folder, its shares and the -share-root folders; refuse to start if it cannot")
	})
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	o.dir = abs
	return o, nil
}

func cmdServe(args []string) error {
	return serve(context.Background(), args, nil)
}

// serve runs the server until ctx ends or the process is asked to stop.
// ready, if not nil, is called once every listener is open.
func serve(parent context.Context, args []string, ready func()) error {
	o, err := parseServe(args)
	if err != nil {
		return err
	}
	dir, listen, sftpListen, domain, origin := o.dir, o.listen, o.sftpListen, o.domain, o.origin
	certFile, keyFile, maxUploadMiB, shareRoots, confine := o.certFile, o.keyFile, o.maxUploadMiB, o.shareRoots, o.confine
	if (certFile == "") != (keyFile == "") {
		return errors.New("-cert and -key go together")
	}
	maxUpload, err := uploadLimit(maxUploadMiB)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("-listen %q: %w", listen, err)
	}
	if origin == "" {
		origin = "https://" + net.JoinHostPort(domain, port)
		if port == "443" {
			origin = "https://" + domain
		}
	}
	if u, err := url.Parse(origin); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return fmt.Errorf("-origin %q must look like https://host[:port]", origin)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// Passkeys need a domain name: browsers refuse them on a bare IP address.
	var passkeys *accounts.PasskeyConfig
	if net.ParseIP(domain) == nil {
		passkeys = &accounts.PasskeyConfig{RPID: domain, DisplayName: "PotatoDrive", Origins: []string{origin}}
	} else {
		log.Warn("passkeys are off: they need a domain name, not an IP address", "domain", domain)
	}

	a, err := openApp(dir, passkeys)
	if err != nil {
		return err
	}
	defer a.Close()

	cert, err := loadCertificate(dir, certFile, keyFile, domain)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := httpapi.DefaultConfig
	cfg.MaxUploadBytes = maxUpload
	cfg.ShareRoots = shareRoots
	cfg.DAV = webdavd.New(a.acc, a.store, a.audit, cfg.MaxUploadBytes, log)
	cfg.UI = webui.Handler()
	scanner := spacescan.New(a.store, 6*time.Hour, log)
	cfg.ShareCreated = scanner.Kick
	cfg.Info = httpapi.ServerInfo{
		Name: domain, WebPort: originPort(origin),
		Fingerprint: tlscert.Fingerprint(cert), SelfSigned: certFile == "", Passkeys: passkeys != nil,
	}
	if sftpListen != "" {
		_, p, err := net.SplitHostPort(sftpListen)
		if err != nil {
			return fmt.Errorf("-sftp-listen %q: %w", sftpListen, err)
		}
		cfg.Info.SFTPPort = p
	}
	api := httpapi.New(a.acc, a.store, a.audit, cfg, log)
	// The scan must end before the database closes, so leaving waits for it.
	scanDone := make(chan struct{})
	go func() {
		scanner.Run(ctx)
		close(scanDone)
	}()
	defer func() {
		stop()
		select {
		case <-scanDone:
		case <-time.After(5 * time.Second):
			log.Warn("a measurement of the shares was still running at shutdown")
		}
	}()

	sftpFingerprint := "off"
	if sftpListen != "" {
		hostKey, err := sftpd.LoadOrCreateHostKey(filepath.Join(a.dir, "ssh_host_ed25519_key"))
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", sftpListen)
		if err != nil {
			return fmt.Errorf("SFTP: %w", err)
		}
		sftpFingerprint = ssh.FingerprintSHA256(hostKey.PublicKey()) + " on " + sftpListen
		scfg := sftpd.DefaultConfig
		scfg.MaxFileBytes = cfg.MaxUploadBytes
		srv := sftpd.New(a.acc, a.store, a.audit, hostKey, scfg, log)
		go func() {
			if err := srv.Serve(ctx, ln); err != nil {
				log.Error("SFTP server stopped", "err", err)
			}
		}()
	}
	go housekeeping(ctx, a, api, log)
	srv := &http.Server{
		Addr:              listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	// Everything the server opens by name before this point is open; from here
	// on it only needs its own folders.
	if confine {
		if err := confineServer(ctx, a, shareRoots, log); err != nil {
			return err
		}
	}

	users, err := a.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("PotatoDrive %s\n  Open:        %s\n  Drive:       %s/dav/ (WebDAV, sign in with an app token)\n  SFTP:        %s\n  Data:        %s\n  Certificate: %s\n",
		version, origin, origin, sftpFingerprint, a.dir, tlscert.Fingerprint(cert))
	if len(users) == 0 {
		fmt.Printf("  No users yet. Create the first one with:\n    potatod useradd -data %s -name admin -admin\n",
			strconv.Quote(a.dir))
	}

	// The port is taken here, so a port already in use is an error of serve
	// itself, before anyone is told the server is ready.
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("HTTPS: %w", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	if ready != nil {
		ready()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// confineServer asks the kernel to keep the server inside its data folder,
// the shares it has now, and the folders new shares may be made in. A share
// added later from the command line, somewhere else, is out of reach until
// the server restarts: opening it fails with "permission denied". Shares made
// from the web are always below a -share-root, so they are not affected.
func confineServer(ctx context.Context, a *app, shareRoots []string, log *slog.Logger) error {
	shares, err := a.store.ListShares(ctx)
	if err != nil {
		return err
	}
	rw := append([]string{a.dir}, shareRoots...)
	for _, sh := range shares {
		if info, err := os.Stat(sh.Root); err != nil || !info.IsDir() {
			// A share whose folder is gone (or is not a folder) cannot be
			// allowed; it stays unavailable, as it would without confinement.
			log.Warn("landlock: a share's folder is missing and stays out of reach", "share", sh.Name, "folder", sh.Root)
			continue
		}
		rw = append(rw, sh.Root)
	}
	for i, p := range rw {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		rw[i] = abs
	}
	rep, err := sandbox.Confine(sandbox.Paths{ReadWrite: rw, ReadOnly: sandbox.SystemReadOnly})
	if err != nil {
		return fmt.Errorf("-landlock: %w", err)
	}
	log.Info("landlock: the server is confined", "abi", rep.ABI, "folders", len(rw))
	return nil
}

// uploadLimit turns the -max-upload flag, in MiB, into bytes. The size must be
// positive and must fit: a negative or wrapped-around limit would switch the
// check off for the web and for SFTP alike.
func uploadLimit(mib int64) (int64, error) {
	const most = math.MaxInt64 >> 20
	if mib < 1 || mib > most {
		return 0, fmt.Errorf("-max-upload %d: use a size from 1 to %d MiB", mib, int64(most))
	}
	return mib << 20, nil
}

// originPort is the port clients use to reach the web interface: the one in
// origin, or the https default.
func originPort(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Port() == "" {
		return "443"
	}
	return u.Port()
}

func loadCertificate(dir, certFile, keyFile, domain string) (tls.Certificate, error) {
	if certFile != "" {
		return tls.LoadX509KeyPair(certFile, keyFile)
	}
	hosts := []string{"localhost", "127.0.0.1", "::1", domain}
	if h, err := os.Hostname(); err == nil {
		hosts = append(hosts, h)
	}
	return tlscert.LoadOrCreate(filepath.Join(dir, "tls"), hosts)
}

// housekeeping deletes expired sessions, abandoned resumable uploads, expired
// link unlocks and share sizes older than about a year, once an hour.
func housekeeping(ctx context.Context, a *app, api *httpapi.Server, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if _, err := a.store.DeleteExpiredSessions(ctx, now); err != nil && ctx.Err() == nil {
				log.Warn("could not delete expired sessions", "err", err)
			}
			if err := api.SweepUploads(ctx, now); err != nil && ctx.Err() == nil {
				log.Warn("could not clean up abandoned uploads", "err", err)
			}
			if _, err := a.store.PruneSpace(ctx, now.AddDate(0, 0, -400)); err != nil && ctx.Err() == nil {
				log.Warn("could not prune old share sizes", "err", err)
			}
			api.SweepGrants(now)
		}
	}
}
