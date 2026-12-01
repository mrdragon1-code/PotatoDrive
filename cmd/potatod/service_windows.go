//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"potatodrive/internal/privdir"
	"potatodrive/internal/store"
)

const serviceName = "PotatoDrive"

const serviceUsage = `Usage:
  potatod service install [serve options]   register, give the service account its folders, and start
  potatod service uninstall [-data DIR]      stop, take those permissions back, and unregister
  potatod service start | stop | status

install and uninstall need administrator rights. The service runs as
NT SERVICE\PotatoDrive, a low-privilege account that exists only while the
service is installed, from a copy of the program in %ProgramFiles%\PotatoDrive.
Its log is potatod.log in the data folder.
`

func cmdService(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, serviceUsage)
		return errUsage
	}
	switch args[0] {
	case "install":
		return serviceInstall(args[1:])
	case "uninstall":
		return serviceUninstall(args[1:])
	case "start":
		return serviceStart()
	case "stop":
		return serviceStop()
	case "status":
		return serviceStatus()
	default:
		fmt.Fprintf(os.Stderr, "potatod service: unknown command %q\n\n%s", args[0], serviceUsage)
		return errUsage
	}
}

func needAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("this needs administrator rights: open the terminal with \"Run as administrator\"")
	}
	return nil
}

// installedExe is where the service runs from: a folder only administrators
// can write to, so that nobody else can swap the program the service starts.
func installedExe() (string, error) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		return "", errors.New("%ProgramFiles% is not set")
	}
	return filepath.Join(pf, "PotatoDrive", "potatod.exe"), nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from) // #nosec G304 -- the program's own executable
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	tmp := to + ".new"
	out, err := os.Create(tmp) // #nosec G304 -- under %ProgramFiles%, by an administrator
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, to)
}

func serviceInstall(args []string) error {
	o, err := parseServe(args)
	if err != nil {
		return err
	}
	if err := needAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return errors.New("the service is already installed; run potatod service uninstall first")
	}

	svcArgs, err := serviceArgs(o)
	if err != nil {
		return err
	}
	for _, root := range o.shareRoots {
		if err := privdir.TooBroad(root); err != nil {
			return fmt.Errorf("-share-root: %w", err)
		}
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	target, err := installedExe()
	if err != nil {
		return err
	}
	copied := false
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
		if err := copyFile(self, target); err != nil {
			return fmt.Errorf("copy the program to %s: %w", target, err)
		}
		copied = true
	}

	// Anything that fails from here on undoes what was done, so that a second
	// try starts clean instead of finding half a service.
	var s *mgr.Service
	var granted []string
	var sid *windows.SID
	undo := func(why error) error {
		for _, folder := range granted {
			_ = privdir.Revoke(folder, sid)
		}
		if s != nil {
			_ = s.Delete()
			s.Close()
		}
		if copied {
			_ = os.Remove(target)
			_ = os.Remove(filepath.Dir(target))
		}
		return fmt.Errorf("%w; nothing was installed", why)
	}

	s, err = m.CreateService(serviceName, target, mgr.Config{
		DisplayName:      "PotatoDrive",
		Description:      "Self-hosted file server: web, SFTP and WebDAV.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: privdir.ServiceAccount,
	}, svcArgs...)
	if err != nil {
		s = nil
		return undo(fmt.Errorf("register the service: %w", err))
	}
	// Restart after a crash, and also after the server stops with an error
	// (Windows counts only crashes unless told otherwise).
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}, 24*60*60); err != nil {
		fmt.Printf("  Warning: the service will not restart by itself after a failure: %v\n", err)
	} else if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		fmt.Printf("  Warning: the service will restart after a crash only: %v\n", err)
	}

	var ok bool
	if sid, ok = privdir.ServiceSID(); !ok {
		return undo(errors.New("the service account was not created"))
	}
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return undo(err)
	}
	// Opening the data folder sets its permissions, now including the service.
	a, err := openApp(o.dir, nil)
	if err != nil {
		return undo(err)
	}
	shares, err := a.store.ListShares(context.Background())
	a.Close()
	if err != nil {
		return undo(err)
	}
	fmt.Printf("Installing the service; it runs as %s from %s.\n", privdir.ServiceAccount, target)
	fmt.Printf("  Data:   %s (SYSTEM, Administrators and the service only)\n", o.dir)
	for _, folder := range shareFolders(shares, o.shareRoots) {
		// Windows applies the change to everything inside, which takes a while
		// on a folder with many files.
		fmt.Printf("  Access: %s ... ", folder)
		if err := privdir.Grant(folder, sid); err != nil {
			fmt.Println("not given")
			if slices.Contains(o.shareRoots, folder) {
				return undo(fmt.Errorf("give the service %s: %w", folder, err))
			}
			// An existing share the service cannot use stays unavailable,
			// as it would be if its folder were gone.
			fmt.Printf("    %v\n", err)
			continue
		}
		granted = append(granted, folder)
		fmt.Println("the service may read and change it")
	}
	defer s.Close()
	// Installed: a failure to start is reported, but the service stays, so
	// the log can be read and the problem fixed.
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but it did not start: %w (see %s)", err, filepath.Join(o.dir, "potatod.log"))
	}
	return waitFor(s, svc.Running)
}

// serviceArgs is the command line the service is registered with: built from
// the options already checked, with every path made absolute, because the
// service starts in System32 and would read relative paths from there.
func serviceArgs(o *serveOptions) ([]string, error) {
	args := []string{
		"serve",
		"-data", o.dir,
		"-listen", o.listen,
		"-sftp-listen=" + o.sftpListen,
		"-domain", o.domain,
		"-max-upload", strconv.FormatInt(o.maxUploadMiB, 10),
	}
	if o.origin != "" {
		args = append(args, "-origin", o.origin)
	}
	for _, root := range o.shareRoots {
		args = append(args, "-share-root", root)
	}
	if o.certFile != "" || o.keyFile != "" {
		for _, f := range []struct{ flag, path string }{{"cert", o.certFile}, {"key", o.keyFile}} {
			abs, err := filepath.Abs(f.path)
			if err != nil {
				return nil, err
			}
			// Only the data folder is the service's to read.
			if !strings.HasPrefix(strings.ToLower(abs), strings.ToLower(o.dir)+`\`) {
				return nil, fmt.Errorf("-%s %s: the service can read files only in its data folder; copy it into %s and give that path", f.flag, abs, o.dir)
			}
			args = append(args, "-"+f.flag, abs)
		}
	}
	if o.confine {
		return nil, errors.New("-landlock is for Linux; the service would refuse to start with it")
	}
	return args, nil
}

func serviceUninstall(args []string) error {
	dir, err := parse("service uninstall", args, func(*flag.FlagSet) {})
	if err != nil {
		return err
	}
	if err := needAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the service is not installed")
	}
	defer s.Close()

	// What the service was given, read back from how it was registered.
	var shareRoots []string
	if cfg, err := s.Config(); err == nil {
		if argv, err := windows.DecomposeCommandLine(cfg.BinaryPathName); err == nil {
			for i := 0; i+1 < len(argv); i++ {
				switch argv[i] {
				case "-share-root", "--share-root":
					shareRoots = append(shareRoots, argv[i+1])
				case "-data", "--data":
					dir = argv[i+1]
				}
			}
		}
	}

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop the service: %w", err)
		}
		if err := waitFor(s, svc.Stopped); err != nil {
			return err
		}
	}

	// The account's SID is read while the service, and so the account, still
	// exists. The permissions are taken back only once the service is gone:
	// if unregistering fails, the service keeps everything it needs to run.
	sid, haveSID := privdir.ServiceSID()
	if err := s.Delete(); err != nil {
		return fmt.Errorf("unregister the service: %w", err)
	}
	if haveSID {
		var folders []string
		if a, err := openApp(dir, nil); err == nil {
			shares, _ := a.store.ListShares(context.Background())
			a.Close()
			folders = shareFolders(shares, shareRoots)
		}
		for _, folder := range append(folders, dir) {
			if err := privdir.Revoke(folder, sid); err != nil {
				fmt.Printf("  Could not remove the service's access to %s: %v\n", folder, err)
				continue
			}
			fmt.Printf("  Removed the service's access to %s\n", folder)
		}
	}

	target, err := installedExe()
	if err == nil {
		self, _ := os.Executable()
		if strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
			fmt.Printf("Uninstalled. This copy of the program is the one the service used: delete %s yourself.\n", filepath.Dir(target))
			return nil
		}
		_ = os.Remove(target)
		_ = os.Remove(filepath.Dir(target))
	}
	fmt.Printf("Uninstalled. The data in %s is kept.\n", dir)
	return nil
}

func serviceStart() error {
	return withService(func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return err
		}
		return waitFor(s, svc.Running)
	})
}

func serviceStop() error {
	return withService(func(s *mgr.Service) error {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		return waitFor(s, svc.Stopped)
	})
}

func serviceStatus() error {
	return withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Println(stateName(st.State))
		return nil
	})
}

func withService(do func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the service is not installed")
	}
	defer s.Close()
	return do(s)
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	default:
		return fmt.Sprintf("state %d", s)
	}
}

func waitFor(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			fmt.Println("The service is", stateName(want)+".")
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return errors.New("the service stopped right after starting; its log is potatod.log in the data folder")
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("the service did not become %s in time", stateName(want))
}

// grantShareFolder lets an installed service use a share's folder. It is
// called when a share is added from the command line.
func grantShareFolder(folder string) {
	sid, ok := privdir.ServiceSID()
	if !ok {
		return
	}
	if err := privdir.Grant(folder, sid); err != nil {
		fmt.Printf("The service could not be given access to %s: %v\n", folder, err)
		return
	}
	fmt.Printf("The service (%s) may now read and change %s.\n", privdir.ServiceAccount, folder)
}

// runningAsService runs the server under the service manager when Windows
// started this process as the service. It returns false otherwise.
func runningAsService() bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService || len(os.Args) < 2 || os.Args[1] != "serve" {
		return false
	}
	args := os.Args[2:]
	if o, err := parseServe(args); err == nil {
		// Nobody sees a service's console: what it prints goes to its log.
		logFile := filepath.Join(o.dir, "potatod.log")
		if info, err := os.Stat(logFile); err == nil && info.Size() > 10<<20 {
			_ = os.Rename(logFile, logFile+".old")
		}
		if f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil { // #nosec G304 -- the data folder
			os.Stdout, os.Stderr = f, f
		}
	}
	if err := svc.Run(serviceName, &serviceHandler{args: args}); err != nil {
		fmt.Fprintln(os.Stderr, "potatod:", err)
		os.Exit(1)
	}
	return true
}

type serviceHandler struct{ args []string }

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const startHint, stopHint = 60 * time.Second, 30 * time.Second
	status <- svc.Status{State: svc.StartPending, WaitHint: uint32(startHint / time.Millisecond)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	readyc := make(chan struct{})
	go func() { done <- serve(ctx, h.args, func() { close(readyc) }) }()

	// Running is said only once the ports are open: until then a port in use,
	// a bad certificate or a damaged database is a failed start, which Windows
	// reports and, with the recovery actions, retries.
	failed := func(err error) (bool, uint32) {
		fmt.Fprintln(os.Stderr, "potatod:", err)
		return false, 1
	}
	select {
	case <-readyc:
	case err := <-done:
		if err == nil {
			err = errors.New("the server ended before it was ready")
		}
		return failed(err)
	}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case err := <-done:
			if err != nil {
				return failed(err)
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				cancel()
				// Tell Windows the stop is moving, so it does not give up on it.
				tick := time.NewTicker(2 * time.Second)
				defer tick.Stop()
				for checkpoint := uint32(1); ; checkpoint++ {
					status <- svc.Status{State: svc.StopPending, CheckPoint: checkpoint, WaitHint: uint32(stopHint / time.Millisecond)}
					select {
					case err := <-done:
						if err != nil {
							return failed(err)
						}
						return false, 0
					case <-tick.C:
					}
				}
			}
		}
	}
}

// shareFolders are the folders the service is given: every share's folder
// that still exists, and the folders shares may be created in, once each.
func shareFolders(shares []store.Share, roots []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range append(roots, func() []string {
		var r []string
		for _, sh := range shares {
			r = append(r, sh.Root)
		}
		return r
	}()...) {
		key := strings.ToLower(filepath.Clean(p))
		if seen[key] {
			continue
		}
		if info, err := os.Stat(p); err != nil || !info.IsDir() {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}
