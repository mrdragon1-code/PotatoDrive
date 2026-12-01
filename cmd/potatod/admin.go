package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"potatodrive/internal/accounts"
	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/auth"
	"potatodrive/internal/privdir"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
)

// app is what every command opens: the data directory and its services.
type app struct {
	dir   string
	store *store.Store
	acc   *accounts.Service
	audit *audit.Log
}

// openApp opens (creating on first use) the data directory. It is created
// readable by its owner only, since it holds the database and the keys.
func openApp(dir string, passkeys *accounts.PasskeyConfig) (*app, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// On Windows 0700 means nothing, and ProgramData lets every local user
	// read; replace the inherited permissions before anything secret is kept.
	if err := privdir.Restrict(dir); err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(dir, "potato.db"))
	if err != nil {
		return nil, err
	}
	key, err := secretbox.LoadOrCreateKey(filepath.Join(dir, "secret.key"))
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	box, err := secretbox.New(key)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	hasher, err := auth.NewHasher(auth.DefaultParams, max(2, runtime.NumCPU()/2))
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	cfg := accounts.DefaultConfig
	cfg.Passkeys = passkeys
	acc, err := accounts.New(st, hasher, box, cfg)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return &app{dir: dir, store: st, acc: acc, audit: audit.New(st, key)}, nil
}

// recordCLI writes an audit event for an administration command run on the
// server itself.
func (a *app) recordCLI(action, target string, err error, detail string) {
	outcome := audit.OK
	if err != nil {
		outcome = audit.Failed
	}
	actor := "cli"
	if u := os.Getenv("USERNAME"); u != "" {
		actor = "cli:" + u
	} else if u := os.Getenv("USER"); u != "" {
		actor = "cli:" + u
	}
	if rerr := a.audit.Record(context.Background(), audit.Event{
		Actor: actor, Action: action, Target: target, Outcome: outcome, Detail: detail,
	}); rerr != nil {
		fmt.Fprintln(os.Stderr, "potatod: warning: could not write the audit log:", rerr)
	}
}

func cmdSSHKeyAdd(args []string) error {
	var user, name, keyFile string
	dir, err := parse("sshkey-add", args, func(fs *flag.FlagSet) {
		fs.StringVar(&user, "user", "", "user `name`")
		fs.StringVar(&name, "name", "", "what to call the key, such as \"work laptop\"")
		fs.StringVar(&keyFile, "key", "", "public key `file`, such as id_ed25519.pub")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"user": user, "name": name, "key": keyFile}); err != nil {
		return err
	}
	line, err := os.ReadFile(keyFile) // #nosec G304 -- the operator names this file on the command line
	if err != nil {
		return err
	}
	key, fp, err := accounts.ParseSSHKey(string(line))
	if err != nil {
		return fmt.Errorf("%s is not an accepted public key: use Ed25519, ECDSA, a security key, or RSA of 3072 bits or more", keyFile)
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	u, err := a.store.UserByName(context.Background(), user)
	if err != nil {
		return describe(err, "user", user)
	}
	_, err = a.store.AddSSHKey(context.Background(), u.ID, name, fp, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	a.recordCLI("sshkey.add", u.Name, err, fp)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return errors.New("this key is already registered to an account")
		}
		return describe(err, "key", name)
	}
	fmt.Printf("Added key %s for %s\n", fp, u.Name)
	return nil
}

func cmdAuditVerify(args []string) error {
	dir, err := parse("audit-verify", args, func(*flag.FlagSet) {})
	if err != nil {
		return err
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	n, err := a.audit.Verify(context.Background())
	if err != nil {
		return fmt.Errorf("%w (%d records checked before it)", err, n)
	}
	fmt.Printf("The audit log is intact: %d records checked\n", n)
	return nil
}

func (a *app) Close() error { return a.store.Close() }

// parse parses a command's flags, adding the shared -data flag.
func parse(name string, args []string, define func(fs *flag.FlagSet)) (dataDir string, err error) {
	fs := flag.NewFlagSet("potatod "+name, flag.ContinueOnError)
	fs.StringVar(&dataDir, "data", defaultDataDir(), "data `directory` for the database, keys and certificate")
	define(fs)
	if err := fs.Parse(args); err != nil {
		return "", errUsage // the flag package already printed why, or the help
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(fs.Output(), "unexpected argument %q\n", fs.Arg(0))
		return "", errUsage
	}
	return dataDir, nil
}

func required(values map[string]string) error {
	for flagName, v := range values {
		if v == "" {
			return fmt.Errorf("-%s is required", flagName)
		}
	}
	return nil
}

// readPassword asks for a new password twice on a terminal, or reads one
// line from standard input when it is not a terminal (for scripts).
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return readPasswordLine(os.Stdin)
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	first, err := ask(fmt.Sprintf("Password (at least %d characters): ", auth.MinPasswordRunes))
	if err != nil {
		return "", err
	}
	second, err := ask("Repeat the password: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two passwords differ")
	}
	return first, nil
}

// readPasswordLine reads a password piped in by a script: the first line,
// without its line ending. A leading UTF-8 byte order mark is dropped:
// PowerShell can put one in front of everything it pipes to a program, and
// left in place it would become an invisible part of the password.
func readPasswordLine(r io.Reader) (string, error) {
	// Room for the longest valid password, a byte order mark and a line end;
	// anything longer is cut and then refused by the password policy.
	r = io.LimitReader(r, auth.MaxPasswordBytes+8)
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimPrefix(line, "\xef\xbb\xbf")
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdUserAdd(args []string) error {
	var name string
	var admin bool
	dir, err := parse("useradd", args, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "user `name`: letters, digits, dot, dash, underscore")
		fs.BoolVar(&admin, "admin", false, "make the user an administrator")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"name": name}); err != nil {
		return err
	}
	// Check the name before asking for a password that would be thrown away.
	if !store.ValidName(name) {
		return describe(store.ErrInvalid, "user", name)
	}
	password, err := readPassword()
	if err != nil {
		return err
	}
	if err := auth.CheckPassword(password); err != nil {
		return fmt.Errorf("the password must have %d to %d characters", auth.MinPasswordRunes, auth.MaxPasswordBytes)
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	who, err := a.acc.CreateUser(context.Background(), name, password, admin)
	a.recordCLI("admin.user.create", name, err, "")
	if err != nil {
		return describe(err, "user", name)
	}
	role := "user"
	if who.IsAdmin {
		role = "administrator"
	}
	fmt.Printf("Created %s %s\n", role, who.Name)
	return nil
}

func cmdGroupAdd(args []string) error {
	var name string
	dir, err := parse("groupadd", args, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "group `name`")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"name": name}); err != nil {
		return err
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	_, err = a.store.CreateGroup(context.Background(), name)
	a.recordCLI("admin.group.create", name, err, "")
	if err != nil {
		return describe(err, "group", name)
	}
	fmt.Printf("Created group %s\n", name)
	return nil
}

func cmdGroupMember(args []string) error {
	var group, user string
	dir, err := parse("groupmember", args, func(fs *flag.FlagSet) {
		fs.StringVar(&group, "group", "", "group `name`")
		fs.StringVar(&user, "user", "", "user `name`")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"group": group, "user": user}); err != nil {
		return err
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	ctx := context.Background()
	u, err := a.store.UserByName(ctx, user)
	if err != nil {
		return describe(err, "user", user)
	}
	g, err := groupByName(ctx, a.store, group)
	if err != nil {
		return err
	}
	err = a.store.AddMember(ctx, u.ID, g.ID)
	a.recordCLI("admin.group.member.add", g.Name+":"+u.Name, err, "")
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return fmt.Errorf("%s is already in %s", u.Name, g.Name)
		}
		return err
	}
	fmt.Printf("Added %s to %s\n", u.Name, g.Name)
	return nil
}

func groupByName(ctx context.Context, st *store.Store, name string) (store.Group, error) {
	groups, err := st.ListGroups(ctx)
	if err != nil {
		return store.Group{}, err
	}
	for _, g := range groups {
		if strings.EqualFold(g.Name, name) {
			return g, nil
		}
	}
	return store.Group{}, fmt.Errorf("there is no group named %q", name)
}

func cmdShareAdd(args []string) error {
	var name, folder string
	dir, err := parse("shareadd", args, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "share `name` as users will see it")
		fs.StringVar(&folder, "path", "", "existing `folder` to publish")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"name": name, "path": folder}); err != nil {
		return err
	}
	abs, err := filepath.Abs(folder)
	if err != nil {
		return err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("cannot use %s: %w", abs, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder", abs)
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	_, err = a.store.CreateShare(context.Background(), name, abs)
	a.recordCLI("admin.share.create", name, err, abs)
	if err != nil {
		return describe(err, "share", name)
	}
	fmt.Printf("Published %s as share %s. Nobody can see it until you grant access.\n", abs, name)
	// When the Windows service is installed, its account needs the folder too.
	grantShareFolder(abs)
	return nil
}

func cmdGrant(args []string) error {
	var share, user, group, levelName string
	var deny bool
	dir, err := parse("grant", args, func(fs *flag.FlagSet) {
		fs.StringVar(&share, "share", "", "share `name`")
		fs.StringVar(&user, "user", "", "user `name` the rule is for")
		fs.StringVar(&group, "group", "", "group `name` the rule is for")
		fs.StringVar(&levelName, "level", "", "`level`: read, write or admin")
		fs.BoolVar(&deny, "deny", false, "deny this level and everything above it instead of allowing it")
	})
	if err != nil {
		return err
	}
	if err := required(map[string]string{"share": share, "level": levelName}); err != nil {
		return err
	}
	if (user == "") == (group == "") {
		return errors.New("give exactly one of -user and -group")
	}
	level, ok := acl.Parse(levelName)
	if !ok || level == acl.None {
		return fmt.Errorf("level must be read, write or admin, not %q", levelName)
	}
	a, err := openApp(dir, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	ctx := context.Background()
	sh, err := a.store.ShareByName(ctx, share)
	if err != nil {
		return describe(err, "share", share)
	}
	var p store.Principal
	who := user
	if user != "" {
		u, err := a.store.UserByName(ctx, user)
		if err != nil {
			return describe(err, "user", user)
		}
		p.UserID = u.ID
	} else {
		g, err := groupByName(ctx, a.store, group)
		if err != nil {
			return err
		}
		p.GroupID, who = g.ID, "group "+g.Name
	}
	verb := "can"
	if deny {
		verb = "is denied"
	}
	err = a.store.SetACL(ctx, sh.ID, p, level, deny)
	a.recordCLI("admin.acl.set", sh.Name+":"+who, err, verb+" "+level.String())
	if err != nil {
		return err
	}
	fmt.Printf("In %s, %s %s %s\n", sh.Name, who, verb, level)
	return nil
}

// describe turns store errors about a named thing into plain sentences.
func describe(err error, kind, name string) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("there is no %s named %q", kind, name)
	case errors.Is(err, store.ErrExists):
		return fmt.Errorf("a %s named %q already exists", kind, name)
	case errors.Is(err, store.ErrInvalid):
		return fmt.Errorf("%q is not a valid %s name: use 1 to 64 letters, digits, dots, dashes or underscores, starting with a letter or digit", name, kind)
	}
	return err
}
