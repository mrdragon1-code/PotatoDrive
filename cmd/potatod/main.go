// Command potatod is the PotatoDrive server and its admin tool.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `potatod: self-hosted file server

Usage:
  potatod serve       [-data DIR] [-listen :8443] [-sftp-listen :2222] [-domain NAME] [-origin URL] [-share-root FOLDER]...
  potatod useradd     [-data DIR] -name NAME [-admin]
  potatod groupadd    [-data DIR] -name NAME
  potatod groupmember [-data DIR] -group NAME -user NAME
  potatod shareadd    [-data DIR] -name NAME -path FOLDER
  potatod grant       [-data DIR] -share NAME (-user NAME | -group NAME) -level read|write|admin [-deny]
  potatod sshkey-add  [-data DIR] -user NAME -name LABEL -key FILE.pub
  potatod audit-verify [-data DIR]
  potatod service     install [serve options] | uninstall | start | stop | status   (Windows)
  potatod version

Run "potatod <command> -h" for the options of one command.
`

func main() {
	// Started by Windows as the service: run under the service manager.
	if runningAsService() {
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "useradd":
		err = cmdUserAdd(args)
	case "groupadd":
		err = cmdGroupAdd(args)
	case "groupmember":
		err = cmdGroupMember(args)
	case "shareadd":
		err = cmdShareAdd(args)
	case "grant":
		err = cmdGrant(args)
	case "audit-verify":
		err = cmdAuditVerify(args)
	case "sshkey-add":
		err = cmdSSHKeyAdd(args)
	case "service":
		err = cmdService(args)
	case "version", "-version", "--version":
		fmt.Println("potatod", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "potatod: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if errors.Is(err, errUsage) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "potatod:", err)
		os.Exit(1)
	}
}

// errUsage means the flags were wrong; the flag package already said why.
var errUsage = errors.New("usage")

// defaultDataDir is where the server keeps its database, keys and certificate
// unless -data says otherwise.
func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "PotatoDrive")
		}
	}
	return "/var/lib/potatodrive"
}
