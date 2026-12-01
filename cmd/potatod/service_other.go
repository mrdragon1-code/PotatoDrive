//go:build !windows

package main

import "errors"

func cmdService([]string) error {
	return errors.New("the service command is for Windows; on Linux use packaging/systemd/potatod.service")
}

func runningAsService() bool { return false }

func grantShareFolder(string) {}
