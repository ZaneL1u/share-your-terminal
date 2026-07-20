//go:build !windows

package main

import (
	"context"
	"os"
	"runtime"
	"strings"
)

func nativePlatform(ctx context.Context) (string, string, bool, error) {
	name, args := "uname", []string{"-r"}
	if runtime.GOOS == "darwin" {
		name, args = "sw_vers", []string{"-productVersion"}
	}
	b, e := command(ctx, "", environment(), name, args...)
	if e != nil {
		return "", "", false, nativeCommandError("native OS discovery failed", b, e)
	}
	return strings.TrimSpace(string(b)), "not-applicable", os.Geteuid() == 0, nil
}
