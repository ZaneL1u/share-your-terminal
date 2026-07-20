package main

import (
	"context"
	"golang.org/x/sys/windows"
	"strings"
)

func nativePlatform(ctx context.Context) (string, string, bool, error) {
	osVersion, e := command(ctx, "", environment(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Environment]::OSVersion.Version.ToString()")
	if e != nil {
		return "", "", false, nativeCommandError("native OS discovery failed", osVersion, e)
	}
	ps, e := command(ctx, "", environment(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()")
	if e != nil {
		return "", "", false, nativeCommandError("native PowerShell discovery failed", ps, e)
	}
	return strings.TrimSpace(string(osVersion)), strings.TrimSpace(string(ps)), windows.GetCurrentProcessToken().IsElevated(), nil
}
