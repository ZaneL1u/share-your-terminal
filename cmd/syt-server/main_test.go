package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const rootHelp = `Usage: share-your-terminal-server <command> [options]

Commands:
  version  Print version
  serve    TLS registration service
  health   Platform health probe
  launch   Target-local trusted launcher file
  admin    Local administration (invite)
  helper   Helper setup (known-hosts)

Use share-your-terminal-server help <command> for command help.
Options: -h, --help; --version
`

func TestP01CompiledCLI(t *testing.T) {
	buildDir := t.TempDir()
	binary := filepath.Join(buildDir, "syt-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	secret := "synthetic-cli-secret-must-not-appear"
	invalid := "share-your-terminal-server: INVALID_ARGUMENTS: invalid arguments; use --help\n"
	provisioning := "share-your-terminal-server: PROVISIONING_REQUIRED: protected infrastructure, transport trust and local issuer must be configured\n"
	cases := []struct {
		name           string
		args           []string
		stdout, stderr string
		exit           int
	}{
		{"no-args", nil, "", invalid, 2},
		{"empty-argument", []string{""}, "", invalid, 2},
		{"unknown-command", []string{secret}, "", invalid, 2},
		{"unknown-flag", []string{"serve", "--" + secret}, "", invalid, 2},
		{"unexpected-tail", []string{"serve", secret}, "", invalid, 2},
		{"empty-tail", []string{"serve", ""}, "", invalid, 2},
		{"version", []string{"version"}, "share-your-terminal-server dev\n", "", 0},
		{"version-alias", []string{"--version"}, "share-your-terminal-server dev\n", "", 0},
		{"version-extra", []string{"version", secret}, "", invalid, 2},
		{"help", []string{"help"}, rootHelp, "", 0},
		{"help-long", []string{"--help"}, rootHelp, "", 0},
		{"help-short", []string{"-h"}, rootHelp, "", 0},
		{"help-extra", []string{"--help", secret}, "", invalid, 2},
		{"help-cannot-hide-error", []string{"serve", "--help", secret}, "", invalid, 2},
		{"version-help", []string{"version", "--help"}, "Usage: share-your-terminal-server version\n\nPrint version. Options: -h, --help\n", "", 0},
		{"oversized", []string{strings.Repeat("x", 4097)}, "", invalid, 2},
	}
	for _, command := range []string{"serve", "health", "admin"} {
		expected, code := provisioning, 1
		if command == "admin" {
			expected, code = invalid, 2
		}
		cases = append(cases, struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{command, strings.Split(command, " "), "", expected, code})
	}
	cases = append(cases, struct {
		name           string
		args           []string
		stdout, stderr string
		exit           int
	}{"parsed-private-value", []string{"serve", "--config=" + secret}, "", "share-your-terminal-server: INVALID_CONFIG: invalid configuration\n", 2},
		struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{"duplicate-private-value", []string{"serve", "--config=" + secret, "--config=other"}, "", invalid, 2},
		struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{"empty-config", []string{"serve", "--config="}, "", invalid, 2})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			commandCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			cmd := exec.CommandContext(commandCtx, binary, tc.args...)
			cmd.Dir = state
			cmd.Env = append(os.Environ(), "SYT_ADMIN_PASSWORD="+secret, "SYT_SESSION_KEY="+secret)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			exit := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatal(err)
				}
				exit = exitErr.ExitCode()
			}
			if commandCtx.Err() != nil {
				t.Fatal("CLI did not terminate promptly")
			}
			if exit != tc.exit || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("exit/stdout/stderr = %d / %q / %q; want %d / %q / %q", exit, stdout.String(), stderr.String(), tc.exit, tc.stdout, tc.stderr)
			}
			if strings.Contains(stdout.String()+stderr.String(), secret) {
				t.Fatal("secret disclosed")
			}
			entries, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatal("CLI persisted runtime state")
			}
		})
	}
}

func TestP01EntryPoint(t *testing.T) {
	for _, tc := range []struct {
		args           []string
		stdout, stderr string
		code           int
	}{
		{[]string{"version"}, "share-your-terminal-server dev\n", "", 0},
		{[]string{"serve"}, "", "share-your-terminal-server: PROVISIONING_REQUIRED: protected infrastructure, transport trust and local issuer must be configured\n", 1},
		{[]string{"unexpected"}, "", "share-your-terminal-server: INVALID_ARGUMENTS: invalid arguments; use --help\n", 2},
	} {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr)
		if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
			t.Fatalf("entry point: %d / %q / %q", code, stdout.String(), stderr.String())
		}
	}
}
