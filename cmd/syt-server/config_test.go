package main

import (
	"bytes"
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestP01ConfigurationValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	if e := os.WriteFile(p, []byte("schema_version=1\n[privacy]\ncontent_logs=true\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"serve", "--config", p}, {"serve", "--ssh-advertise-port", "65536"}, {"serve", "--public-url", "http://example.com"}} {
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 2 || out.Len() != 0 || err.String() != "share-your-terminal-server: INVALID_CONFIG: invalid configuration\n" {
			t.Fatalf("invalid config accepted %d", code)
		}
	}
	t.Setenv("SYT_CONFIG", p)
	var out, err bytes.Buffer
	if code := run([]string{"serve"}, &out, &err); code != 2 {
		t.Fatal("environment config not loaded")
	}
}

// The CLI reads the actual file through OSStore, so a valid test file must have
// a private DACL on Windows as well as mode 0600 on Unix.
func configurationFile(t *testing.T, value string) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	data := []byte("schema_version=1\n[server]\npublic_url='" + value + "'\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	permissions := config.Permissions{Mode: 0600}
	if runtime.GOOS == "windows" {
		current, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		permissions.Security = "O:" + current.Uid + "D:P(A;;FA;;;" + current.Uid + ")"
	}
	if err := (config.OSStore{}).Preserve(path, permissions); err != nil {
		t.Fatal(err)
	}
	// Prove that file-source failures are semantic, not fixture permission errors.
	if _, _, err := (config.OSStore{}).Read(path); err != nil {
		t.Fatal("unreadable configuration fixture", err)
	}
	return path, data
}

func configurationEnvironment() []string {
	result := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "SYT_") {
			result = append(result, entry)
		}
	}
	return result
}

func checkConfigurationCLI(t *testing.T, binary string, args, env []string, valid bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := t.TempDir()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = state
	cmd.Env = append(configurationEnvironment(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatal(err)
		}
		exit = exitErr.ExitCode()
	}
	if ctx.Err() != nil {
		t.Fatal("CLI did not terminate promptly")
	}
	wantExit := 2
	wantErr := "share-your-terminal-server: INVALID_CONFIG: invalid configuration\n"
	if valid {
		wantExit = 1
		wantErr = "share-your-terminal-server: PROVISIONING_REQUIRED: protected infrastructure, transport trust and local issuer must be configured\n"
	}
	if exit != wantExit || stdout.Len() != 0 || stderr.String() != wantErr {
		t.Fatalf("exit/stdout/stderr = %d / %q / %q; want %d / empty / %q", exit, stdout.String(), stderr.String(), wantExit, wantErr)
	}
	entries, err := os.ReadDir(state)
	if err != nil || len(entries) != 0 {
		t.Fatal("CLI persisted runtime state", err)
	}
}

func TestP01CompiledConfigurationPorts(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "syt-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	build.Env = configurationEnvironment()
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	for _, authority := range []struct{ name, host string }{{"hostname", "relay.example"}, {"ipv6", "[::1]"}} {
		for _, tc := range []struct {
			name, suffix string
			valid        bool
		}{
			{"omitted", "", true}, {"minimum", ":1", true}, {"https", ":443", true}, {"maximum", ":65535", true},
			{"empty", ":", false}, {"zero", ":0", false}, {"above-maximum", ":65536", false}, {"five-digits", ":99999", false},
			{"overflow", ":184467440737095516160", false}, {"nonnumeric", ":https", false}, {"positive-sign", ":+443", false}, {"negative-sign", ":-443", false}, {"non-ascii", ":４４３", false},
		} {
			for _, source := range []string{"file", "environment", "cli"} {
				t.Run(authority.name+"/"+tc.name+"/"+source, func(t *testing.T) {
					value := "https://" + authority.host + tc.suffix
					fileValue := "https://disk.example:1"
					if source == "file" {
						fileValue = value
					}
					path, original := configurationFile(t, fileValue)
					args := []string{"serve", "--config", path}
					env := []string{}
					if source == "environment" {
						env = append(env, "SYT_PUBLIC_URL="+value)
					}
					if source == "cli" {
						args = append(args, "--public-url", value)
					}
					checkConfigurationCLI(t, binary, args, env, tc.valid)
					if !tc.valid && source != "cli" {
						t.Run("valid-cli-cannot-mask", func(t *testing.T) {
							checkConfigurationCLI(t, binary, append(args, "--public-url", "https://override.example:443"), env, false)
						})
						if source == "file" {
							t.Run("valid-environment-cannot-mask", func(t *testing.T) {
								checkConfigurationCLI(t, binary, args, []string{"SYT_PUBLIC_URL=https://override.example:443"}, false)
							})
						}
					}
					after, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(after, original) {
						t.Fatal("configuration was rewritten", err)
					}
				})
			}
		}
	}
	t.Run("valid-overrides-memory-only", func(t *testing.T) {
		path, original := configurationFile(t, "https://disk.example:1")
		checkConfigurationCLI(t, binary, []string{"serve", "--config", path, "--public-url", "https://[::1]:65535"}, []string{"SYT_PUBLIC_URL=https://env.example:443"}, true)
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, original) {
			t.Fatal("valid override was persisted", err)
		}
	})
}
