package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestP01Parse(t *testing.T) {
	for _, tc := range []struct {
		name    string
		program Program
		args    []string
		command Command
		help    bool
		want    error
	}{
		{"empty", Client, nil, "", false, ErrArguments},
		{"empty-token", Client, []string{""}, "", false, ErrArguments},
		{"unknown", Client, []string{"other"}, "", false, ErrArguments},
		{"help", Client, []string{"help"}, "", true, nil},
		{"short-help", Server, []string{"-h"}, "", true, nil},
		{"long-help", Client, []string{"--help"}, "", true, nil},
		{"version", Client, []string{"version"}, Version, false, nil},
		{"version-flag", Server, []string{"--version"}, Version, false, nil},
		{"version-extra", Client, []string{"version", "extra"}, "", false, ErrArguments},
		{"help-extra", Server, []string{"--help", "extra"}, "", false, ErrArguments},
		{"host", Client, []string{"host"}, Host, false, nil},
		{"host-help", Client, []string{"host", "--help"}, Host, true, nil},
		{"help-host", Client, []string{"help", "host"}, Host, true, nil},
		// `share-your-terminal connect` was removed: helpers use standard OpenSSH.
		{"connect-removed", Client, []string{"connect"}, "", false, ErrArguments},
		{"connect-help-removed", Client, []string{"help", "connect"}, "", false, ErrArguments},
		{"clean", Client, []string{"cache", "clean"}, CacheClean, false, nil},
		{"cache-help", Client, []string{"cache", "--help"}, Cache, true, nil},
		{"clean-help", Client, []string{"help", "cache", "clean"}, CacheClean, true, nil},
		{"cache-missing", Client, []string{"cache"}, "", false, ErrArguments},
		{"cache-unknown", Client, []string{"cache", "other"}, "", false, ErrArguments},
		{"serve", Server, []string{"serve"}, Serve, false, nil},
		{"health", Server, []string{"health"}, Health, false, nil},
		{"admin", Server, []string{"admin"}, Admin, false, nil},
		{"wrong-program", Server, []string{"host"}, "", false, ErrArguments},
		{"bad-program", Program("unknown"), []string{"help"}, "", false, ErrInternal},
		{"unknown-flag", Client, []string{"host", "--bad"}, "", false, ErrArguments},
		{"empty-value", Server, []string{"serve", "--config="}, "", false, ErrArguments},
		{"missing-value", Server, []string{"serve", "--config"}, "", false, ErrArguments},
		{"flag-as-value", Server, []string{"serve", "--config", "--help"}, "", false, ErrArguments},
		{"duplicate", Server, []string{"serve", "--config=a", "--config=b"}, "", false, ErrArguments},
		{"positional", Client, []string{"host", "extra"}, "", false, ErrArguments},
		{"empty-positional", Server, []string{"serve", ""}, "", false, ErrArguments},
		{"help-no-bypass", Client, []string{"host", "--help", "--bad"}, "", false, ErrArguments},
		{"version-no-options", Server, []string{"version", "--config=a"}, "", false, ErrArguments},
		{"help-no-options", Server, []string{"help", "serve", "--config=a"}, "", false, ErrArguments},
		{"unsupported-yes", Client, []string{"host", "--yes"}, "", false, ErrArguments},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.program, tc.args)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if got.Command != tc.command || got.Help != tc.help {
				t.Fatalf("options = %#v", got)
			}
		})
	}
}

func TestP01ParsedOptions(t *testing.T) {
	for _, args := range [][]string{{"serve", "--config", "example.toml", "--http-listen=:8080"}, {"serve", "--config=example.toml", "--http-listen", ":8080"}} {
		got, err := Parse(Server, args)
		if err != nil {
			t.Fatal(err)
		}
		if got.Values["config"] != "example.toml" || got.Values["http-listen"] != ":8080" || len(got.Values) != 2 {
			t.Fatalf("values = %#v", got.Values)
		}
		if _, exists := got.Values["ssh-listen"]; exists {
			t.Fatal("absent option became explicit")
		}
	}
	for _, tc := range []struct {
		program Program
		command string
		flags   []string
	}{
		{Client, "host", []string{"lang", "download-mode", "cache-dir"}},
		{Server, "serve", []string{"config", "public-url", "http-listen", "ssh-listen", "ssh-advertise-host", "ssh-advertise-port", "tls-mode"}},
		{Server, "health", []string{"config"}},
		{Server, "admin", []string{"config"}},
	} {
		for _, flag := range tc.flags {
			if _, err := Parse(tc.program, []string{tc.command, "--" + flag + "=synthetic"}); err != nil {
				t.Errorf("%s %s: %v", tc.command, flag, err)
			}
		}
	}
}

func TestP01ArgumentBoundsAndSecrets(t *testing.T) {
	secret := "synthetic-secret-do-not-disclose"
	cases := [][]string{{secret}, {"host", "--" + secret}, {"host", "--lang=" + secret, "extra"}, {"host", "--lang=" + secret, "--lang=en"}, {"host", "--lang=" + strings.Repeat(secret, 300)}}
	many := make([]string, MaxArgs+1)
	for i := range many {
		many[i] = secret
	}
	cases = append(cases, many)
	total := []string{"host"}
	for i := 0; i < MaxArgs-1; i++ {
		total = append(total, strings.Repeat("x", MaxArgBytes))
	}
	cases = append(cases, total)
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		opts, err := Parse(Client, args)
		if !errors.Is(err, ErrArguments) || opts.Command != "" {
			t.Fatal("invalid input was accepted")
		}
		if code := Report(Client, err, &stderr); code != 2 {
			t.Fatalf("code = %d", code)
		}
		if strings.Contains(err.Error()+stdout.String()+stderr.String(), secret) {
			t.Fatal("diagnostic disclosed secret")
		}
		if stderr.String() != "share-your-terminal: INVALID_ARGUMENTS: invalid arguments; use --help\n" {
			t.Fatalf("stderr = %q", stderr.String())
		}
	}
	if _, err := Parse(Client, []string{"host", "--lang=" + strings.Repeat("x", MaxArgBytes-len("--lang="))}); err != nil {
		t.Fatalf("exact per-argument limit: %v", err)
	}
}

func TestP01DispatchAndExitCodes(t *testing.T) {
	for _, tc := range []struct {
		program Program
		command Command
	}{{Client, Host}, {Client, CacheClean}, {Server, Serve}, {Server, Health}, {Server, Admin}} {
		var stdout, stderr bytes.Buffer
		err := Execute(tc.program, Options{Command: tc.command}, &stdout)
		if !errors.Is(err, ErrUnsupported) || Report(tc.program, err, &stderr) != 1 || stdout.Len() != 0 {
			t.Fatalf("dispatch %s unexpectedly succeeded", tc.command)
		}
		want := string(tc.program) + ": UNSUPPORTED: command is not implemented in this build\n"
		if stderr.String() != want {
			t.Fatalf("stderr = %q", stderr.String())
		}
	}
	for _, tc := range []struct {
		err     error
		code    int
		message string
	}{
		{nil, 0, ""}, {ErrArguments, 2, "INVALID_ARGUMENTS: invalid arguments; use --help"},
		{ErrConfiguration, 2, "INVALID_CONFIG: invalid configuration"}, {ErrRefused, 3, "CONSENT_REQUIRED: local authorization was not granted"},
		{ErrInternal, 1, "INTERNAL: operation failed"}, {errors.New("synthetic-secret"), 1, "INTERNAL: operation failed"},
		{fmt.Errorf("synthetic-secret: %w", ErrRefused), 3, "CONSENT_REQUIRED: local authorization was not granted"},
	} {
		var stderr bytes.Buffer
		if got := Report(Server, tc.err, &stderr); got != tc.code {
			t.Errorf("exit = %d, want %d", got, tc.code)
		}
		want := ""
		if tc.message != "" {
			want = "share-your-terminal-server: " + tc.message + "\n"
		}
		if stderr.String() != want {
			t.Errorf("stderr = %q", stderr.String())
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic-secret-writer-error") }
func TestP01OutputFailure(t *testing.T) {
	for _, opts := range []Options{{Help: true}, {Command: Version}} {
		err := Execute(Client, opts, failedWriter{})
		if !errors.Is(err, ErrInternal) {
			t.Fatalf("write error = %v", err)
		}
	}
	if Report(Client, ErrArguments, failedWriter{}) != 1 {
		t.Fatal("output failure should return internal failure")
	}
	if err := Execute(Server, Options{Command: Host}, io.Discard); !errors.Is(err, ErrInternal) {
		t.Fatal("invalid assembled command was accepted")
	}
}

func FuzzP01Parser(f *testing.F) {
	for _, seed := range []string{"", "host", "--help", "host\x00--lang=en", "version\x00extra", "cache\x00clean", "host\x00--lang="} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		args := strings.Split(raw, "\x00")
		for _, program := range []Program{Client, Server} {
			opts, err := Parse(program, args)
			if err != nil {
				if !errors.Is(err, ErrArguments) {
					t.Fatal(err)
				}
				continue
			}
			var stdout bytes.Buffer
			err = Execute(program, opts, &stdout)
			if err != nil && !errors.Is(err, ErrUnsupported) {
				t.Fatal(err)
			}
			if stdout.Len() > 4096 {
				t.Fatal("unbounded output")
			}
		}
	})
}

func TestP01FlagExtensions(t *testing.T) {
	flags := []FlagSpec{{Command: Host, Name: "yes", Boolean: true}, {Command: Host, Name: "relay"}}
	for _, tc := range []struct {
		args           []string
		want           error
		present, value bool
	}{
		{[]string{"host"}, nil, false, false},
		{[]string{"host", "--yes"}, nil, true, true},
		{[]string{"host", "--yes=true"}, nil, true, true},
		{[]string{"host", "--yes=false"}, nil, true, false},
		{[]string{"host", "--yes="}, ErrArguments, false, false},
		{[]string{"host", "--yes=synthetic-secret"}, ErrArguments, false, false},
		{[]string{"host", "--yes", "false"}, ErrArguments, false, false},
		{[]string{"host", "--yes", "--yes=false"}, ErrArguments, false, false},
		{[]string{"connect", "--yes"}, ErrArguments, false, false},
		{[]string{"host", "--bundle-file=example"}, ErrArguments, false, false},
		{[]string{"connect", "--bundle-file=synthetic-secret"}, ErrArguments, false, false},
		{[]string{"host", "--relay=synthetic-secret"}, nil, false, false},
		{[]string{"host", "--relay="}, ErrArguments, false, false},
		{[]string{"host", "--unknown"}, ErrArguments, false, false},
	} {
		opts, err := ParseWithFlags(Client, tc.args, flags)
		if !errors.Is(err, tc.want) {
			t.Fatalf("extension error = %v, want %v", err, tc.want)
		}
		value, present := opts.Switches["yes"]
		if present != tc.present || value != tc.value {
			t.Fatal("explicit boolean intent lost")
		}
		if err == nil {
			var stdout bytes.Buffer
			if err = Execute(Client, opts, &stdout); !errors.Is(err, ErrUnsupported) || stdout.Len() != 0 {
				t.Fatal("extension enabled an operation")
			}
		}
	}
	if _, err := Parse(Client, []string{"host", "--yes"}); !errors.Is(err, ErrArguments) {
		t.Fatal("extension contaminated default parser")
	}
	for _, flag := range []FlagSpec{
		{Host, "", false}, {Host, "-bad", false}, {Host, "bad-", false}, {Host, "bad--name", false},
		{Host, "bad=name", false}, {Host, "bad name", false}, {Host, "bad\nname", false}, {Host, "UPPER", false},
		{Host, "help", true}, {Host, "version", false}, {Host, "lang", false}, {Serve, "custom", false},
		{Version, "custom", false}, {Cache, "custom", false}, {Host, strings.Repeat("a", 65), false},
	} {
		if _, err := ParseWithFlags(Client, []string{"host"}, []FlagSpec{flag}); !errors.Is(err, ErrInternal) {
			t.Fatal("invalid trusted flag definition accepted")
		}
	}
	if _, err := ParseWithFlags(Client, []string{"host"}, []FlagSpec{flags[0], flags[0]}); !errors.Is(err, ErrInternal) {
		t.Fatal("duplicate trusted flags accepted")
	}
	if _, err := ParseWithFlags(Client, []string{"host"}, make([]FlagSpec, MaxArgs+1)); !errors.Is(err, ErrInternal) {
		t.Fatal("excess definitions accepted")
	}
	if _, err := ParseWithFlags(Client, []string{"host", "--relay=" + strings.Repeat("a", MaxArgBytes)}, flags); !errors.Is(err, ErrArguments) {
		t.Fatal("extension bypassed bounds")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }
func TestP01ShortOutput(t *testing.T) {
	if err := Execute(Client, Options{Command: Version}, shortWriter{}); !errors.Is(err, ErrInternal) {
		t.Fatal("short stdout write accepted")
	}
	if Report(Client, ErrArguments, shortWriter{}) != 1 {
		t.Fatal("short stderr write accepted")
	}
}
