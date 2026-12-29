// Package cli parses bounded command lines and renders content-free diagnostics.
// It does not read configuration, environment, credentials or stdin, start services,
// or terminate the process. Command assembly and process exit belong to cmd.
package cli

import (
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Program identifies a supported executable; it is never taken from argv[0].
type Program string

const (
	// Client is the target executable.
	Client Program = "share-your-terminal"
	// Server is the platform executable.
	Server Program = "share-your-terminal-server"
)

// Command identifies a parsed action, independently of untrusted input strings.
type Command string

const (
	// Version prints the linked release version, or dev for source builds.
	Version Command = "version"
	// Host is the target-session action.
	Host Command = "host"
	// Cache is a help-only command group.
	Cache Command = "cache"
	// CacheClean is the explicit cache-cleaning action.
	CacheClean Command = "cache clean"
	// Serve is the platform service action.
	Serve Command = "serve"
	// Health is the platform health-probe action.
	Health Command = "health"
	// Admin is the local platform administration action.
	Admin Command = "admin"
)

const (
	// MaxArgs bounds argument count, excluding the executable name.
	MaxArgs = 64
	// MaxArgBytes bounds the encoded bytes of each argument.
	MaxArgBytes = 4096
	// MaxTotalBytes bounds aggregate argument bytes, excluding separators.
	MaxTotalBytes = 16384
)

var (
	// ErrArguments denotes invalid command-line syntax.
	ErrArguments = errors.New("invalid arguments")
	// ErrConfiguration denotes invalid configuration supplied to command assembly.
	ErrConfiguration = errors.New("invalid configuration")
	// ErrRefused denotes absent or refused local authorization.
	ErrRefused = errors.New("local authorization was not granted")
	// ErrUnsupported denotes a recognized but unavailable operation.
	ErrUnsupported = errors.New("command is not implemented in this build")
	// ErrInternal denotes an internal or output failure.
	ErrInternal = errors.New("operation failed")
)

// Options is a parsed command. Values contains only explicitly supplied options,
// keyed by flag name without dashes. No defaults or environment values are added.
// The caller owns the map. Treat its contents as private; do not log or serialize
// them. Syntax parsing does not validate configuration semantics or authorize an
// operation. Configuration assembly must validate each value before using it.
type Options struct {
	Command  Command
	Help     bool
	Values   map[string]string
	Switches map[string]bool
}

// FlagSpec defines an additional command-specific flag in trusted cmd assembly.
// Boolean flags accept --name or --name=true|false; other flags require a value.
// Names must be lowercase kebab-case (1..64 bytes). Extensions cannot replace
// built-in flags, help/version, or attach options to help-only commands.
type FlagSpec struct {
	Command Command
	Name    string
	Boolean bool
}

// Parse parses arguments excluding argv[0], rejecting unknown, repeated, empty,
// oversized and unexpected arguments without embedding their contents in errors.
// Help still validates the entire argument list; it never hides a malformed tail.
func Parse(program Program, args []string) (Options, error) {
	return ParseWithFlags(program, args, nil)
}

// ParseWithFlags extends Parse with trusted definitions supplied by cmd assembly.
// At most MaxArgs definitions are accepted. Invalid definitions return ErrInternal.
// Explicit boolean choices are returned in Options.Switches; absence stays absent.
// A boolean intent is never evidence of consent or permission to start an operation.
func ParseWithFlags(program Program, args []string, flags []FlagSpec) (Options, error) {
	if program != Client && program != Server {
		return Options{}, ErrInternal
	}
	if !validSpecs(program, flags) {
		return Options{}, ErrInternal
	}
	if len(args) == 0 || len(args) > MaxArgs {
		return Options{}, ErrArguments
	}
	total := 0
	for _, arg := range args {
		if len(arg) == 0 || len(arg) > MaxArgBytes || !utf8.ValidString(arg) || strings.IndexFunc(arg, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return Options{}, ErrArguments
		}
		total += len(arg)
		if total > MaxTotalBytes {
			return Options{}, ErrArguments
		}
	}
	if len(args) == 1 {
		if isHelp(args[0]) || args[0] == "help" {
			return Options{Help: true}, nil
		}
		if args[0] == "--version" {
			return Options{Command: Version}, nil
		}
	}
	helpPrefix := args[0] == "help"
	if helpPrefix {
		args = args[1:]
	}
	command := Command(args[0])
	args = args[1:]
	if program == Client && command == Cache {
		if len(args) > 0 && args[0] == "clean" {
			command = CacheClean
			args = args[1:]
		} else if !helpPrefix && (len(args) != 1 || !isHelp(args[0])) {
			return Options{}, ErrArguments
		}
	}
	if !validCommand(program, command) {
		return Options{}, ErrArguments
	}
	opts := Options{Command: command, Help: helpPrefix}
	if helpPrefix && len(args) != 0 {
		return Options{}, ErrArguments
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if isHelp(arg) {
			if opts.Help {
				return Options{}, ErrArguments
			}
			opts.Help = true
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return Options{}, ErrArguments
		}
		name, value, hasValue := strings.Cut(arg[2:], "=")
		boolean, known := flagKind(command, name, flags)
		if !known {
			return Options{}, ErrArguments
		}
		if boolean {
			if _, exists := opts.Switches[name]; exists {
				return Options{}, ErrArguments
			}
			enabled := true
			if hasValue {
				switch value {
				case "true":
				case "false":
					enabled = false
				default:
					return Options{}, ErrArguments
				}
			}
			if opts.Switches == nil {
				opts.Switches = make(map[string]bool)
			}
			opts.Switches[name] = enabled
			continue
		}
		if _, exists := opts.Values[name]; exists {
			return Options{}, ErrArguments
		}
		if !hasValue {
			i++
			if i == len(args) || strings.HasPrefix(args[i], "-") {
				return Options{}, ErrArguments
			}
			value = args[i]
		}
		if value == "" {
			return Options{}, ErrArguments
		}
		if opts.Values == nil {
			opts.Values = make(map[string]string)
		}
		opts.Values[name] = value
	}
	return opts, nil
}

func isHelp(arg string) bool { return arg == "--help" || arg == "-h" }
func validCommand(program Program, command Command) bool {
	if command == Version {
		return true
	}
	if program == Client {
		return command == Host || command == Cache || command == CacheClean
	}
	return program == Server && (command == Serve || command == Health || command == Admin)
}
func allowedValue(command Command, name string) bool {
	switch command {
	case Host:
		return name == "lang" || name == "download-mode" || name == "cache-dir"
	case CacheClean:
		return name == "cache-dir"
	case Serve:
		return name == "config" || name == "public-url" || name == "http-listen" || name == "ssh-listen" || name == "ssh-advertise-host" || name == "ssh-advertise-port" || name == "tls-mode"
	case Health, Admin:
		return name == "config"
	default:
		return false
	}
}

// Execute prints help/version or explicitly fails an unavailable operation.
// It does not consume option values, authorize sessions or touch runtime state.
// Later cmd assembly can handle operational commands using the parsed Options.
func Execute(program Program, opts Options, stdout io.Writer) error {
	if program != Client && program != Server {
		return ErrInternal
	}
	if opts.Command != "" && !validCommand(program, opts.Command) {
		return ErrInternal
	}
	var output string
	switch {
	case opts.Help:
		output = help(program, opts.Command)
	case opts.Command == Version:
		v, ok := BuildVersion()
		if !ok {
			return ErrInternal
		}
		output = string(program) + " " + v + "\n"
	case opts.Command == "" || opts.Command == Cache:
		return ErrInternal
	default:
		return ErrUnsupported
	}
	if n, err := io.WriteString(stdout, output); err != nil || n != len(output) {
		return ErrInternal
	}
	return nil
}

// Report writes a fixed diagnostic and returns the documented process exit code.
// Unknown and wrapped errors never disclose their underlying text. A failed
// diagnostic write returns 1. The caller, not this package, exits the process.
func Report(program Program, err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	code, message := 1, "INTERNAL: operation failed"
	switch {
	case errors.Is(err, ErrArguments):
		code, message = 2, "INVALID_ARGUMENTS: invalid arguments; use --help"
	case errors.Is(err, ErrConfiguration):
		code, message = 2, "INVALID_CONFIG: invalid configuration"
	case errors.Is(err, ErrRefused):
		code, message = 3, "CONSENT_REQUIRED: local authorization was not granted"
	case errors.Is(err, ErrUnsupported):
		message = "UNSUPPORTED: command is not implemented in this build"
	}
	name := string(program)
	if program != Client && program != Server {
		name = "share-your-terminal"
	}
	diagnostic := name + ": " + message + "\n"
	if n, writeErr := io.WriteString(stderr, diagnostic); writeErr != nil || n != len(diagnostic) {
		return 1
	}
	return code
}

func flagKind(command Command, name string, flags []FlagSpec) (boolean, known bool) {
	if allowedValue(command, name) {
		return false, true
	}
	for _, flag := range flags {
		if flag.Command == command && flag.Name == name {
			return flag.Boolean, true
		}
	}
	return false, false
}

func validSpecs(program Program, flags []FlagSpec) bool {
	if len(flags) > MaxArgs {
		return false
	}
	for i, flag := range flags {
		if !validCommand(program, flag.Command) || flag.Command == Version || flag.Command == Cache || len(flag.Name) == 0 || len(flag.Name) > 64 || flag.Name == "help" || flag.Name == "version" || allowedValue(flag.Command, flag.Name) {
			return false
		}
		for j, c := range flag.Name {
			if (c < 'a' || c > 'z') && (c != '-' || j == 0 || j == len(flag.Name)-1 || flag.Name[j-1] == '-') {
				return false
			}
		}
		for _, earlier := range flags[:i] {
			if flag.Command == earlier.Command && flag.Name == earlier.Name {
				return false
			}
		}
	}
	return true
}
