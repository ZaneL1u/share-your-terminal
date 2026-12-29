// Command share-your-terminal assembles consent-gated targets. Helpers use standard OpenSSH.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/notice"

	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
)

var errRegistration = errors.New("local registration inputs required")

// errInvitationRequired reports a platform that requires an invitation when no
// trusted local input could supply one.
var errInvitationRequired = errors.New("registration invitation required")

func main() {
	if e := prepareSignals(); e != nil {
		os.Exit(cli.Report(cli.Client, e, os.Stderr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}
func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "--bootstrap" {
		return bootstrapRun(ctx, args[1:], stdout, stderr)
	}
	// The synthetic channel is explicit and disabled for ordinary launches.
	var observer *localObserver
	if os.Getenv("SYT_SYNTHETIC_LOCAL_OBSERVER") == "1" {
		if file, ok := stderr.(*os.File); ok {
			observer = newLocalObserver(true, file)
		}
	}
	defer observer.close()
	if observer != nil {
		ctx = context.WithValue(ctx, localObserverKey{}, observer)
	}
	// Own the diagnostic pipe through final Report as well as host cleanup.
	// Cancellation interrupts an OS write; final reporting sees the same
	// cancelled writer and cannot reenter the original saturated descriptor.
	diagnostics, closeDiagnostics, e := controller.ContextOutput(ctx, stderr)
	if e != nil {
		return 1
	}
	defer closeDiagnostics()
	snapshot := config.Defaults()
	options, err := cli.ParseWithFlags(cli.Client, args, hostFlags())
	if err == nil && !options.Help && options.Command != cli.Version {
		values := map[string]string{}
		for k, v := range options.Values {
			switch k {
			case "relay", "invitation-file", "tls-ca-file", "notice-zh", "notice-en":
			default:
				values[k] = v
			}
		}
		// Only the documented launch display switch is configuration; --yes
		// is consent intent and never reaches the configuration layer.
		var switches map[string]bool
		if v, ok := options.Switches["show-tui"]; ok && options.Command == cli.Host {
			switches = map[string]bool{"show-tui": v}
		}
		if effective, e := config.Command(false, values, switches, os.LookupEnv); e != nil {
			err = cli.ErrConfiguration
		} else {
			snapshot = effective.Values()
		}
	}
	if err == nil && !options.Help && options.Command == cli.CacheClean {
		return cli.Report(cli.Client, cacheClean(ctx, snapshot), diagnostics)
	}
	if err == nil && !options.Help && options.Command == cli.Host {
		// The helper command is the only stdout output of a headless host.
		out, closeOut, e := controller.ContextOutput(ctx, stdout)
		if e != nil {
			return 1
		}
		defer closeOut()
		err = hostWithOutput(ctx, options, snapshot, out, diagnostics)
	} else if err == nil {
		if options.Help && (options.Command == cli.Host || options.Command == "") {
			err = hostHelp(options, stdout)
		} else {
			err = cli.Execute(cli.Client, options, stdout)
		}
	}
	if errors.Is(err, errRegistration) {
		return reportLocal(diagnostics, registrationRequired)
	}
	if errors.Is(err, errInvitationRequired) {
		return reportLocal(diagnostics, "INVITATION_REQUIRED: this platform requires a registration invitation; supply it with --invitation-file FILE or on a local terminal")
	}
	if errors.Is(err, session.ErrRegistrationIncomplete) {
		return reportLocal(diagnostics, "REGISTRATION_INCOMPLETE: request a new invitation; local consent remains valid only while this process runs")
	}
	return cli.Report(cli.Client, err, diagnostics)
}

// registrationRequired names the only required registration input.
const registrationRequired = "REGISTRATION_REQUIRED: supply a verified relay HTTPS origin with --relay; an invitation, when the platform requires one, comes from a protected --invitation-file or the local terminal"

func reportLocal(out io.Writer, message string) int {
	_, _ = io.WriteString(out, "share-your-terminal: "+message+"\n")
	return 1
}

// hostFlags are the share-your-terminal host options beyond the shared configuration flags
// (--lang, --download-mode, --cache-dir). --tls-ca-file is the only trust
// input: the target reaches the platform over verified TLS only and never
// dials the SSH gateway, so it needs no gateway pin.
func hostFlags() []cli.FlagSpec {
	return []cli.FlagSpec{
		{Command: cli.Host, Name: "yes", Boolean: true},
		{Command: cli.Host, Name: "show-tui", Boolean: true},
		{Command: cli.Host, Name: "relay"},
		{Command: cli.Host, Name: "tls-ca-file"},
		{Command: cli.Host, Name: "invitation-file"},
		{Command: cli.Host, Name: "notice-zh"},
		{Command: cli.Host, Name: "notice-en"},
	}
}

// consentNotice returns the authorization sentence for the consent prompt:
// the operator's sentence for this language (base64url, re-validated), else a
// default naming the platform host. A malformed value refuses the launch
// instead of silently showing different wording.
func consentNotice(o cli.Options, locale string) (string, error) {
	flag, fallback := "notice-en", "This session only authorizes %s to assist remotely"
	if locale == "zh-CN" {
		flag, fallback = "notice-zh", "本次仅授权 %s 进行远程协助"
	}
	if v, ok := o.Values[flag]; ok {
		s, e := notice.Decode(v)
		if e != nil {
			return "", cli.ErrArguments
		}
		return s, nil
	}
	u, e := url.Parse(o.Values["relay"])
	if e != nil || u.Hostname() == "" {
		return "", nil
	}
	s := fmt.Sprintf(fallback, u.Hostname())
	if !notice.Valid(s) {
		return "", nil
	}
	return s, nil
}

// hostWithOutput runs one consent-gated target. Headless, stdout carries only
// the helper command line; every status diagnostic goes to diagnostics.
func hostWithOutput(ctx context.Context, o cli.Options, d config.Document, stdout, diagnostics io.Writer) (result error) {
	ctx, localStop := context.WithCancel(ctx)
	defer localStop()
	var view hostView
	view.headless = !d.Launch.ShowTUI
	defer func() {
		if e := view.pause(); e != nil {
			result = cli.ErrInternal
		}
	}()
	if origin := o.Values["relay"]; origin != "" {
		d.Server.PublicURL = origin
	}
	cleanup := process.NewCleanupDiagnostics()
	cleanupChanged := cleanup.Changed()
	cleanupReported := false
	store := activity.NewStore()
	options := process.Options{Diagnostics: cleanup, Sink: store}
	if runtime.GOOS != "windows" && os.Getenv("SHELL") == "" {
		options.Shell = "/bin/sh"
	}
	target, e := session.NewExecutionTarget(ctx, d, nil, nil, options)
	if e != nil {
		return cli.ErrConfiguration
	}
	observer := observerFrom(ctx)
	observer.host(0, target)
	observedRetired := false
	defer func() {
		target.Stop()
		if !observedRetired {
			observer.host(2, target)
		}
		status, _ := target.Snapshot()
		if status.CleanupFailed {
			if !cleanupReported {
				_, _ = io.WriteString(diagnostics, "share-your-terminal: CLEANUP_FAILED: target process cleanup failed\n")
			}
			result = cli.ErrInternal
		}
	}()
	// The selector reads only the local terminal. Without one it refuses and
	// the user is told that --yes is the deliberate launch-time alternative.
	locale := consent.Locale(d.Launch.Language)
	view.language = locale
	authorized, e := consentNotice(o, locale)
	if e != nil {
		return e
	}
	prompt, noTerminal := consent.PromptWithNotice(locale, authorized), false
	if e = target.Authorize(o.Switches["yes"], func(ctx context.Context) (consent.Decision, error) {
		decision, e := prompt(ctx)
		noTerminal = errors.Is(e, consent.ErrNoTerminal)
		return decision, e
	}); e != nil {
		if noTerminal {
			_, _ = io.WriteString(diagnostics, consent.NoTerminalHint(locale))
		}
		return cli.ErrRefused
	}
	origin := o.Values["relay"]
	if origin == "" {
		return errRegistration
	}
	d.Server.PublicURL = origin
	if session.ValidateTransport(d) != nil {
		return cli.ErrConfiguration
	}
	// An invitation is read only from a protected file when one is given.
	// Otherwise registration starts without one; a platform that requires
	// it refuses explicitly and the user is then asked on the local terminal.
	invite := protocol.NoInvitation
	if path := o.Values["invitation-file"]; path != "" {
		raw, e := controller.ReadPrivate(path, 128)
		if e != nil {
			return errRegistration
		}
		if invite, e = relay.ParseInvitation(raw); e != nil {
			return errRegistration
		}
	}
	if _, e = target.Identity(); e != nil {
		return cli.ErrRefused
	}
	var client *http.Client
	if path := o.Values["tls-ca-file"]; path != "" {
		client, e = controller.TrustedTLSClient(path)
		if e != nil {
			return cli.ErrConfiguration
		}
	}
	if e = target.ConfigureClient(client); e != nil {
		return cli.ErrInternal
	}
	if e = target.Start(invite); e != nil {
		return e
	}

	defer target.Stop()
	if e = view.start(ctx, store, target, localStop, int(d.Metrics.HistorySamples)); e != nil {
		return cli.ErrInternal
	}
	var lastLoss uint64
	reconnectReported := false
	// Without the TUI, state lines on stderr are the only local sign that this
	// terminal is shared, so a headless --yes launch is never silent.
	var headlessReported session.State
	// The helper command is printed to stdout once, as soon as the session ID
	// and gateway are known; only a changed command would be printed again.
	printedCommand := ""
	observedActive := false
	for {
		status, changed := target.Snapshot()
		if observer != nil && !observedRetired && target.LocalDiagnostics().Last.Available {
			observer.host(2, target)
			observedRetired = true
		}
		if status.Losses > lastLoss {
			if _, e = io.WriteString(diagnostics, unknownDiagnostic); e != nil {
				return diagnosticFailure(ctx)
			}
			lastLoss = status.Losses
		}
		if status.State == session.Waiting || status.State == session.Connected {
			if !observedActive {
				observer.host(1, target)
				observedActive = true
			}
			reconnectReported = false
			// The helper line goes first: stderr may be a full pipe that
			// blocks until the user stops, and the line is what they need.
			// The status line waits for it, since registration can report
			// the waiting state before the command is known.
			if view.headless {
				if command := target.Share().Command(); command != "" && command != printedCommand {
					if _, e = io.WriteString(stdout, command+"\n"); e != nil {
						return diagnosticFailure(ctx)
					}
					printedCommand = command
				}
			}
			if view.headless && headlessReported != status.State && printedCommand != "" {
				line := sharingDiagnostic
				if status.State == session.Connected {
					line = connectedDiagnostic
				}
				if _, e = io.WriteString(diagnostics, line); e != nil {
					return diagnosticFailure(ctx)
				}
				headlessReported = status.State
			}
		}
		// A first registration refused for a missing invitation is not a
		// transport recovery; its own pause diagnostic follows.
		if status.State == session.Reconnecting && !reconnectReported && !errors.Is(status.Err, session.ErrInvitationRequired) {
			if _, e = io.WriteString(diagnostics, reconnectDiagnostic); e != nil {
				return diagnosticFailure(ctx)
			}
			reconnectReported = true
		}
		if status.Paused {
			if e = view.pause(); e != nil {
				return cli.ErrInternal
			}
			if _, e = io.WriteString(diagnostics, pauseDiagnostic(status.Err)); e != nil {
				return diagnosticFailure(ctx)
			}
			var raw []byte
			if errors.Is(status.Err, session.ErrInvitationRequired) {
				raw, e = consent.LocalInput(ctx, "Registration invitation (hidden): ", true, 128)
				if e == nil {
					invite, e = relay.ParseInvitation(raw)
				}
				if e == nil {
					e = target.NewInvitation(invite)
				}
				if e != nil && ctx.Err() == nil {
					return errInvitationRequired
				}
			} else if errors.Is(status.Err, session.ErrRegistrationIncomplete) {
				raw, e = consent.LocalInput(ctx, "New registration invitation (hidden): ", true, 128)
				if e == nil {
					invite, e = relay.ParseInvitation(raw)
				}
				if e == nil {
					e = target.NewInvitation(invite)
				}
			} else {
				raw, e = consent.LocalInput(ctx, "Recovery paused. Type retry to retry, or stop locally: ", false, 16)
				if e == nil && strings.TrimSpace(string(raw)) == "stop" {
					return nil
				}
				if e == nil && strings.TrimSpace(string(raw)) == "retry" {
					e = target.Resume()
				} else {
					e = errRegistration
				}
			}
			if e != nil {
				<-ctx.Done()
				return nil
			}
			if e = view.start(ctx, store, target, localStop, int(d.Metrics.HistorySamples)); e != nil {
				return cli.ErrInternal
			}
			continue
		}
		if status.State == session.Stopped {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case viewError := <-view.done:
			view.cancel = nil
			view.done = nil
			if ctx.Err() != nil && cancellationOnly(viewError) {
				return nil
			}
			if viewError != nil {
				return cli.ErrInternal
			}
			return nil
		case <-cleanupChanged:
			cleanupChanged = nil
			if _, e = io.WriteString(diagnostics, "share-your-terminal: CLEANUP_FAILED: target process cleanup failed\n"); e != nil {
				return diagnosticFailure(ctx)
			}
			cleanupReported = true
		case <-changed:
		}
	}
}

const unknownDiagnostic = "share-your-terminal: OPERATION_UNKNOWN: interrupted operation result unknown; do not replay\n"
const sharingDiagnostic = "share-your-terminal: SHARING: this terminal accepts remote control until stopped; press Ctrl-C or end this process to stop\n"
const connectedDiagnostic = "share-your-terminal: CONNECTED: a controller is connected to this terminal\n"
const reconnectDiagnostic = "share-your-terminal: RECONNECTING: restoring transport with the existing local authorization\n"

func pauseDiagnostic(e error) string {
	if errors.Is(e, session.ErrInvitationRequired) {
		return "share-your-terminal: INVITATION_REQUIRED: this platform requires a registration invitation; enter it locally; this process retains local consent\n"
	}
	if errors.Is(e, session.ErrRegistrationIncomplete) {
		return "share-your-terminal: REGISTRATION_INCOMPLETE: request a new invitation; this process retains local consent\n"
	}
	return "share-your-terminal: RECOVERY_PAUSED: check relay identity, policy and protocol; explicit local retry required\n"
}

func hostHelp(o cli.Options, out io.Writer) error {
	text := hostUsage
	if o.Command == "" {
		text = "Usage: share-your-terminal <command> [options]\n\nCommands:\n  version      Print version\n  host         Consent-gated target registration\n  cache clean  Clean unused verified cache assets\n\nUse share-your-terminal help <command> for command help.\nOptions: -h, --help; --version\n"
	}
	if n, e := io.WriteString(out, strings.TrimSpace(text)+"\n"); e != nil || n != len(strings.TrimSpace(text))+1 {
		return cli.ErrInternal
	}
	return nil
}

const hostUsage = "Usage: share-your-terminal host --relay HTTPS_ORIGIN [--invitation-file FILE] [--tls-ca-file FILE] [--yes[=true|false]] [--show-tui[=true|false]] [--lang LANGUAGE] [--download-mode MODE] [--cache-dir PATH]\n\n" +
	"Share this terminal with a helper whose SSH key is registered on the platform.\n" +
	"1. The selection starts on Yes. Press Enter to allow, or select No and press Enter to refuse. Esc, q, Ctrl-C, EOF and no terminal also refuse. --yes grants explicit consent at launch.\n" +
	"2. The target registers with the platform and shows one line, ssh -J HOST[:PORT] SESSION-ID. Send that line to your helper; it holds no secret, and only helper keys registered and enabled on the platform can connect with it. scp and sftp take the same -J option.\n" +
	"3. Press Ctrl-C or end this process to stop sharing; access ends immediately.\n" +
	"With the TUI (--show-tui, default on) the line is shown in the dark header together with the activity view. Without it, stdout carries only that line, once; SHARING/CONNECTED status goes to stderr.\n" +
	"An invitation is needed only when the platform requires one: it is then read from a protected --invitation-file or a trusted local tty, never a secret argument. --tls-ca-file adds a trusted CA for the platform's HTTPS origin.\n" +
	"Transport recovery retains local consent, keys and the session ID; interrupted operations are never replayed. Recovery refusal pauses until local retry or a new invitation.\n" +
	"SSH exec, PTY shell and modern SCP/SFTP are available. Target-local cwd and shell policy are fixed at launch; no helper cwd/environment overrides.\n"

func diagnosticFailure(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}
	return cli.ErrInternal
}
