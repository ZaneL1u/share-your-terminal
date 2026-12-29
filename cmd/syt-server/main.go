// Command share-your-terminal-server assembles the protected registration service and local issuer.
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"strings"
)

var errProvisioning = errors.New("protected infrastructure required")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}
func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > cli.MaxArgs {
		return cli.Report(cli.Server, cli.ErrArguments, stderr)
	}
	total := 0
	for _, arg := range args {
		total += len(arg)
	}
	if total > cli.MaxTotalBytes {
		return cli.Report(cli.Server, cli.ErrArguments, stderr)
	}
	if len(args) >= 2 && args[0] == "admin" && (args[1] == "init" || args[1] == "claim" || args[1] == "reset") {
		return localAdmin(ctx, args, stdout, stderr)
	}
	if len(args) == 2 && (args[0] == "launch" && (args[1] == "-h" || args[1] == "--help") || args[0] == "help" && args[1] == "launch") {
		_, e := io.WriteString(stdout, launchUsage)
		if e != nil {
			return cli.Report(cli.Server, cli.ErrInternal, stderr)
		}
		return 0
	}
	if len(args) > 0 && args[0] == "launch" {
		return localLaunch(ctx, args[1:], stdout, stderr)
	}
	if len(args) == 2 && args[0] == "help" && args[1] == "helper" {
		return writeUsage(helperUsage, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "helper" {
		return localHelper(args[1:], os.LookupEnv, stdout, stderr)
	}
	invite := len(args) >= 2 && args[0] == "admin" && args[1] == "invite"
	if invite {
		args = append([]string{"admin"}, args[2:]...)
	}
	options, err := cli.ParseWithFlags(cli.Server, args, []cli.FlagSpec{{Command: cli.Serve, Name: "bootstrap"}, {Command: cli.Serve, Name: "issuer"}, {Command: cli.Health, Name: "tls-ca-file"}, {Command: cli.Admin, Name: "issuer"}, {Command: cli.Admin, Name: "output"}, {Command: cli.Admin, Name: "tty", Boolean: true}})
	if err == nil && (options.Help || options.Command == cli.Version) {
		if options.Help {
			err = serverHelp(options, stdout)
		} else {
			err = cli.Execute(cli.Server, options, stdout)
		}
		return cli.Report(cli.Server, err, stderr)
	}
	var snapshot config.Snapshot
	var overrides config.Overrides
	if err == nil {
		values := map[string]string{}
		for k, v := range options.Values {
			if k != "issuer" && k != "output" && k != "tls-ca-file" && k != "bootstrap" {
				values[k] = v
			}
		}
		overrides = config.CommandOverrides(values, os.LookupEnv)
		if options.Command == cli.Serve {
			snapshot, err = config.CommandInput(true, values, nil, os.LookupEnv)
		} else {
			snapshot, err = config.Command(true, values, nil, os.LookupEnv)
		}
		if err != nil {
			err = cli.ErrConfiguration
		}
	}
	if err == nil {
		d := snapshot.Values()
		switch options.Command {
		case cli.Serve:
			err = serveWithAccount(ctx, d, options.Values["issuer"], options.Values["bootstrap"], options.Values["config"], overrides)
		case cli.Health:
			err = health(ctx, d, options.Values["tls-ca-file"])
		case cli.Admin:
			if !invite {
				err = cli.ErrArguments
			} else {
				err = issue(ctx, options)
			}
		default:
			err = cli.ErrUnsupported
		}
	}
	if errors.Is(err, errProvisioning) {
		const message = "share-your-terminal-server: PROVISIONING_REQUIRED: protected infrastructure, transport trust and local issuer must be configured\n"
		if n, e := io.WriteString(stderr, message); e != nil || n != len(message) {
			return 1
		}
		return 1
	}
	return cli.Report(cli.Server, err, stderr)
}
func serve(ctx context.Context, d config.Document, issuerPath string) error {
	return serveAssembled(ctx, d, issuerPath, nil, nil, "")
}

// serveAssembled runs the platform. configPath, when known, anchors a relative
// launch.release_directory; otherwise it is relative to the working directory.
func serveAssembled(ctx context.Context, d config.Document, issuerPath string, management *admin.HTTP, writer *config.Service, configPath string) error {
	infrastructure, cert, e := relay.LoadInfrastructure(d)
	if e != nil || issuerPath == "" {
		return errProvisioning
	}
	service, e := relay.NewConfiguredService(d, infrastructure)
	if errors.Is(e, relay.ErrSettings) {
		return cli.ErrConfiguration
	}
	if e != nil {
		return errProvisioning
	}
	defer service.Close()
	if management != nil {
		service.MountManagement(management, func() bool { return !writer.Degraded() })
		service.SetAdmissionRates(func() (uint64, uint64) {
			v := writer.Snapshot().Values()
			return v.Limits.MaxRegistrationAttemptsPerMinutePerSource, v.Limits.MaxLoginAttemptsPerMinutePerSource
		})
		// Helper keys are hot: a committed disable or delete closes that key's
		// gateway connections and every online target receives the new list.
		follow, stopFollow := context.WithCancel(ctx)
		followed := make(chan struct{})
		go func() { defer close(followed); service.FollowConfig(follow, writer.Snapshot) }()
		defer func() { stopFollow(); <-followed }()
	}
	if launch := oneLineLaunch(d, configPath, writer); launch != nil {
		if e = service.MountLaunch(launch); e != nil {
			return cli.ErrInternal
		}
	}
	issuer, e := relay.StartIssuer(ctx, issuerPath, service.Authority())
	if e != nil {
		return errProvisioning
	}
	defer issuer.Close()
	server := service.HTTPServer(cert)
	listener, e := net.Listen("tcp", d.Server.HTTPListen)
	if e != nil {
		return cli.ErrInternal
	}
	defer listener.Close()
	native, e := net.Listen("tcp", d.Server.SSHListen)
	if e != nil {
		return cli.ErrInternal
	}
	child, stopNative := context.WithCancel(ctx)
	nativeDone := make(chan error, 1)
	go func() { nativeDone <- service.ServeSSH(child, native) }()
	defer func() { stopNative(); _ = native.Close(); service.Close(); <-nativeDone }()
	done := make(chan error, 1)
	go func() {
		if d.TLS.Mode == "direct" {
			done <- server.ServeTLS(listener, "", "")
		} else {
			done <- server.Serve(listener)
		}
	}()
	select {
	case e = <-nativeDone:
		nativeDone <- e
		_ = server.Close()
		<-done
		return cli.ErrInternal
	case e = <-done:
		if !errors.Is(e, http.ErrServerClosed) {
			return cli.ErrInternal
		}
		return nil
	case <-ctx.Done():
		service.Close()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e = server.Shutdown(shutdown)
		if e != nil {
			_ = server.Close()
		}
		<-done
		return nil
	}
}
func health(ctx context.Context, d config.Document, caPath string) error {
	if d.Server.RoutingTicketSigningKey == "" || d.Server.GatewayHostPrivateKey == "" {
		return errProvisioning
	}
	address := strings.TrimSuffix(d.Server.PublicURL, "/") + "/health"
	if d.TLS.Mode == "reverse_proxy" {
		h, p, e := net.SplitHostPort(d.Server.HTTPListen)
		if e != nil {
			return cli.ErrConfiguration
		}
		if h == "" || h == "0.0.0.0" {
			h = "127.0.0.1"
		}
		if h == "::" {
			h = "::1"
		}
		ip := net.ParseIP(h)
		if ip == nil || !ip.IsLoopback() || caPath != "" {
			return cli.ErrConfiguration
		}
		address = "http://" + net.JoinHostPort(h, p) + "/health"
	}
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if e != nil {
		return cli.ErrConfiguration
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if caPath != "" {
		client, e = controller.TrustedTLSClient(caPath)
		if e != nil {
			return cli.ErrConfiguration
		}
		client.Timeout = 4 * time.Second
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport = transport.Clone()
		transport.MaxResponseHeaderBytes = 8 << 10
		client.Transport = transport
	} else {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.MaxResponseHeaderBytes = 8 << 10
		client.Transport = transport
	}
	defer client.CloseIdleConnections()
	response, e := client.Do(request)
	if e != nil {
		return cli.ErrInternal
	}
	defer response.Body.Close()
	b, e := io.ReadAll(io.LimitReader(response.Body, 4))
	if e != nil || response.StatusCode != 200 || string(b) != "ok\n" || response.Header.Get("Content-Type") != "text/plain" {
		return cli.ErrInternal
	}
	return nil
}
func issue(ctx context.Context, o cli.Options) error {
	path := o.Values["output"]
	tty := o.Switches["tty"]
	if o.Values["issuer"] == "" || (path == "") == !tty {
		return cli.ErrArguments
	}
	token, e := relay.RequestInvitation(ctx, o.Values["issuer"])
	if e != nil {
		return cli.ErrInternal
	}
	data := relay.InvitationText(token)
	if tty {
		if consent.WriteLocal(ctx, data) != nil {
			return cli.ErrInternal
		}
	} else if controller.WritePrivate(path, data) != nil {
		return cli.ErrInternal
	}
	return nil
}
func serverHelp(o cli.Options, out io.Writer) error {
	text := "Usage: share-your-terminal-server <command> [options]\n\nCommands:\n  version  Print version\n  serve    TLS registration service\n  health   Platform health probe\n  launch   Target-local trusted launcher file\n  admin    Local administration (invite)\n  helper   Helper setup (known-hosts)\n\nUse share-your-terminal-server help <command> for command help.\nOptions: -h, --help; --version\n"
	switch o.Command {
	case cli.Version:
		return cli.Execute(cli.Server, o, out)
	case cli.Serve:
		text = "Usage: share-your-terminal-server serve --config FILE --issuer ENDPOINT [configuration options]\n\nRequires protected infrastructure keys and direct TLS or a configured trusted one-hop proxy. Create the configuration and its keys explicitly with admin init. Bootstrap is a separate OS-authenticated endpoint.\n\nOne-line launch: GET /mac (curl -fsSL ORIGIN/mac | sh) and GET /win (irm ORIGIN/win | iex) are served for the configured public_url once launch.release_directory holds a verified release: publisher.pem plus OS-ARCH.manifest, OS-ARCH.manifest.sig and each named asset. Piping a script from the platform trusts the platform; share-your-terminal-server launch makes the stricter pinned-digest launcher.\n"
	case cli.Health:
		text = "Usage: share-your-terminal-server health --config FILE [--tls-ca-file FILE]\n\nVerify readiness (exact ok newline HTTP body; empty CLI stdout). Direct TLS validates CA; reverse proxy probes only the loopback backend. Probe exits within five seconds.\n"
	case cli.Admin:
		text = "Usage: share-your-terminal-server admin invite --issuer ENDPOINT (--output FILE | --tty) [--config FILE]\n\nIssue once via the OS-authenticated local channel. Output files require a private directory.\nAccount actions: admin init --config FILE [--if-absent] [--public-url URL] [--http-listen ADDR] [--ssh-listen ADDR] [--ssh-advertise-host HOST] [--ssh-advertise-port PORT] [--tls-mode reverse_proxy|direct] [--trusted-proxy CIDR] [--release-directory DIR] (generates the platform infrastructure keys; --if-absent leaves an existing file untouched); admin claim --bootstrap ENDPOINT (--output FILE | --tty); admin reset --config FILE (--password-file FILE | --stdin).\nReset is deliberate local recovery; it also turns off two-step verification (TOTP), the recovery for a lost authenticator device. Stop serve before an offline reset. Same-user processes share the local trust boundary; lost claim delivery requires reset.\n"
	}
	if n, e := io.WriteString(out, text); e != nil || n != len(text) {
		return cli.ErrInternal
	}
	return nil
}
