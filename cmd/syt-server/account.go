package main

import (
	"context"
	"crypto/rand"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func localAdmin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	action := args[1]
	flags := []cli.FlagSpec{{Command: cli.Admin, Name: "bootstrap"}, {Command: cli.Admin, Name: "output"}, {Command: cli.Admin, Name: "tty", Boolean: true}, {Command: cli.Admin, Name: "password-file"}, {Command: cli.Admin, Name: "stdin", Boolean: true}, {Command: cli.Admin, Name: "if-absent", Boolean: true}}
	for _, name := range initSettings {
		flags = append(flags, cli.FlagSpec{Command: cli.Admin, Name: name})
	}
	o, e := cli.ParseWithFlags(cli.Server, append([]string{"admin"}, args[2:]...), flags)
	if e != nil {
		return cli.Report(cli.Server, e, stderr)
	}
	if o.Help {
		return cli.Report(cli.Server, serverHelp(o, stdout), stderr)
	}
	path := o.Values["config"]
	if path == "" {
		path, _ = config.ConfigPath(os.LookupEnv)
	}
	// Reject irrelevant flags before consuming a claim or reading any password.
	allowed := map[string]bool{"config": true}
	switch action {
	case "init":
		for _, name := range initSettings {
			allowed[name] = true
		}
	case "claim":
		allowed["bootstrap"] = true
		allowed["output"] = true
	case "reset":
		allowed["password-file"] = true
	}
	for k := range o.Values {
		if !allowed[k] {
			return cli.Report(cli.Server, cli.ErrArguments, stderr)
		}
	}
	for k := range o.Switches {
		if !(action == "claim" && k == "tty" || action == "reset" && k == "stdin" || action == "init" && k == "if-absent") {
			return cli.Report(cli.Server, cli.ErrArguments, stderr)
		}
	}
	switch action {
	case "init":
		if path == "" {
			e = cli.ErrArguments
			break
		}
		// A deployment that re-runs init on every start (the Docker
		// quick start) keeps an existing configuration untouched.
		if _, statErr := os.Lstat(path); statErr == nil && o.Switches["if-absent"] {
			break
		}
		d := config.Defaults()
		if e = applyInitSettings(&d, o.Values); e != nil {
			break
		}
		// The gateway host key, routing-ticket signing key and host CA are
		// distinct platform infrastructure identities, never target/helper
		// session keys. They are generated here, persisted and never printed.
		for _, key := range []*string{&d.Server.GatewayHostPrivateKey, &d.Server.RoutingTicketSigningKey, &d.Infrastructure.HostCAPrivateKey} {
			if *key, e = config.NewHostCAPrivateKey(rand.Reader); e != nil {
				break
			}
		}
		if e == nil {
			_, e = config.Initialize(ctx, path, d, config.Overrides{})
		}
		d.Server.GatewayHostPrivateKey, d.Server.RoutingTicketSigningKey, d.Infrastructure.HostCAPrivateKey = "", "", ""
	case "claim":
		output, tty := o.Values["output"], o.Switches["tty"]
		if o.Values["bootstrap"] == "" || (output == "") == !tty {
			e = cli.ErrArguments
			break
		}
		// Check destination before irreversibly claiming. Delivery can still fail;
		// repeat claim is never recovery, and output contains no retry guarantee.
		if output != "" {
			e = checkOutput(output)
			if e != nil {
				break
			}
		}
		var password string
		password, e = claimAfterPreflight(ctx, o.Values["bootstrap"], func() error {
			if tty {
				return consent.WriteLocal(ctx, nil)
			}
			return nil
		})
		if e == nil {
			if tty {
				e = consent.WriteLocal(ctx, []byte(password+"\n"))
			} else {
				e = controller.WritePrivate(output, []byte(password+"\n"))
			}
		}
	case "reset":
		file := o.Values["password-file"]
		if path == "" || (file == "") == !o.Switches["stdin"] {
			e = cli.ErrArguments
			break
		}
		var raw []byte
		if file != "" {
			raw, e = controller.ReadPrivate(file, 1026)
		} else {
			// The process owns stdin. Closing it on cancellation joins the blocked read.
			stopped := make(chan struct{})
			stop := context.AfterFunc(ctx, func() { _ = os.Stdin.Close(); close(stopped) })
			raw, e = io.ReadAll(io.LimitReader(os.Stdin, 1027))
			if !stop() {
				<-stopped
			}
		}
		if e != nil || len(raw) > 1026 {
			e = cli.ErrInternal
			break
		}
		password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		clear(raw)
		var service *config.Service
		service, e = config.Open(ctx, path, config.Overrides{}, nil)
		if e == nil {
			var account *admin.Account
			account, e = admin.ForLocalReset(service)
			if e == nil {
				defer account.Close()
				_, e = account.Reset(ctx, password)
			}
		}
	}
	if e != nil && !errorsArguments(e) {
		e = cli.ErrInternal
	}
	return cli.Report(cli.Server, e, stderr)
}
func errorsArguments(e error) bool { return e == cli.ErrArguments }

func serveWithAccount(ctx context.Context, d config.Document, issuer, bootstrap, path string, explicit ...config.Overrides) error {
	// Preserve the legacy provisioning error and invite behavior when config was
	// omitted. A bootstrap endpoint is never an alias for the invitation issuer.
	if path == "" {
		path, _ = config.ConfigPath(os.LookupEnv)
	}
	if path == "" {
		return serve(ctx, d, issuer)
	}
	if _, _, e := relay.LoadInfrastructure(d); e != nil || issuer == "" {
		return errProvisioning
	}
	overrides := config.Overrides{}
	if len(explicit) > 0 {
		overrides = explicit[0]
	}
	if _, e := config.NewTransportPolicy(d); e != nil {
		return cli.ErrConfiguration
	}
	service, e := config.OpenInput(ctx, path, overrides, nil, admin.NewHasher().Hash)
	if e != nil {
		return cli.ErrConfiguration
	}
	if e = provisionHostCA(ctx, service); e != nil {
		return cli.ErrConfiguration
	}
	if bootstrap == "" {
		bootstrap = issuer + ".admin"
		if runtime.GOOS == "windows" {
			bootstrap = issuer + "-admin"
		}
	}
	if bootstrap == issuer {
		return cli.ErrArguments
	}
	account, e := admin.Open(ctx, service)
	if e != nil {
		return cli.ErrInternal
	}
	defer account.Close()
	endpoint, e := admin.StartEndpoint(ctx, bootstrap, account)
	if e != nil {
		return cli.ErrInternal
	}
	defer endpoint.Close()
	management, e := admin.NewHTTP(account, admin.HTTPOptions{})
	if e != nil {
		return cli.ErrInternal
	}
	defer management.Close()
	return serveAssembled(ctx, service.Snapshot().Values(), issuer, management, service, path)
}

// claimAfterPreflight keeps irreversible consumption behind successful local
// output validation. Delivery may still fail afterwards and needs local reset.
func claimAfterPreflight(ctx context.Context, endpoint string, prepare func() error) (string, error) {
	if e := prepare(); e != nil {
		return "", e
	}
	return admin.RequestClaim(ctx, endpoint)
}

// provisionHostCA gives a configuration created before P09 its host
// certificate signing key, so /ssh/known_hosts and host certificates work
// without a manual migration. It uses the normal atomic CAS writer, runs once
// (later starts find the key) and never prints or logs the key. The host CA is
// platform infrastructure identity, distinct from every session key.
func provisionHostCA(ctx context.Context, service *config.Service) error {
	s := service.Snapshot()
	d := s.DiskValues()
	if d.Infrastructure.HostCAPrivateKey != "" {
		return nil
	}
	key, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		return e
	}
	d.Infrastructure.HostCAPrivateKey = key
	change, e := service.Update(ctx, s.Revision(), s.Digest(), d)
	d.Infrastructure.HostCAPrivateKey = ""
	if e != nil {
		return e
	}
	if !change.Published {
		return cli.ErrConfiguration
	}
	return nil
}

// initSettings are the non-secret deployment values admin init can write into
// a new configuration, so a container deployment needs no hand-edited file.
var initSettings = []string{"public-url", "http-listen", "ssh-listen", "ssh-advertise-host", "ssh-advertise-port", "tls-mode", "trusted-proxy", "release-directory"}

// applyInitSettings writes the given init flags into d. The result must still
// pass full configuration validation before anything is written.
func applyInitSettings(d *config.Document, values map[string]string) error {
	for name, v := range values {
		switch name {
		case "public-url":
			d.Server.PublicURL = v
		case "http-listen":
			d.Server.HTTPListen = v
		case "ssh-listen":
			d.Server.SSHListen = v
		case "ssh-advertise-host":
			d.Server.SSHAdvertiseHost = v
		case "ssh-advertise-port":
			n, e := strconv.ParseUint(v, 10, 16)
			if e != nil || n == 0 {
				return cli.ErrArguments
			}
			d.Server.SSHAdvertisePort = uint16(n)
		case "tls-mode":
			d.TLS.Mode = v
		case "trusted-proxy":
			// One trusted one-hop proxy, as the platform's proxy model expects.
			d.TLS.TrustedProxyCIDRs = []string{v}
		case "release-directory":
			d.Launch.ReleaseDirectory = v
		}
	}
	if d.Validate() != nil {
		return cli.ErrConfiguration
	}
	return nil
}
