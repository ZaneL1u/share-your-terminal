package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

const launchUsage = "Usage: share-your-terminal-server launch --config FILE --output FILE --publisher ID --publisher-key FILE --publisher-mode production|closed-test-candidate --script FILE --script-sha256 HEX --version VERSION --os OS --arch ARCH --asset NAME --script-url URL --release-url URL --relay ORIGIN [--invitation-file FILE]\n\nWrite a target-local one-line launcher to a new private file. Run it on the target machine; nothing is served over HTTP. This is the stricter option: the launcher pins the reviewed bootstrap script digest, so the publisher key and script digest must come from an independent trusted channel. The platform's own GET /win and GET /mac scripts are simpler but trust the platform that serves them.\n"

// localLaunch is deliberate target-local release tooling, never an HTTP route.
// It emits only to an explicitly named private local file. The independently
// trusted publisher, exact release and reviewed script digest have no defaults.
// The user deliberately executes the file on the target; no running grant is read.
func localLaunch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("launch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected local config")
	keyPath := flags.String("publisher-key", "", "independent protected public key file")
	publisher := flags.String("publisher", "", "independent publisher identity")
	mode := flags.String("publisher-mode", "", "production or closed-test-candidate")
	scriptPath := flags.String("script", "", "reviewed local bootstrap template")
	digest := flags.String("script-sha256", "", "independently reviewed rendered script digest")
	version := flags.String("version", "", "exact release version")
	targetOS := flags.String("os", "", "target OS")
	arch := flags.String("arch", "", "target architecture")
	asset := flags.String("asset", "", "exact asset name")
	source := flags.String("script-url", "", "immutable script HTTPS location")
	base := flags.String("release-url", "", "immutable release HTTPS location")
	relayURL := flags.String("relay", "", "independently verified relay HTTPS origin")
	invitation := flags.String("invitation-file", "", "optional protected target-local invitation file")
	output := flags.String("output", "", "new private local launcher file")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" || *output == "" || ctx.Err() != nil {
		return cli.Report(cli.Server, cli.ErrArguments, stderr)
	}
	snapshot, e := config.Command(true, map[string]string{"config": *path}, nil, func(string) (string, bool) { return "", false })
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	template, e := controller.ReadPrivate(*scriptPath, release.MaxManifestBytes)
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	keyPEM, e := controller.ReadPrivate(*keyPath, release.MaxManifestBytes)
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || len(rest) != 0 || block.Type != "PUBLIC KEY" {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	public, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	key, ok := public.(*rsa.PublicKey)
	if !ok {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	policy := release.PublisherPolicy{Publisher: *publisher, Mode: release.PublisherMode(*mode), PublicKey: key, ScriptSHA256: *digest}
	options, e := release.NewFutureLaunch(snapshot.Values().Launch)
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	options, e = options.WithTarget(release.TargetLocalOptions{Relay: *relayURL, InvitationFile: *invitation})
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	line, e := options.Launcher(template, *source, *base, "auto", snapshot.Values().TargetDownload.Mode, policy, release.Expectation{Version: *version, OS: *targetOS, Arch: *arch, Asset: *asset})
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	warning := options.Warning()
	// Warning is part of the local artifact and cannot be omitted at generation.
	prefix := "# Target-local launcher. Review and deliberately execute on the target.\n"
	if warning != "" {
		prefix += "# " + warning + "\n"
	}
	if ctx.Err() != nil || controller.WritePrivate(*output, []byte(prefix+line+"\n")) != nil {
		return cli.Report(cli.Server, cli.ErrInternal, stderr)
	}
	return 0
}
