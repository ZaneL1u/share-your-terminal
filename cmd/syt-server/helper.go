package main

import (
	"errors"
	"flag"
	"io"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

const helperUsage = "Usage: share-your-terminal-server helper known-hosts [--config FILE]\n\n" +
	"Print the two known_hosts lines a helper adds once to ~/.ssh/known_hosts:\n" +
	"  @cert-authority " + relay.KnownHostsPattern + " <host CA public key>   trusts every session's host certificate\n" +
	"  <gateway> <gateway host public key>         host when ssh_advertise_port is 22, else [host]:port\n" +
	"Only platform public keys are printed: no session ID, target key or private key.\n" +
	"The same lines are served publicly at GET " + relay.KnownHostsPath + ".\n"

const hostCAMissing = "share-your-terminal-server: PROVISIONING_REQUIRED: infrastructure.host_ca_private_key is not configured\n"

// localHelper serves helper setup subcommands from the local configuration.
// It reads only public halves of the infrastructure keys and changes nothing.
func localHelper(args []string, lookup config.LookupEnv, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		return writeUsage(helperUsage, stdout, stderr)
	}
	if len(args) == 0 || args[0] != "known-hosts" {
		return cli.Report(cli.Server, cli.ErrArguments, stderr)
	}
	flags := flag.NewFlagSet("known-hosts", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected local config")
	help := flags.Bool("help", false, "")
	flags.BoolVar(help, "h", false, "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return cli.Report(cli.Server, cli.ErrArguments, stderr)
	}
	if *help {
		if flags.NFlag() != 1 {
			return cli.Report(cli.Server, cli.ErrArguments, stderr)
		}
		return writeUsage(helperUsage, stdout, stderr)
	}
	values := map[string]string{}
	if *path != "" {
		values["config"] = *path
	}
	snapshot, e := config.Command(true, values, nil, lookup)
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	lines, e := relay.KnownHosts(snapshot.Values())
	if errors.Is(e, relay.ErrHostCA) {
		if n, e := io.WriteString(stderr, hostCAMissing); e != nil || n != len(hostCAMissing) {
			return 1
		}
		return 1
	}
	if e != nil {
		return cli.Report(cli.Server, cli.ErrConfiguration, stderr)
	}
	if n, e := stdout.Write(lines); e != nil || n != len(lines) {
		return cli.Report(cli.Server, cli.ErrInternal, stderr)
	}
	return 0
}

func writeUsage(text string, stdout, stderr io.Writer) int {
	if n, e := io.WriteString(stdout, text); e != nil || n != len(text) {
		return cli.Report(cli.Server, cli.ErrInternal, stderr)
	}
	return 0
}
