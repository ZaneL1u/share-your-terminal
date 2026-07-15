package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"io"
	"math/big"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

// bootstrapRun is the local authenticated launcher adapter. Public trust inputs
// originate in the independently pinned script; they never authorize a session.
// The child parses ordinary host argv and independently obtains fresh consent.
func bootstrapRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) < 13 || len(args) > 76 || args[12] != "--" {
		return cli.Report(cli.Client, cli.ErrArguments, stderr)
	}
	modulus, e := base64.StdEncoding.DecodeString(args[2])
	if e != nil || len(modulus) != 384 {
		return cli.Report(cli.Client, cli.ErrArguments, stderr)
	}
	mode := release.Production
	if strings.HasPrefix(args[3], "test-") || strings.HasPrefix(args[3], "synthetic-") {
		mode = release.TestCandidate
	}
	p := release.PublisherPolicy{Publisher: args[3], Mode: mode, PublicKey: &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}, ScriptSHA256: strings.Repeat("0", 64)}
	w := release.Expectation{Version: args[4], OS: args[5], Arch: args[6], Asset: args[7]}
	if w.OS != runtime.GOOS || w.Arch != runtime.GOARCH {
		return cli.Report(cli.Client, cli.ErrConfiguration, stderr)
	}
	raw, e := controller.ReadPrivate(args[0], release.MaxManifestBytes)
	if e != nil {
		return cli.Report(cli.Client, cli.ErrInternal, stderr)
	}
	sig, e := controller.ReadPrivate(args[1], 384)
	if e != nil {
		return cli.Report(cli.Client, cli.ErrInternal, stderr)
	}
	m, e := release.VerifyManifest(raw, sig, p, w)
	if e != nil {
		return cli.Report(cli.Client, cli.ErrInternal, stderr)
	}
	inherited, e := strconv.ParseUint(args[11], 10, 32)
	if e != nil || runtime.GOOS == "windows" && inherited != 0 || inherited != 0 && inherited != 9 {
		return cli.Report(cli.Client, cli.ErrArguments, stderr)
	}
	a, e := bootstrap.Acquire(ctx, args[8], args[9], raw, sig, p, w, bootstrap.CopySource(args[10], m), uintptr(inherited))
	if e != nil {
		return cli.Report(cli.Client, cli.ErrInternal, stderr)
	}
	childArgs := append([]string(nil), args[13:]...)
	if len(childArgs) > 0 && childArgs[0] == "host" {
		found := false
		for i := 1; i < len(childArgs); i++ {
			if childArgs[i] == "--cache-dir" {
				i++
				if i >= len(childArgs) || childArgs[i] != args[8] {
					a.Close()
					return cli.Report(cli.Client, cli.ErrArguments, stderr)
				}
				found = true
			} else if strings.HasPrefix(childArgs[i], "--cache-dir=") {
				if strings.TrimPrefix(childArgs[i], "--cache-dir=") != args[8] {
					a.Close()
					return cli.Report(cli.Client, cli.ErrArguments, stderr)
				}
				found = true
			}
		}
		if !found {
			childArgs = append(childArgs, "--cache-dir="+args[8])
		}
	}
	code, e := bootstrap.Run(ctx, a, m, childArgs, os.Stdin, stdout, stderr)
	if e != nil {
		return cli.Report(cli.Client, cli.ErrInternal, stderr)
	}
	if code < 0 {
		return 1
	}
	return code
}
