package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	candidate "github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func runCandidate(args []string) error {
	if len(args) == 0 {
		return errors.New("candidate subcommand required: inspect-source, prepare, freeze, verify, prepare-handoff, sign-windows, sign-macos, query-notary, verify-macos")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	fs := flag.NewFlagSet("candidate "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var execute func() error
	switch args[0] {
	case "inspect-source":
		source := fs.String("source", "", "exact clean accepted checkout")
		commit := fs.String("commit", "", "exact accepted commit")
		execute = func() error {
			s, e := candidate.Snapshot(ctx, *source, *commit)
			if e != nil {
				return e
			}
			h, e := candidate.HarnessDigest(ctx, *source)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "source": s, "harness_sha256": h, "environment_sha256": candidate.EnvironmentDigest()})
		}
	case "prepare":
		source := fs.String("source", "", "exact clean accepted checkout")
		commit := fs.String("commit", "", "exact accepted commit")
		version := fs.String("version", "", "immutable numeric version")
		output := fs.String("output", "", "new absolute candidate directory")
		docs := fs.String("documentation", "", "explicit built static documentation directory")
		ca := fs.String("ca-roots", "", "explicit public CA PEM bundle")
		fixture := fs.Bool("isolated-fixture", false, "synthetic repository only; never product")
		wave := fs.String("wave", "", "coordinator wave")
		harness := fs.String("harness-sha256", "", "exact tested harness digest")
		environment := fs.String("environment-sha256", "", "exact verifier environment digest")
		execute = func() error {
			r, e := candidate.Prepare(ctx, candidate.BuildConfig{SourceDir: *source, Commit: *commit, Version: *version, Output: *output, DocumentationDir: *docs, CARoots: *ca, Fixture: *fixture, Wave: *wave, Harness: *harness, Environment: *environment})
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(r)
		}
	case "freeze":
		dir := fs.String("directory", "", "prepared absolute candidate directory")
		policy := fs.String("policy", "", "public publisher policy")
		keyPath := fs.String("private-key", "", "protected PKCS8 publisher key")
		closed := fs.Bool("closed-test-candidate", false, "explicit isolated private test publisher")
		wave := fs.String("wave", "", "coordinator wave")
		harness := fs.String("harness-sha256", "", "exact harness digest")
		environment := fs.String("environment-sha256", "", "exact verifier environment digest")
		base := fs.String("base-url", "", "HTTPS distribution origin/path")
		imports := fs.String("signing-import", "", "protected structured native signed-file/proof imports")
		execute = func() error {
			p, e := loadPolicy(*policy, *closed)
			if e != nil {
				return e
			}
			raw, e := controller.ReadPrivate(*keyPath, 16384)
			if e != nil {
				return errors.New("protected publisher key required")
			}
			block, rest := pem.Decode(raw)
			if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
				return errors.New("publisher key rejected")
			}
			parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
			if e != nil {
				return errors.New("publisher key rejected")
			}
			key, ok := parsed.(*rsa.PrivateKey)
			if !ok {
				return errors.New("publisher key rejected")
			}
			cfg := candidate.FreezeConfig{Directory: *dir, Policy: p, PrivateKey: key, Wave: *wave, Harness: *harness, Environment: *environment, BaseURL: *base}
			if *imports != "" {
				raw, e := privateEvidence(*imports, 128<<10)
				if e != nil {
					return e
				}
				if model.DecodeP08Evidence(raw, &cfg.Signing) != nil {
					return errors.New("native signing import rejected")
				}
			}
			r, e := candidate.Freeze(ctx, cfg)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(r)
		}
	case "verify":
		dir := fs.String("directory", "", "frozen absolute candidate directory")
		production := fs.Bool("production", false, "require real production identity and OS signing proofs")
		expectedCommit := fs.String("commit", "", "independently expected accepted build commit (required for production)")
		execute = func() error {
			r, e := candidate.Load(ctx, *dir, *production)
			if *production && *expectedCommit == "" {
				return errors.New("production verification requires independently expected commit")
			}
			if *expectedCommit != "" && r.Build.Source.Commit != *expectedCommit {
				return errors.New("candidate source commit differs from trusted selection")
			}
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "candidate_id": r.Candidate.Binding.CandidateID, "isolated_fixture": r.Build.Fixture, "production": *production, "verified": true, "limitations": r.Limitations})
		}
	case "prepare-handoff":
		contextPath := fs.String("context", "", "protected coordinator-owned context JSON")
		execute = func() error {
			cwd, e := os.Getwd()
			if e != nil {
				return e
			}
			path, e := candidate.PrepareHandoff(ctx, *contextPath, cwd, os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID"))
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "handoff_path": path, "stage": "candidate"})
		}
	case "sign-windows", "sign-macos", "query-notary", "verify-macos":
		policy := fs.String("signing-policy", "", "protected public OS signing policy")
		file := fs.String("binary", "", "prepared binary")
		signedFile := fs.String("signed-binary", "", "new signed copy in protected staging directory")
		bindingPath := fs.String("build-record", "", "explicit build-record.json")
		id := fs.String("artifact-id", "", "exact platform-arch ID")
		output := fs.String("output", "", "new proof/query output")
		zipPath := fs.String("notary-container", "", "new ZIP submission path")
		ledger := fs.String("request-ledger", "", "new durable request ledger")
		notaryID := fs.String("notary-id", "", "existing provider request ID to query")
		proofPath := fs.String("proof", "", "existing signing proof")
		queryPath := fs.String("notary-result", "", "existing query result")
		execute = func() error {
			raw, e := privateEvidence(*policy, 128<<10)
			if e != nil {
				return e
			}
			var pol candidate.SigningPolicy
			if model.DecodeP08Evidence(raw, &pol) != nil {
				return errors.New("OS signing policy rejected")
			}
			signer := candidate.NativeSigner{Policy: pol}
			var result any
			if args[0] == "query-notary" {
				raw, e = signer.QueryNotary(ctx, *notaryID)
				if e != nil {
					return e
				}
				return writeNew(*output, raw)
			}
			raw, e = privateEvidence(*bindingPath, 2<<20)
			if e != nil {
				return e
			}
			var build candidate.BuildRecord
			if candidate.DecodeBuildRecord(raw, &build) != nil {
				return errors.New("build record rejected")
			}
			if args[0] == "sign-windows" || args[0] == "sign-macos" {
				if !filepath.IsAbs(*file) || !filepath.IsAbs(*signedFile) || controller.CheckDirectory(filepath.Dir(*file)) != nil || controller.CheckDirectory(filepath.Dir(*signedFile)) != nil {
					return errors.New("owned absolute staging paths required")
				}
				measured, ok := build.BinaryFiles[filepath.Base(*file)]
				if !ok || filepath.Dir(*file) != filepath.Dir(*bindingPath) {
					return errors.New("prepared binary identity required")
				}
				bytes, e := candidate.ReadFile(*file, 1<<30)
				if e != nil || candidate.Digest(bytes) != measured.SHA256 || int64(len(bytes)) != measured.Bytes {
					return errors.New("prepared binary changed")
				}
				if _, e = candidate.Reconstruct(ctx, build.SourceDir, build.Source.Commit); e != nil {
					return e
				}
				if e = writeNew(*signedFile, bytes); e != nil {
					return e
				}
				*file = *signedFile
			}
			switch args[0] {
			case "sign-windows":
				result, e = signer.SignWindows(ctx, *file, build.Binding, *id)
			case "sign-macos":
				result, e = signer.SignMac(ctx, *file, *zipPath, *ledger, build.Binding, *id)
			case "verify-macos":
				var p candidate.SigningProof
				raw, e = privateEvidence(*proofPath, 16<<20)
				if e != nil {
					return e
				}
				if candidate.DecodeSigningProof(raw, &p) != nil {
					return errors.New("signing proof rejected")
				}
				raw, e = privateEvidence(*queryPath, 1<<20)
				if e != nil {
					return e
				}
				result, e = signer.VerifyMac(ctx, *file, p, raw)
			}
			if e != nil {
				return e
			}
			raw, e = json.MarshalIndent(result, "", "  ")
			if e != nil {
				return e
			}
			return writeNew(*output, raw)
		}
	default:
		return fmt.Errorf("unknown candidate subcommand")
	}
	if e := fs.Parse(args[1:]); e != nil || fs.NArg() != 0 {
		return errors.New("invalid structured candidate arguments")
	}
	return execute()
}
func privateEvidence(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("explicit absolute protected input required")
	}
	f, e := controller.OpenPrivateInput(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("evidence input exceeds bound")
	}
	return b, nil
}
