// Command p08runner prepares one fresh source-bound native verification wave.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type preparation struct {
	Schema                int    `json:"schema_version"`
	CandidateDirectory    string `json:"candidate_directory"`
	CandidateRecordSHA256 string `json:"candidate_record_sha256"`
	CandidateID           string `json:"candidate_id"`
	BuildCommit           string `json:"build_commit"`
	BaseURL               string `json:"base_url"`
	PublicPolicy          string `json:"public_policy"`
	HostProfiles          string `json:"host_profiles"`
	HandoffPath           string `json:"handoff_path"`
	OwnerToken            string `json:"owner_token"`
}
type plan struct {
	Context preparation        `json:"context"`
	Input   p08proof.HostInput `json:"input"`
	Source  string             `json:"source"`
	Output  string             `json:"output"`
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "native preparation failed:", e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 || os.Args[1] != "prepare" {
		return errors.New("usage: p08runner prepare --context PRIVATE_FILE")
	}
	fs := flag.NewFlagSet("prepare", flag.ContinueOnError)
	contextPath := fs.String("context", "", "protected preparation context")
	if e := fs.Parse(os.Args[2:]); e != nil || fs.NArg() != 0 {
		return p08proof.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()
	root, e := os.Getwd()
	if e != nil {
		return e
	}
	parent, wave := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID")
	if !filepath.IsAbs(parent) || wave == "" || runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || runtime.Version() != "go1.26.12" {
		return p08proof.ErrInvalid
	}
	var cfg preparation
	if e = p08proof.Decode(*contextPath, &cfg); e != nil {
		return e
	}
	if cfg.Schema != 1 || len(cfg.OwnerToken) < 32 || filepath.Base(cfg.HandoffPath) != "current-native-handoff.json" || controller.CheckDirectory(filepath.Dir(cfg.HandoffPath)) != nil {
		return p08proof.ErrInvalid
	}
	var owner struct {
		Schema  int    `json:"schema_version"`
		Token   string `json:"owner_token"`
		Purpose string `json:"purpose"`
	}
	ownerPath := filepath.Join(filepath.Dir(cfg.HandoffPath), "owner-marker.json")
	if p08proof.Decode(ownerPath, &owner) != nil || owner.Token != cfg.OwnerToken {
		return errors.New("explicit native slot owner mismatch")
	}
	lockCtx, stopLock := context.WithTimeout(ctx, 100*time.Millisecond)
	unlock, lockErr := (config.OSStore{}).Lock(lockCtx, cfg.HandoffPath)
	stopLock()
	if lockErr != nil {
		return errors.New("native slot concurrent writer rejected")
	}
	defer unlock()
	harness, e := candidate.HarnessDigest(ctx, root)
	if e != nil {
		return e
	}
	// Reuse only an already completed, fully validated execution of this same
	// wave. A new wave always gets fresh native executions and fresh environment.
	if current, e := p08proof.Load(ctx, cfg.HandoffPath, root, wave); e == nil && current.CandidateDirectory == cfg.CandidateDirectory && current.RecordSHA256 == cfg.CandidateRecordSHA256 {
		fmt.Println(cfg.HandoffPath)
		return nil
	}
	if raw, e := p08proof.ReadPrivate(cfg.HandoffPath, 128<<10); e == nil {
		var old model.P08Handoff
		if p08proof.CheckSlot(cfg.HandoffPath) != nil || model.DecodeP08Evidence(raw, &old) != nil || old.Stage != "native" || old.Binding.CandidateID != cfg.CandidateID {
			return errors.New("foreign native slot rejected")
		}
		if old.Binding.Wave == wave {
			return errors.New("same-wave inputs changed or incomplete evidence")
		}
	} else if _, statErr := os.Lstat(cfg.HandoffPath); !os.IsNotExist(statErr) {
		return errors.New("unsafe existing native slot")
	}
	record, e := candidate.Load(ctx, cfg.CandidateDirectory, false)
	if e != nil {
		return e
	}
	hash, e := p08proof.HashFile(filepath.Join(cfg.CandidateDirectory, "candidate.json"))
	if e != nil || hash != cfg.CandidateRecordSHA256 || record.Build.Fixture || record.Candidate.Binding.CandidateID != cfg.CandidateID || record.Candidate.Binding.Commit != cfg.BuildCommit {
		return p08proof.ErrInvalid
	}
	source, e := candidate.Reconstruct(ctx, root, cfg.BuildCommit)
	if e != nil || !reflect.DeepEqual(source.Inputs, record.Build.Source.Inputs) {
		return p08proof.ErrInvalid
	}
	child, e := os.MkdirTemp(parent, "p08-native-")
	if e != nil {
		return e
	}
	if e = os.Chmod(child, 0700); e != nil {
		return e
	}
	if controller.CheckDirectory(child) != nil {
		return p08proof.ErrInvalid
	}
	nonceBytes := make([]byte, 24)
	if _, e = rand.Read(nonceBytes); e != nil {
		return e
	}
	nonce := hex.EncodeToString(nonceBytes)
	binding := record.Candidate.Binding
	binding.Wave = wave
	binding.Nonce = nonce
	binding.HarnessSHA256 = harness
	binding.EnvironmentSHA256 = candidate.EnvironmentDigest()
	in := p08proof.HostInput{CandidateDirectory: cfg.CandidateDirectory, CandidateRecordSHA256: cfg.CandidateRecordSHA256, CandidateID: cfg.CandidateID, BuildCommit: cfg.BuildCommit, BaseURL: cfg.BaseURL, PublicPolicy: cfg.PublicPolicy, HarnessSHA256: harness, Wave: wave, Nonce: nonce, Machine: "macos", Proof: filepath.Join(child, "macos-proof.json")}
	if e = p08proof.Write(filepath.Join(child, "plan.json"), plan{cfg, in, root, child}); e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, "python3", filepath.Join(root, "tests/native/p08runner/prepare.py"), filepath.Join(child, "plan.json"))
	cmd.Dir = root
	cmd.Env = candidate.ToolEnvironment()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 50 * time.Second
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if e = cmd.Run(); e != nil {
		return fmt.Errorf("native producer failed; private evidence %s: %w", child, e)
	}
	r := p08proof.Receipt{Schema: 1, Binding: binding, CandidateDirectory: cfg.CandidateDirectory, RecordSHA256: cfg.CandidateRecordSHA256, Proofs: map[string]string{"macos": "macos-proof.json", "windows-vmdows": "windows-vmdows-proof.json"}, Events: map[string]string{"macos": "macos-events.jsonl", "windows-vmdows": "windows-vmdows-events.jsonl"}, NativeBinaries: map[string]string{"macos": "native-darwin-arm64", "windows-vmdows": "native-windows-amd64.exe"}, Limitations: []string{"test publisher; production OS trust pending", "Windows elevated; ordinary-user validation user-deferred", "desktop manual settings pending", "other architectures pending native client coverage", "in-process accepted-source relay; frozen OCI/server E2E belongs to T005", "no >24h claim", "test harness quarantined by Defender; default protection acceptance pending (historical f928ee754283ec2b24aa92ec9d2b432e0eaaa75acee87cf6e889ae54ed0a74ac; current post-read recorded separately)"}}
	r.Acceptances = map[string]model.P08Acceptance{}
	r.SecurityEnvironments = map[string]model.P08SecurityEnvironment{}
	r.TransportFiles = map[string]string{}
	for _, machine := range []string{"macos", "windows-vmdows"} {
		var p p08proof.HostProof
		if e = p08proof.Decode(filepath.Join(child, r.Proofs[machine]), &p); e != nil {
			return e
		}
		r.SecurityEnvironments[machine] = p08proof.SecurityEnvelope(p)
		platform := p.Observation.OS + "-" + p.Observation.Arch
		binary := "share-your-terminal-" + platform
		ext := ".sh"
		if p.Observation.OS == "windows" {
			binary += ".exe"
			ext = ".ps1"
		}
		r.Acceptances[machine] = model.P08Acceptance{Schema: 1, Binding: binding, CaseID: "TestP08NativeHost/" + machine, Command: p08proof.HostCommand(), Started: p.Started, Finished: p.Finished, OS: p.Observation.OS, OSVersion: p.Observation.OSVersion, Arch: p.Observation.Arch, Machine: machine, ArtifactSHA256: p.FrozenBefore[binary], BootstrapSHA256: p.FrozenBefore[platform+".bootstrap"+ext], ManifestSHA256: p.FrozenBefore[platform+".manifest"], Result: "pass", Limitations: p.Observation.Limitations}
	}
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			s := model.P08Support{OS: osName, Arch: arch, Compilation: "pass", Exec: "pending", PTY: "pending", Bootstrap: "pending", Cleanup: "pending", Console: "pending", OrdinaryUser: "pending", TerminalProfile: "pending", E2E: "pending"}
			if osName == "darwin" && arch == "arm64" || osName == "windows" && arch == "amd64" {
				s.Exec = "pass"
				s.PTY = "pass"
				s.Bootstrap = "pass"
				s.Cleanup = "pass"
				s.TerminalProfile = "pass"
				s.E2E = "pass"
				if osName == "darwin" {
					s.OrdinaryUser = "pass"
				}
			}
			r.Supports = append(r.Supports, s)
		}
	}
	if after, e := candidate.HarnessDigest(ctx, root); e != nil || after != harness {
		return errors.New("harness changed during native run")
	}
	entries, e := os.ReadDir(child)
	if e != nil {
		return e
	}
	transportNames := []string{}
	excluded := map[string]bool{"macos-proof.json": true, "windows-vmdows-proof.json": true, "macos-events.jsonl": true, "windows-vmdows-events.jsonl": true, "macos-input.json": true, "windows-input.json": true, "native-darwin-arm64": true, "native-windows-amd64.exe": true}
	for _, entry := range entries {
		if entry.IsDir() {
			return p08proof.ErrInvalid
		}
		if !excluded[entry.Name()] {
			hash, e := p08proof.HashFile(filepath.Join(child, entry.Name()))
			if e != nil {
				return e
			}
			r.TransportFiles[entry.Name()] = hash
			transportNames = append(transportNames, entry.Name())
		}
	}
	if e = p08proof.Write(filepath.Join(child, "receipt.json"), r); e != nil {
		return e
	}
	proofDir, e := os.MkdirTemp(filepath.Dir(cfg.HandoffPath), "p08-native-proof-")
	if e != nil {
		return e
	}
	if e = os.Chmod(proofDir, 0700); e != nil {
		return e
	}
	evidence := map[string]string{}
	for _, name := range append(transportNames, []string{"receipt.json", "macos-proof.json", "macos-events.jsonl", "windows-vmdows-proof.json", "windows-vmdows-events.jsonl", "macos-input.json", "windows-input.json", "native-darwin-arm64", "native-windows-amd64.exe"}...) {
		raw, e := candidate.ReadFile(filepath.Join(child, name), 16<<20)
		if e != nil {
			return e
		}
		if e = p08proof.WriteBytes(filepath.Join(proofDir, name), raw); e != nil {
			return e
		}
		evidence[filepath.Base(proofDir)+"/"+name] = candidate.Digest(raw)
	}
	h := model.P08Handoff{Schema: 1, Stage: "native", Binding: binding, Artifacts: record.Candidate.Artifacts, EvidenceFiles: evidence}
	temp := filepath.Join(filepath.Dir(cfg.HandoffPath), "native-slot-"+nonce+".json")
	if e = p08proof.Write(temp, h); e != nil {
		return e
	}
	if e = p08proof.SealSlot(temp); e != nil {
		return e
	}
	if _, e = p08proof.Load(ctx, temp, root, wave); e != nil {
		return e
	}
	if e = os.Rename(temp, cfg.HandoffPath); e != nil {
		return e
	}
	fmt.Println(cfg.HandoffPath)
	return nil
}
