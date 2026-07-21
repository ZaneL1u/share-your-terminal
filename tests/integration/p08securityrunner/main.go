// Command p08securityrunner prepares a fresh protected local security handoff.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/integration/p08security"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type preparation struct {
	BrowserRuntimeContext string `json:"browser_runtime_context"`
	Schema                int    `json:"schema_version"`
	CandidateHandoff      string `json:"candidate_handoff"`
	HandoffPath           string `json:"handoff_path"`
	OwnerToken            string `json:"owner_token"`
}
type buffer struct {
	bytes.Buffer
	overflow bool
}

func (b *buffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.Len()+n > 16<<20 {
		b.overflow = true
		return n, errors.New("security output bound")
	}
	return b.Buffer.Write(p)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "security preparation failed:", e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 || os.Args[1] != "prepare" {
		return p08security.ErrInvalid
	}
	fs := flag.NewFlagSet("prepare", flag.ContinueOnError)
	path := fs.String("context", "", "protected context")
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		return p08security.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()
	raw, e := candidate.ReadPrivateEvidence(*path, 128<<10)
	if e != nil {
		return e
	}
	var cfg preparation
	if model.DecodeP08Evidence(raw, &cfg) != nil || cfg.Schema != 1 || len(cfg.OwnerToken) < 32 || filepath.Base(cfg.HandoffPath) != "current-security-handoff.json" || controller.CheckDirectory(filepath.Dir(cfg.HandoffPath)) != nil {
		return p08security.ErrInvalid
	}
	var owner struct {
		Schema  int    `json:"schema_version"`
		Token   string `json:"owner_token"`
		Purpose string `json:"purpose"`
	}
	raw, e = candidate.ReadPrivateEvidence(filepath.Join(filepath.Dir(cfg.HandoffPath), "owner-marker.json"), 128<<10)
	if e != nil || model.DecodeP08Evidence(raw, &owner) != nil || owner.Token != cfg.OwnerToken || owner.Purpose != "p08-security" {
		return p08security.ErrInvalid
	}
	browserRaw, e := candidate.ReadPrivateEvidence(cfg.BrowserRuntimeContext, 128<<10)
	if e != nil {
		return e
	}
	var browser map[string]string
	if model.DecodeP08Evidence(browserRaw, &browser) != nil || len(browser) != 3 || browser["SYT_P07_BROWSER_RESUME"] != "1" || browser["SYT_P07_BROWSER_SCREENSHOTS"] != "0" || !filepath.IsAbs(browser["SYT_P07_BROWSER_STATE_DIR"]) {
		return p08security.ErrInvalid
	}
	root, e := os.Getwd()
	if e != nil {
		return e
	}
	parent, wave := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID")
	if !filepath.IsAbs(parent) || wave == "" {
		return p08security.ErrInvalid
	}
	lockCtx, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	unlock, e := (config.OSStore{}).Lock(lockCtx, cfg.HandoffPath)
	stop()
	if e != nil {
		return e
	}
	defer unlock()
	if _, _, e := p08security.Load(ctx, cfg.HandoffPath, root, wave); e == nil {
		return nil
	}
	r, dir, mode, e := candidate.LoadSelectedHandoff(ctx, cfg.CandidateHandoff, root, wave)
	if e != nil {
		return e
	}
	if mode != "accepted-product" || r.Build.Fixture {
		return errors.New("security requires frozen actual product")
	}
	harness, e := candidate.HarnessDigest(ctx, root)
	if e != nil {
		return e
	}
	h, e := model.LoadP08Handoff(cfg.CandidateHandoff, "candidate", wave, harness, candidate.EnvironmentDigest())
	if e != nil {
		return e
	}
	owned, e := p08security.PrivateDir(filepath.Dir(cfg.HandoffPath), "security-wave-")
	if e != nil {
		return e
	}
	output, e := p08security.PrivateDir(parent, "p08-security-")
	if e != nil {
		return e
	}
	proof := p08security.Proof{BrowserRuntimeContext: cfg.BrowserRuntimeContext, BrowserRuntimeSHA: candidate.Digest(browserRaw), Schema: 1, CandidateDirectory: dir, Binding: h.Binding, Commands: []p08security.Command{}, CIPending: []model.P08CI{}, Limitations: []string{"local security evidence only; six hosted CI responsibilities deferred by user and unstarted for account budget", "test harness quarantined by Defender; default protection acceptance pending", "production signing/notarization/default OS trust, ordinary Windows account and desktop manual validation pending; no >24h proof"}}
	record, e := candidate.ReadFile(filepath.Join(dir, "candidate.json"), 2<<20)
	if e != nil {
		return e
	}
	proof.RecordSHA = candidate.Digest(record)
	evidence := map[string]string{}
	for i, argv := range p08security.Commands() {
		fmt.Fprintf(os.Stderr, "security preparation command %d/%d\n", i+1, len(p08security.Commands()))
		commandCtx, end := context.WithTimeout(ctx, 11*time.Minute)
		cmd := exec.CommandContext(commandCtx, argv[0], argv[1:]...)
		ownProcess(cmd)
		cmd.Dir = root
		cmd.Env = append(candidate.ToolEnvironment(), "CGO_ENABLED=1", "SYT_P08_SECURITY_RUNTIME=1", "SYT_P08_SECURITY_CANDIDATE="+cfg.CandidateHandoff, "SYT_P08_SECURITY_OUTPUT="+owned, "SA_VERIFY_WAVE_ID="+wave, "SA_VERIFY_OUTPUT_DIR="+output)
		for key, value := range browser {
			if key != "SYT_P07_BROWSER_RESUME" && key != "SYT_P07_BROWSER_SCREENSHOTS" && key != "SYT_P07_BROWSER_STATE_DIR" {
				end()
				return p08security.ErrInvalid
			}
			cmd.Env = append(cmd.Env, key+"="+value)
		}
		cmd.WaitDelay = 5 * time.Second
		var out, errout buffer
		cmd.Stdout = &out
		cmd.Stderr = &errout
		start := time.Now()
		err := cmd.Run()
		finish := time.Now()
		end()
		n := fmt.Sprintf("command-%02d", i)
		entry := p08security.Command{Argv: argv, Started: start.UTC().Format(time.RFC3339Nano), Finished: finish.UTC().Format(time.RFC3339Nano), Exit: -1, Stdout: n + ".stdout", Stderr: n + ".stderr", OutSHA: candidate.Digest(out.Bytes()), ErrSHA: candidate.Digest(errout.Bytes())}
		if cmd.ProcessState != nil {
			entry.Exit = cmd.ProcessState.ExitCode()
		}
		for name, b := range map[string][]byte{entry.Stdout: out.Bytes(), entry.Stderr: errout.Bytes()} {
			if e = os.WriteFile(filepath.Join(owned, name), b, 0600); e != nil {
				return e
			}
			evidence[name] = candidate.Digest(b)
		}
		proof.Commands = append(proof.Commands, entry)
		if e = p08security.Write(filepath.Join(output, n+".json"), entry); e != nil {
			return e
		}
		if err != nil || out.overflow || errout.overflow {
			return fmt.Errorf("security command %d failed; bounded private evidence %s", i, owned)
		}
	}
	after, e := candidate.HarnessDigest(ctx, root)
	if e != nil || after != harness {
		return errors.New("security source changed")
	}
	for _, job := range p08security.CIJobs() {
		proof.CIPending = append(proof.CIPending, model.P08CI{Job: job, Commit: h.Binding.Commit, Status: "pending"})
	}
	if e = p08security.Write(filepath.Join(owned, "proof.json"), proof); e != nil {
		return e
	}
	raw, e = candidate.ReadPrivateEvidence(filepath.Join(owned, "proof.json"), 16<<20)
	if e != nil {
		return e
	}
	evidence["proof.json"] = candidate.Digest(raw)
	// Runtime report is required and independently consumed, never a header-only PASS.
	runtimeRaw, e := candidate.ReadPrivateEvidence(filepath.Join(owned, "docker.json"), 16<<20)
	if e != nil {
		return e
	}
	evidence["docker.json"] = candidate.Digest(runtimeRaw)
	for i := 0; i < 2; i++ {
		for _, stream := range []string{"stdout", "stderr"} {
			name := fmt.Sprintf("docker-stdio-%d.%s", i, stream)
			b, e := candidate.ReadPrivateEvidence(filepath.Join(owned, name), 16<<20)
			if e != nil {
				return e
			}
			evidence[name] = candidate.Digest(b)
		}
	}
	for _, name := range []string{"browser.json", "browser.stdout", "browser.stderr"} {
		b, e := candidate.ReadPrivateEvidence(filepath.Join(owned, name), 16<<20)
		if e != nil {
			return e
		}
		evidence[name] = candidate.Digest(b)
	}
	h.Stage = "security"
	h.EvidenceFiles = evidence
	immutable := filepath.Join(owned, "handoff.json")
	if e = p08security.Write(immutable, h); e != nil {
		return e
	}
	if _, _, e = p08security.Load(ctx, immutable, root, wave); e != nil {
		return e
	}
	// Slot references the same immutable files through a private owned descendant.
	refs := map[string]string{}
	for name, hash := range evidence {
		refs[filepath.Base(owned)+"/"+name] = hash
	}
	h.EvidenceFiles = refs
	// Consumer locates proof by declared suffix, so slot and archived handoff share semantics.
	temp := filepath.Join(filepath.Dir(cfg.HandoffPath), "slot-"+filepath.Base(owned)+".json")
	if e = p08security.Write(temp, h); e != nil {
		return e
	}
	if e = os.Rename(temp, cfg.HandoffPath); e != nil {
		return e
	}
	if _, _, e = p08security.Load(ctx, cfg.HandoffPath, root, wave); e != nil {
		return e
	}
	fmt.Fprintln(os.Stderr, "security preparation sealed", output)
	return nil
}
