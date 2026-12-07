package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	candidate "github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
)

func TestCandidateCLIExplicitArguments(t *testing.T) {
	for _, args := range [][]string{{"candidate"}, {"candidate", "unknown"}, {"candidate", "prepare"}, {"candidate", "freeze"}, {"candidate", "verify"}, {"candidate", "verify", "--directory", "missing", "--production"}, {"candidate", "prepare-handoff"}} {
		if run(args) == nil {
			t.Fatal("invalid or absent explicit candidate input accepted", args)
		}
	}
}
func TestCandidateCLIPrepareHandoff(t *testing.T) {
	// The CLI cwd contract is the checkout root, exactly as the SDK invokes it.
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	old, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chdir(root); e != nil {
		t.Fatal(e)
	}
	defer os.Chdir(old)
	parent := filepath.Join(t.TempDir(), "private")
	if e = controller.PrivateDirectory(parent); e != nil {
		t.Fatal(e)
	}
	if e = controller.CheckDirectory(parent); e != nil {
		t.Fatal(e)
	}
	contextPath := filepath.Join(parent, "context.json")
	slot := filepath.Join(parent, "current-handoff.json")
	cfg := candidate.PreparationContext{Schema: 1, Mode: "isolated-fixture", CandidateDirectory: "", ExpectedBuildCommit: "", HandoffPath: slot, OwnerToken: "explicit-test-owner-token-at-least-32-bytes", ExpectedPriorSlotSHA256: "absent"}
	raw, _ := json.Marshal(cfg)
	// WritePrivate sets the current user as owner; an elevated Windows token
	// would otherwise make the Administrators group the owner.
	if e = controller.WritePrivate(contextPath, raw); e != nil {
		t.Fatal(e)
	}
	t.Setenv("SA_VERIFY_OUTPUT_DIR", parent)
	t.Setenv("SA_VERIFY_WAVE_ID", "cli-fixture-unit")
	args := []string{"candidate", "prepare-handoff", "--context", contextPath}
	if e = run(args); e != nil {
		t.Fatal(e)
	}
	r, dir, mode, e := candidate.LoadSelectedHandoff(context.Background(), slot, root, "cli-fixture-unit")
	if e != nil || mode != "isolated-fixture" || !r.Build.Fixture {
		t.Fatal("CLI did not produce explicit isolated fixture", e)
	}
	if e = run([]string{"candidate", "verify", "--directory", dir}); e != nil {
		t.Fatal(e)
	}
	if e = run([]string{"candidate", "verify", "--directory", dir, "--production"}); e == nil {
		t.Fatal("CLI fixture promoted to production")
	}
	before, e := os.ReadFile(slot)
	if e != nil {
		t.Fatal(e)
	}
	if e = run(args); e != nil {
		t.Fatal("same-wave preparation not idempotent", e)
	}
	after, _ := os.ReadFile(slot)
	if string(before) != string(after) {
		t.Fatal("idempotent hook mutated existing same-wave handoff")
	}
	// Relabeling the isolated fixture as a final accepted product fails even
	// though its own synthetic repository is clean and its bytes are valid.
	cfg.Mode = "accepted-product"
	cfg.CandidateDirectory = dir
	cfg.ExpectedBuildCommit = r.Build.Source.Commit
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(contextPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = run(args); e == nil {
		t.Fatal("fixture accepted as final product")
	}
	cfg.Mode = "isolated-fixture"
	cfg.CandidateDirectory = ""
	cfg.ExpectedBuildCommit = ""
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(contextPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// The protected owner/hash state refuses a foreign slot even if its mode is
	// syntactically private. It never replaces the foreign bytes as a fallback.
	if e = os.WriteFile(slot, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = run(args); e == nil {
		t.Fatal("foreign handoff slot accepted")
	}
}
