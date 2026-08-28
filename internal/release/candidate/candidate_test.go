package candidate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompiledFixture(t *testing.T) {
	parent := t.TempDir()
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	dir, e := CreateFixture(context.Background(), root, parent, "fixture-unit", strings.Repeat("a", 64), EnvironmentDigest())
	if e != nil {
		t.Fatal(e)
	}
	r, e := Load(context.Background(), dir, false)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Candidate.Artifacts) != 6 || len(r.Candidate.Images) != 2 {
		t.Fatal("matrix incomplete")
	}
	if _, e = Load(context.Background(), dir, true); e == nil {
		t.Fatal("fixture became production")
	}
	report := filepath.Join(r.Build.SourceDir, "docs/testing/fixture-report.md")
	if e = os.WriteFile(report, []byte("new evidence; original shipped archive is unchanged\n"), 0600); e != nil {
		t.Fatal(e)
	}
	later, e := Load(context.Background(), dir, false)
	if e != nil {
		t.Fatal("evidence-only report invalidated unchanged original candidate", e)
	}
	if later.Candidate.Binding.Commit != r.Candidate.Binding.Commit || later.Candidate.DocumentationSHA256 != r.Candidate.DocumentationSHA256 || later.Candidate.Binding.CandidateID != r.Candidate.Binding.CandidateID {
		t.Fatal("evidence update relabeled original build")
	}
	guide := filepath.Join(r.Build.SourceDir, "docs/guide.md")
	original, e := os.ReadFile(guide)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(guide, []byte("changed user guide\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(context.Background(), dir, false); e == nil {
		t.Fatal("shipped user guide drift accepted")
	}
	if e = os.WriteFile(guide, original, 0600); e != nil {
		t.Fatal(e)
	}
	newCode := filepath.Join(r.Build.SourceDir, "cmd/syt/new.go")
	if e = os.WriteFile(newCode, []byte("package main\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(context.Background(), dir, false); e == nil {
		t.Fatal("new untracked product source accepted")
	}
	if e = os.Remove(newCode); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(context.Background(), dir, false); e != nil {
		t.Fatal("restored product source should remain same original candidate", e)
	}

}
