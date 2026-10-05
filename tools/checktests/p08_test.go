package main

import (
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP08StageDispatch(t *testing.T) {
	for _, stage := range []string{"", "candidate", "native", "security", "long-run", "audit", "delivery", "unknown"} {
		t.Run(stage, func(t *testing.T) {
			if e := executeP08(stage, false); e == nil {
				t.Fatal("unimplemented stage accepted")
			}
		})
	}
	if e := p08Available("harness"); e == nil {
		t.Fatal("package cwd must not manufacture root implementation availability")
	}
}
func TestP08SelectedInputFailClosed(t *testing.T) {
	for _, stage := range []string{"candidate", "native", "security", "long-run", "audit", "delivery"} {
		t.Run(stage, func(t *testing.T) {
			t.Setenv("SYT_P08_LONG_RUN_ENABLE", "")
			if e := p08ExternalInput(stage); e == nil {
				t.Fatal("missing input accepted")
			}
		})
	}
}
func TestP08NoImplicitLongRun(t *testing.T) {
	t.Setenv("SYT_P08_LONG_RUN_ENABLE", "")
	if p08ExternalInput("long-run") == nil {
		t.Fatal("selected long-run without enablement")
	}
	t.Setenv("SYT_P08_LONG_RUN_ENABLE", "1")
	t.Setenv("SYT_P08_HANDOFF_LONG_RUN", filepath.Join(t.TempDir(), "missing.json"))
	if p08ExternalInput("long-run") == nil {
		t.Fatal("selected long-run without actual handoff")
	}
}

func TestP08RootAvailabilityDoesNotActivateFutureStages(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	// These declarations test AST availability only. They are never run or
	// submitted as acceptance evidence; real case completion has its own gate.
	install := func(stage string) {
		t.Helper()
		for pkg, names := range checkresult.P08Inventory(stage) {
			dir := strings.TrimPrefix(pkg, "github.com/ZaneL1u/share-your-terminal/")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			body := "package fixture\n"
			for _, name := range names {
				if !strings.Contains(name, "/") {
					body += "func " + name + "() {}\n"
				}
			}
			if err := os.WriteFile(filepath.Join(dir, stage+"_test.go"), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, stage := range p08Stages {
		if err := p08Available(stage); err == nil {
			t.Fatal("absent roots accepted", stage)
		}
	}
	install("harness")
	if err := p08Available("harness"); err != nil {
		t.Fatal("implemented roots missing", err)
	}
	for _, stage := range p08Stages[1:] {
		if err := p08Available(stage); err == nil {
			t.Fatal("partial implementation manufactured", stage)
		}
	}
	if err := executeP08("", false); err == nil {
		t.Fatal("partial stage activated full P08")
	}
	for _, stage := range p08Stages[1:] {
		install(stage)
		if err := p08Available(stage); err != nil {
			t.Fatal("implemented roots missing", stage, err)
		}
		t.Setenv("SYT_P08_HANDOFF_"+strings.ToUpper(strings.ReplaceAll(stage, "-", "_")), "")
		t.Setenv("SYT_P08_LONG_RUN_ENABLE", "1")
		if err := p08ExternalInput(stage); err == nil {
			t.Fatal("available roots bypassed missing explicit handoff", stage)
		}
		if err := executeP08(stage, false); err == nil {
			t.Fatal("selected acceptance bypassed missing handoff", stage)
		}
	}
	if err := executeP08("", false); err == nil {
		t.Fatal("all root declarations bypassed missing acceptance handoff")
	}
}

func TestP08ChildEnvironmentRejectsAmbientProductInputs(t *testing.T) {
	for _, key := range []string{"SYT_CONFIG", "SYT_ADMIN_PASSWORD_FILE", "SYT_PUBLIC_URL", "SYT_P07_BROWSER_STATE_DIR", "SYT_P07_NATIVE_ACCEPTANCE", "SYT_P08_BROWSER_CONTEXT", "SYT_P08_BROWSER_ACCEPTANCE", "SYT_P08_SELECTED_STAGE", "SYT_P08_HANDOFF_NATIVE", "SYT_P08_LONG_RUN_ENABLE", "NODE_OPTIONS", "NPM_TOKEN", "SA_VERIFY_OUTPUT_DIR", "SA_VERIFY_WAVE_ID"} {
		t.Setenv(key, "caller-secret-or-override")
	}
	t.Setenv("SYT_P08_HANDOFF_CANDIDATE", "/protected/explicit.json")
	t.Setenv("SYT_TEST_CERTUTIL", "/approved/certutil")
	t.Setenv("HTTPS_PROXY", "http://proxy.example")
	env := p08ChildEnv("candidate", "/current/output", "current-wave")
	got := map[string]string{}
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		got[key] = value
		if value == "caller-secret-or-override" {
			t.Fatal("ambient product or acceptance override leaked", key)
		}
	}
	for key, value := range map[string]string{"SA_VERIFY_OUTPUT_DIR": "/current/output", "SA_VERIFY_WAVE_ID": "current-wave", "SYT_P08_SELECTED_STAGE": "candidate", "SYT_P08_HANDOFF_CANDIDATE": "/protected/explicit.json", "SYT_TEST_CERTUTIL": "/approved/certutil", "HTTPS_PROXY": "http://proxy.example"} {
		if got[key] != value {
			t.Fatal("controlled runtime input missing", key)
		}
	}
	for _, entry := range p08ChildEnv("harness", "/current/output", "current-wave") {
		if strings.HasPrefix(entry, "SYT_P08_HANDOFF_") || strings.HasPrefix(entry, "SYT_P08_LONG_RUN_ENABLE=") {
			t.Fatal("harness activated a future stage")
		}
	}
	inventory := checkresult.P08Inventory("long-run")[checkresult.NativePackage]
	if len(inventory) != 5 || inventory[0] != "TestP08LongSessionEvidence" {
		t.Fatal("long-run must revalidate sealed actual observation with closed children")
	}
	for _, name := range inventory {
		if name == "TestP08LongSession" || strings.HasPrefix(name, "TestP08LongSession/") {
			t.Fatal("repeat SDK wave would rerun raw >24h producer")
		}
	}
}

func TestP08DiagnosticBound(t *testing.T) {
	b := &p08Diagnostics{}
	raw := make([]byte, 128<<10)
	n, e := b.Write(raw)
	if n != len(raw) || e != nil || len(b.data) != 64<<10 || !b.overflow {
		t.Fatal("diagnostics not bounded/nonblocking")
	}
	n, e = b.Write(raw)
	if n != len(raw) || e != nil || len(b.data) != 64<<10 {
		t.Fatal("overflow stopped draining")
	}
}
