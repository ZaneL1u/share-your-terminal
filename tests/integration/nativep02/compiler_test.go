package main

import (
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"sort"
	"strings"
	"testing"
)

func TestRaceCompilerEnvironment(t *testing.T) {
	t.Setenv("CC", "ambient-cc")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOFLAGS", "-overlay=untrusted")
	env, err := raceEnvironmentFromJSON([]byte(`{"CC":"configured-cc","CXX":"configured-cxx"}`), "synthetic-bin")
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, item := range env {
		key, value, _ := strings.Cut(item, "=")
		values[strings.ToUpper(key)] = value
	}
	for key, want := range map[string]string{"CC": "configured-cc", "CXX": "configured-cxx", "CGO_ENABLED": "1", "GOENV": "off", "GOWORK": "off", "GOFLAGS": "-mod=readonly -buildvcs=false"} {
		if values[key] != want {
			t.Fatalf("unexpected %s", key)
		}
	}
	for _, raw := range []string{`{}`, `{"CC":"cc"}`, `{"CC":"cc","CXX":"cxx","GOFLAGS":"bad"}`, `{"CC":"cc","CXX":"cxx"}{}`, `{"CC":"cc\n","CXX":"cxx"}`} {
		if _, err := raceEnvironmentFromJSON([]byte(raw), "synthetic-bin"); err == nil {
			t.Fatal("invalid compiler configuration accepted")
		}
	}
}

func TestNativeFailureDiagnosticContainsOnlyStableCase(t *testing.T) {
	raw := []byte("--- FAIL: TestP03ExactExec (0.01s)\n    fixture_test.go:12: synthetic-secret-content\n")
	if got := safeFailure(raw); got != "failed case: TestP03ExactExec" {
		t.Fatal("stable non-P02 failure case missing")
	}
	if got := safeFailure([]byte("synthetic-secret-content")); strings.Contains(got, "synthetic-secret-content") {
		t.Fatal("raw output disclosed")
	}
	if got := safeFailure([]byte("P02 contract gate failed: unsuccessful test action: TestP02OpenSSHBoundary/openssh-success (fail)")); got != "failed case: TestP02OpenSSHBoundary/openssh-success" {
		t.Fatal("canonical failure case missing")
	}
	if got := safeFailure([]byte("--- FAIL: TestP02InvitationEpoch (0.01s)\n--- FAIL: TestP02RecoveryPossession (0.01s)\n")); got != "failed case: TestP02InvitationEpoch, TestP02RecoveryPossession" {
		t.Fatal("later failed case lost")
	}
}

func TestNativeCleanupDiagnosticVocabulary(t *testing.T) {
	raw := []byte("--- FAIL: TestP02OpenSSHBoundary (0.1s)\n P02_MANAGED_CANCEL stage=join code=1\n P02_OPENSSH stage=capture-read\n synthetic-secret-content")
	got := safeFailure(raw)
	if !strings.Contains(got, "P02_MANAGED_CANCEL stage=join code=1") || !strings.Contains(got, "P02_OPENSSH stage=capture-read") || strings.Contains(got, "synthetic-secret-content") {
		t.Fatal("closed cleanup diagnostic lost or disclosed content")
	}
	raw = []byte("--- FAIL: TestP02OpenSSHBoundary (0.1s)\n P02_MANAGED_CANCEL stage=synthetic-secret-content code=1\n P02_OPENSSH stage=synthetic-secret-content")
	if got = safeFailure(raw); got != "failed case: TestP02OpenSSHBoundary" {
		t.Fatal("unknown diagnostic disclosed")
	}
}

// The exact complete fixture is used against both old and repaired collectors.
func TestOrdinaryGoFailureRetainsPackageCasesAndDiagnostics(t *testing.T) {
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/integration"
	raw := []byte("--- FAIL: TestP02OpenSSHBoundary (0.10s)\n    fixture_test.go:12: P02_MANAGED_CANCEL stage=join code=1\n    fixture_test.go:13: P02_OPENSSH stage=capture-read\n--- FAIL: TestP02RelayFlowControl (0.01s)\n    fixture_test.go:14: synthetic-secret /private/path command=value\nFAIL\t" + pkg + "\t0.123s\nFAIL\n")
	got := safeFailure(raw)
	for _, want := range []string{"category=package-failure; packages=" + pkg, "failed case: TestP02OpenSSHBoundary, TestP02RelayFlowControl", "P02_MANAGED_CANCEL stage=join code=1", "P02_OPENSSH stage=capture-read"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing closed observation %q", want)
		}
	}
	for _, secret := range []string{"synthetic-secret", "/private/path", "command=value", "fixture_test.go", "0.123s"} {
		if strings.Contains(got, secret) {
			t.Fatal("free text disclosed")
		}
	}
}

func TestOrdinaryGoFailureRejectsUnknownAndMalformedIdentity(t *testing.T) {
	const known = "TestP02OpenSSHBoundary"
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/integration"
	for _, line := range []string{
		"--- FAIL: TestSyntheticSecret (0.01s)",
		"--- FAIL: " + known + "/synthetic-secret (0.01s)",
		"prefix --- FAIL: " + known + " (0.01s)",
		"--- FAIL: " + known + " synthetic-secret",
		"--- FAIL: " + known + " (0.01s) synthetic-secret",
		"--- FAIL: " + known + strings.Repeat("x", 600) + " (0.01s)",
		"--- FAIL:",
	} {
		got := safeFailure([]byte(line + "\nFAIL\t" + pkg + "\t0.1s\n"))
		if strings.Contains(got, "failed case:") || strings.Contains(got, "synthetic-secret") {
			t.Fatal("malformed or dynamic identity retained")
		}
	}
	input := strings.Repeat("--- FAIL: "+known+" (0.01s)\n", 40) + "FAIL\t" + pkg + "\t0.1s\n"
	got := safeFailure([]byte(input))
	if strings.Count(got, known) != 1 || len(got) > 2048 {
		t.Fatal("duplicate or bound failure")
	}
	if got := safeFailure([]byte(strings.Repeat("x", outputLimit) + input)); strings.Contains(got, "failed case:") || strings.Contains(got, "packages=") {
		t.Fatal("oversized framing retained")
	}
	if got := safeFailure([]byte("native command start failed synthetic-secret")); got != "native gate diagnostic: native command start failed" {
		t.Fatal("command-start classification")
	}
}

func TestOrdinaryGoFailureIdentityCountBound(t *testing.T) {
	var names []string
	for _, phase := range []string{"P01", "P02", "P03", "P04"} {
		for _, tests := range checkresult.Registry(phase) {
			names = append(names, tests...)
		}
	}
	sort.Strings(names)
	if len(names) < 20 {
		t.Fatal("insufficient authored fixture identities")
	}
	var raw strings.Builder
	for _, name := range names[:20] {
		raw.WriteString("--- FAIL: " + name + " (0.01s)\n")
	}
	got := safeFailure([]byte(raw.String()))
	for index, name := range names[:20] {
		if strings.Contains(got, name) != (index < 16) {
			t.Fatal("failed identity count bound")
		}
	}
	if len(got) > 4096 {
		t.Fatal("failed identity length bound")
	}
}

// Keep the existing closed diagnostic selectors available to the same bounded
// fixture consumer; a registry root does not authorize arbitrary subcase names.
func TestNativeFailureClosedSelectorCompatibility(t *testing.T) {
	for _, selector := range []string{targetStopSelector, connectionDropSelector} {
		t.Run(selector, func(t *testing.T) {
			cases := selectedDiagnosticCases(selector)
			if len(cases) != 1 {
				t.Fatal("missing authoritative selector")
			}
			name := cases[0]
			marker, body := targetStopMarker, targetStopBody
			if selector == connectionDropSelector {
				marker = strings.Replace(marker, "stage=stop-join", "stage=exit", 1)
				body = strings.Replace(body, "stage=stop-join", "stage=exit", 1)
			}
			raw := "unsuccessful test action: " + name + " (fail)\n"
			for _, record := range []string{marker, body, targetStopTeardown} {
				raw += "FIXTURE_BOUND package=" + checkresult.IntegrationPackage + " case=" + name + " " + record + "\n"
			}
			raw += "FAIL\t" + checkresult.IntegrationPackage + "\t0.123s\n"
			got := safeFailure([]byte(raw))
			for _, want := range []string{"category=package-failure", "packages=" + checkresult.IntegrationPackage, "failed case: " + name, marker, body, targetStopTeardown} {
				if !strings.Contains(got, want) {
					t.Errorf("closed selector observation missing %q", want)
				}
			}
			for _, invalid := range []string{
				strings.ReplaceAll(raw, name, name+"/synthetic-secret"),
				strings.ReplaceAll(raw, "case="+name, "case="+name+"/synthetic-secret"),
				strings.ReplaceAll(raw, "package="+checkresult.IntegrationPackage, "package=wrong/package"),
			} {
				got := safeFailure([]byte(invalid))
				if strings.Contains(got, "P03_FIXTURE") || strings.Contains(got, "P03_STOP") || strings.Contains(got, "synthetic-secret") {
					t.Fatal("unbound or dynamic selector retained")
				}
			}
		})
	}
}
