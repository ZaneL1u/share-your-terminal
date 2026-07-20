package result

import (
	"errors"
	"io"
	"reflect"
	"sort"
)

// P08Inventory is a closed acceptance contract. Later task owners implement these
// exact roots and children in their declared paths. Declaration is not execution.
func P08Inventory(stage string) map[string][]string {
	switch stage {
	case "harness":
		return map[string][]string{"github.com/ZaneL1u/share-your-terminal/tools/checktests/result": {"TestP08EvidenceContracts", "TestP08EvidenceContracts/closed-json", "TestP08EvidenceContracts/source-binding", "TestP08EvidenceContracts/actual-duration", "TestP08EvidenceContracts/missing-handoff"}, IntegrationPackage: {"TestP08FullProduct", "TestP08FullProduct/identity-auth", "TestP08FullProduct/exact-streams-activity", "TestP08FullProduct/sftp", "TestP08FullProduct/reverse-denied", "TestP08FullProduct/transport-no-replay", "TestP08FullProduct/lifecycle"}, AdminE2EPackage: append([]string{"TestP08PortableAdminBrowser"}, p08BrowserNames()...)}
	case "candidate":
		return p08Cases(IntegrationPackage, "TestP08CandidateIntegrity", []string{"manifest-assets", "build-inputs", "wrong-signer", "tampered-pe", "missing-timestamp", "post-sign-mutation", "unsigned-production", "test-identity-production", "unknown-sign-request", "stale-final-digest"})
	case "native":
		return p08Cases(NativePackage, "TestP08NativeMatrix", []string{"macos", "windows-vmdows", "support-matrix"})
	case "security":
		return p08Cases(IntegrationPackage, "TestP08ReleaseGuards", []string{"privacy", "docker", "fuzz-race", "supply-chain", "defender-off-not-default-pass", "fork-without-signing-permission"})
	case "long-run":
		return p08Cases(NativePackage, "TestP08LongSessionEvidence", []string{"active", "idle", "fault-recovery", "stop-cleanup"})
	case "audit":
		return p08Cases(IntegrationPackage, "TestP08Audit", []string{"requirement-map", "adversarial-review", "limitations"})
	case "delivery":
		return p08Cases(IntegrationPackage, "TestP08PrivateDelivery", []string{"private-visibility", "source-artifact-binding", "no-publication"})
	}
	return nil
}
func p08Cases(pkg, root string, children []string) map[string][]string {
	out := []string{root}
	for _, child := range children {
		out = append(out, root+"/"+child)
	}
	return map[string][]string{pkg: out}
}
func p08BrowserNames() []string {
	var out []string
	for _, n := range []string{"tls", "login", "unauthenticated", "csrf", "cross_origin", "empty", "dynamic", "traffic", "stale", "reconnect", "privacy", "storage", "selection_copy", "keyboard", "config", "password", "poll_stop", "responsive", "mobile_scroll", "timeout_stale"} {
		out = append(out, "TestP08PortableAdminBrowser/"+n)
	}
	return out
}

// ValidateP08Events requires exactly the independently prescribed names, with
// package/run/pass completion inherited from the existing strict event validator.
func ValidateP08Events(r io.Reader, stage string) (map[string][]string, error) {
	return validateP08Inventory(r, P08Inventory(stage))
}
func ValidateP08EventsForPackage(r io.Reader, stage, pkg string) (map[string][]string, error) {
	all := P08Inventory(stage)
	if len(all[pkg]) == 0 {
		return nil, errors.New("P08 package unavailable")
	}
	return validateP08Inventory(r, map[string][]string{pkg: all[pkg]})
}
func validateP08Inventory(r io.Reader, inventory map[string][]string) (map[string][]string, error) {
	if len(inventory) == 0 {
		return nil, errors.New("P08 stage unavailable/incomplete")
	}
	roots := map[string][]string{}
	for pkg, names := range inventory {
		for _, name := range names {
			if !containsSlash(name) {
				roots[pkg] = append(roots[pkg], name)
			}
		}
	}
	got, e := ValidateEvents(r, roots)
	if e != nil {
		return nil, e
	}
	if len(got) != len(inventory) {
		return nil, errors.New("P08 package inventory mismatch")
	}
	for pkg, want := range inventory {
		a := append([]string(nil), got[pkg]...)
		b := append([]string(nil), want...)
		sort.Strings(a)
		sort.Strings(b)
		if !reflect.DeepEqual(a, b) {
			return nil, errors.New("P08 exact case inventory mismatch")
		}
	}
	return got, nil
}
func containsSlash(s string) bool {
	for _, c := range s {
		if c == '/' {
			return true
		}
	}
	return false
}
