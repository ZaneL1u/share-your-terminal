package bootstrap

import (
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP05TestPublisherGuard(t *testing.T) {
	f := newFixture(t)
	if f.policy.RequireProduction() == nil {
		t.Fatal("test policy entered production")
	}
	p := f.policy
	p.Mode = release.Production
	if p.Validate() == nil {
		t.Fatal("synthetic issuer entered production")
	}
	p = f.policy
	p.Publisher = "publisher"
	if p.RequireProduction() == nil {
		t.Fatal("renamed test policy entered production")
	}
	// Development generator rejects absent explicit production policy before writing.
	// run's exhaustive policy tests live in scripts/release; no Go runtime is invoked by launcher.
	tpl, e := os.ReadFile(filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "bootstrap.ps1"))
	if e != nil {
		t.Fatal(e)
	}
	p = f.policy
	w := f.want
	w.OS = "windows"
	script, e := release.RenderBootstrap(tpl, p, w)
	if e != nil {
		t.Fatal(e)
	}
	for _, term := range []string{"ProviderType=24", "CreateEphemeralKey", "PersistKeyInCsp=$false", "ImportParameters", "VerifyData"} {
		if !strings.Contains(string(script), term) {
			t.Fatal("missing PS5.1 primitive", term)
		}
	}
	for _, term := range []string{"ImportFromPem", "ExecutionPolicy", "Invoke-Expression"} {
		if strings.Contains(string(script), term) {
			t.Fatal("forbidden primitive", term)
		}
	}
}
