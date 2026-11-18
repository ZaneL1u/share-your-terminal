package integration

import (
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestP08LongSessionHarness(t *testing.T) {
	t.Run("missing-real-input-refused", func(t *testing.T) {
		if _, _, _, e := p08soak.LoadInput(t.Context(), "", p07Root(t)); e == nil {
			t.Fatal("missing protected real input accepted")
		}
	})
	t.Run("fakeclock-no-original-completion", func(t *testing.T) {
		for _, raw := range [][]byte{nil, []byte("PASS\n"), []byte(`{"Action":"pass","Package":"github.com/ZaneL1u/share-your-terminal/tests/integration","Test":"TestP08LongSessionEvidence"}`)} {
			if p08soak.ValidateEvents(raw, "github.com/ZaneL1u/share-your-terminal/tests/integration", "TestP08LongSessionRuntime") == nil {
				t.Fatal("fakeclock/header/validator completion accepted")
			}
		}
	})
	t.Run("protected-file-required", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Log("POSIX 0644 refusal fixture; Windows ACL refusal belongs to existing native contracts")
			return
		}
		path := filepath.Join(t.TempDir(), "public.json")
		if os.WriteFile(path, []byte(`{}`), 0644) != nil {
			t.Fatal("fixture")
		}
		if _, e := candidate.ReadPrivateEvidence(path, 4096); e == nil {
			t.Fatal("public evidence accepted")
		}
	})
}
