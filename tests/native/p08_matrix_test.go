package native_test

import (
	"flag"
	"os"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
)

// TestP08NativeMatrix consumes closed raw native events and immutable assets.
// The broad baseline checks dispatch only; explicit selection fails closed.
func TestP08NativeMatrix(t *testing.T) {
	selected := os.Getenv("SYT_P08_SELECTED_STAGE") == "native" || os.Getenv("SYT_P08_HANDOFF_NATIVE") != ""
	if f := flag.Lookup("test.run"); f != nil && f.Value.String() == "^TestP08NativeMatrix$" {
		selected = true
	}
	if !selected {
		if _, e := p08proof.Load(t.Context(), "", p05Source(t), "missing"); e == nil {
			t.Fatal("missing native handoff accepted")
		}
		return
	}
	root := p05Source(t)
	before, e := candidate.HarnessDigest(t.Context(), root)
	if e != nil {
		t.Fatal(e)
	}
	r, e := p08proof.Load(t.Context(), os.Getenv("SYT_P08_HANDOFF_NATIVE"), root, os.Getenv("SA_VERIFY_WAVE_ID"))
	if e != nil {
		t.Fatal("actual current-wave native evidence required", e)
	}
	t.Run("macos", func(t *testing.T) {
		if r.Proofs["macos"] == "" {
			t.Fatal("macOS raw native proof absent")
		}
	})
	t.Run("windows-vmdows", func(t *testing.T) {
		if r.Proofs["windows-vmdows"] == "" {
			t.Fatal("Windows VM raw native proof absent")
		}
	})
	t.Run("support-matrix", func(t *testing.T) {
		if len(r.Supports) != 6 || len(r.Limitations) == 0 {
			t.Fatal("accurate native support matrix required")
		}
	})
	after, e := candidate.HarnessDigest(t.Context(), root)
	if e != nil || after != before {
		t.Fatal("native validator source changed during execution")
	}
}
