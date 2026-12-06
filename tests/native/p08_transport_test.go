package native_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
)

// TestP08NativeTransportInput separates staging protection from product cases.
// The explicit producer switch keeps this external-input probe opt-in.
func TestP08NativeTransportInput(t *testing.T) {
	if os.Getenv("SYT_P08_NATIVE_PROBE") != "1" {
		return
	}
	if os.Getenv("SYT_P08_NATIVE_HOST_RUN") != "1" {
		t.Fatal("explicit producer required")
	}
	var input p08proof.HostInput
	if p08proof.Decode(os.Getenv("SYT_P08_NATIVE_HOST_INPUT"), &input) != nil {
		t.Fatal("strict protected input rejected")
	}
	for _, dir := range []string{filepath.Dir(os.Getenv("SYT_P08_NATIVE_HOST_INPUT")), input.CandidateDirectory} {
		if controller.CheckDirectory(dir) != nil {
			t.Fatal("strict protected directory rejected")
		}
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal("probe executable unavailable")
	}
	for _, path := range []string{executable, input.PublicPolicy, filepath.Join(input.CandidateDirectory, "candidate.json")} {
		file, e := controller.OpenPrivateInput(path)
		if e != nil {
			t.Fatal("strict protected staged file rejected")
		}
		file.Close()
	}
	hash, e := p08proof.HashFile(filepath.Join(input.CandidateDirectory, "candidate.json"))
	if e != nil || hash != input.CandidateRecordSHA256 {
		t.Fatal("probe candidate digest mismatch")
	}
	t.Log("strict current-user private input, policy, native executable and candidate directory accepted")
}
