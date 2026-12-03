package native_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
)

// OS trust is observed on actual final bytes. A private candidate's expected
// rejection does not become production identity/timestamp/notary acceptance.
func p08OSSigning(t *testing.T, binary string) []p08proof.ToolResult {
	t.Helper()
	commands := [][]string{{"/usr/bin/codesign", "--display", "--verbose=4", binary}, {"/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", binary}}
	if runtime.GOOS == "windows" {
		script := p08proof.SigningScript(binary)
		commands = [][]string{{p05Shells(t)[0], "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p08Encoded(script)}}
	}
	results := []p08proof.ToolResult{}
	for _, args := range commands {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Env = p05Environment()
		var stdout, stderr p08ProbeBuffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		e := cmd.Run()
		output := append(append([]byte(nil), stdout.b.Bytes()...), stderr.b.Bytes()...)
		cancel()
		if ctx.Err() == context.DeadlineExceeded || len(output) > 16<<10 || stdout.overflow || stderr.overflow {
			t.Fatal("OS signing probe budget exceeded")
		}
		exit := p05Exit(e)
		results = append(results, p08proof.ToolResult{Stdout: stdout.b.String(), Stderr: stderr.b.String(), StdoutSHA256: p05Hash(stdout.b.Bytes()), StderrSHA256: p05Hash(stderr.b.Bytes()), Command: args, Exit: exit, Output: string(output), OutputSHA256: p05Hash(output), Started: start.UTC().Format(time.RFC3339Nano), Finished: time.Now().UTC().Format(time.RFC3339Nano)})
	}
	var input p08HostInput
	p08JSON(t, os.Getenv("SYT_P08_NATIVE_HOST_INPUT"), &input)
	receipt, e := json.Marshal(results)
	if e != nil {
		t.Fatal(e)
	}
	p05Write(t, input.Proof+".tools.json", receipt)
	if runtime.GOOS == "windows" {
		var status struct {
			Status   string `json:"status"`
			Subject  string `json:"subject"`
			SignTool bool   `json:"sign_tool_available"`
		}
		if results[0].Exit != 0 || json.Unmarshal([]byte(results[0].Output), &status) != nil || status.Status == "" || status.Status == "Valid" {
			t.Fatal("private Windows candidate unexpectedly treated as production trusted")
		}
		t.Logf("P08_OS_TRUST authenticode=%s signtool_available=%t production_signer=pending", status.Status, status.SignTool)
	} else {
		if results[1].Exit == 0 || !strings.Contains(results[0].Output, "Signature=adhoc") {
			t.Fatal("private Mach-O expected ad-hoc/Gatekeeper rejection absent")
		}
		t.Logf("P08_OS_TRUST codesign_adhoc=true gatekeeper_exit=%d developer_id=pending notarization=pending zip_stapling=unsupported", results[1].Exit)
	}
	return results
}

func p08Encoded(s string) string {
	v := utf16.Encode([]rune(s))
	b := make([]byte, len(v)*2)
	for i, c := range v {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// p08ProbeBuffer drains tool output with a fixed retained-byte budget.
type p08ProbeBuffer struct {
	b        bytes.Buffer
	overflow bool
}

func (b *p08ProbeBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := (16 << 10) - b.b.Len()
	if n > remaining {
		b.overflow = true
	}
	if remaining > 0 {
		b.b.Write(p[:min(n, remaining)])
	}
	return n, nil
}
