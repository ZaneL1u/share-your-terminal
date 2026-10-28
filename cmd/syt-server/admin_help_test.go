package main

import (
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
)

// TestAdminHelpDocumentsTOTPRecovery (FR-061): local reset is the documented
// recovery for a lost authenticator and says that it turns TOTP off.
func TestAdminHelpDocumentsTOTPRecovery(t *testing.T) {
	var out strings.Builder
	if e := serverHelp(cli.Options{Command: cli.Admin}, &out); e != nil {
		t.Fatal(e)
	}
	text := out.String()
	if !strings.Contains(text, "admin reset --config FILE (--password-file FILE | --stdin)") || !strings.Contains(text, "it also turns off two-step verification (TOTP), the recovery for a lost authenticator device.") || !strings.HasSuffix(text, "\n") {
		t.Fatalf("admin help %q", text)
	}
}
