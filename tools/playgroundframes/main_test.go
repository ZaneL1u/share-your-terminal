package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// committed is the asset path relative to this package directory.
var committed = filepath.Join("..", "..", filepath.FromSlash(DefaultOut))

// TestCommittedAssetIsCurrent regenerates the playground frames and fails
// when the committed asset is stale; run make playground to refresh it.
func TestCommittedAssetIsCurrent(t *testing.T) {
	out := filepath.Join(t.TempDir(), "frames.json")
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	fresh, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(committed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fresh, old) {
		t.Fatalf("%s is stale: run make playground", DefaultOut)
	}
	if len(fresh) > 500<<10 {
		t.Fatalf("asset is %d bytes; keep it at most 500 KiB", len(fresh))
	}
	// Only synthetic material may reach the published asset: no real home
	// directories, key material, or hosts outside the reserved example domains.
	for _, private := range []string{"/Users/", `C:\\Users\\`, "BEGIN OPENSSH", "PRIVATE KEY"} {
		if bytes.Contains(fresh, []byte(private)) {
			t.Fatalf("asset holds non-synthetic text %q", private)
		}
	}
	for _, host := range regexp.MustCompile(`[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|cc|net|org|io|dev|me)\b`).FindAll(fresh, -1) {
		if !bytes.HasSuffix(host, []byte("example.com")) && !bytes.Equal(host, []byte("github.com")) {
			t.Fatalf("asset names a non-example host %q", host)
		}
	}
	var a struct {
		Styles []string
		Lines  [][]any
		Scenes map[string]map[string]struct {
			Frames [][]int
			MS     []int
			Loop   int
		}
	}
	if err := json.Unmarshal(fresh, &a); err != nil {
		t.Fatal(err)
	}
	for _, lang := range languages {
		scenes := a.Scenes[lang]
		for _, name := range []string{"consentYes", "consentNo", "allowed", "refused", "waiting", "waitingCopied", "activity-c000", "activity-f111"} {
			s, ok := scenes[name]
			if !ok || len(s.Frames) == 0 || s.MS != nil && len(s.MS) != len(s.Frames) || s.Loop >= len(s.Frames) {
				t.Fatalf("%s: scene %s is missing or malformed", lang, name)
			}
			for _, f := range s.Frames {
				if len(f)%2 != 1 || f[0] > rows {
					t.Fatalf("%s %s: malformed frame patch", lang, name)
				}
				for i := 1; i < len(f); i += 2 {
					if f[i] >= f[0] || f[i+1] >= len(a.Lines) {
						t.Fatalf("%s %s: patch out of range", lang, name)
					}
				}
			}
		}
	}
}

func TestTableRoundTripsProductionRows(t *testing.T) {
	tb := newTable()
	row := "  \x1b[0;1;38;2;1;2;3mbold\x1b[0m plain ─╮"
	ix, err := tb.line(row)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, part := range tb.lines[ix] {
		switch v := part.(type) {
		case int:
			b.WriteString(tb.styles[v])
		case string:
			b.WriteString(v)
		}
	}
	if b.String() != row {
		t.Fatalf("round trip %q", b.String())
	}
	if again, _ := tb.line(row); again != ix || len(tb.styles) != 2 {
		t.Fatal("rows and styles must be interned once")
	}
	for _, bad := range []string{"x\x1b[2J", "\x1b]52;c;eA==\a", "\x1b[?2026h"} {
		if _, err := tb.line(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}
