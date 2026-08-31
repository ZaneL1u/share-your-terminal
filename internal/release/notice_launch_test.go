package release

import (
	"slices"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/notice"
)

// Operator notices reach syt as base64url flags so launcher arguments stay
// printable ASCII; empty notices add no flag and invalid ones are refused.
func TestFutureLaunchCarriesOperatorNotices(t *testing.T) {
	base := config.Launch{Consent: "prompt", Language: "auto", ShowTUI: true, ReleaseChannel: "stable", ReleaseDirectory: "releases"}
	f, e := NewFutureLaunch(base)
	if e != nil || slices.Contains(f.Arguments(), "--notice-zh") || slices.Contains(f.Arguments(), "--notice-en") {
		t.Fatalf("empty notices must add no flags: %v %v", f.Arguments(), e)
	}
	zh, en := "本次仅授权 Example Assist（assist.example.com）进行远程协助", "This session only authorizes Example Assist (assist.example.com) to assist remotely"
	with := base
	with.NoticeZH, with.NoticeEN = zh, en
	f, e = NewFutureLaunch(with)
	if e != nil {
		t.Fatal(e)
	}
	args := f.Arguments()
	i, j := slices.Index(args, "--notice-zh"), slices.Index(args, "--notice-en")
	if i < 0 || j < 0 || i+1 >= len(args) || j+1 >= len(args) {
		t.Fatalf("notice flags missing: %v", args)
	}
	for _, pair := range [][2]string{{args[i+1], zh}, {args[j+1], en}} {
		if !printableASCII(pair[0]) || strings.ContainsAny(pair[0], "'\" ") {
			t.Fatalf("notice argument not inert ASCII: %q", pair[0])
		}
		if got, e := notice.Decode(pair[0]); e != nil || got != pair[1] {
			t.Fatalf("notice round trip %q -> %q (%v)", pair[1], got, e)
		}
	}
	bad := base
	bad.NoticeZH = "two\nlines"
	if _, e := NewFutureLaunch(bad); e == nil {
		t.Fatal("invalid notice accepted")
	}
}
