//go:build !windows

package consent

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/term"
)

// The rich view is chosen only when the terminal reports a usable size, so
// these cases give the pseudo-terminal one and run every key path through the
// production raw-mode reader with animation frames interleaved.
func TestRichSelectorPseudoTerminal(t *testing.T) {
	type step struct {
		keys  string
		pause time.Duration
	}
	for _, tc := range []struct {
		name    string
		lang    string
		steps   []step
		want    Decision
		wantErr bool
	}{
		{"enter-accepts", "zh-CN", []step{{"\r", 0}}, Yes, false},
		{"en-enter-accepts", "en", []step{{"\r", 0}}, Yes, false},
		{"right-enter-denies", "zh-CN", []step{{"\x1b[C", 120 * time.Millisecond}, {"\r", 0}}, No, false},
		{"split-arrow-across-frames", "en", []step{{"\x1b", 60 * time.Millisecond}, {"[", 60 * time.Millisecond}, {"C", 60 * time.Millisecond}, {"\r", 0}}, No, false},
		{"lone-escape-after-frames-refuses", "en", []step{{"\x1b", 400 * time.Millisecond}}, No, true},
		{"ctrl-c-refuses", "zh-CN", []step{{"\x03", 0}}, No, true},
		{"paste-ignored", "en", []step{{"\x1b[200~\x1b[C\r\x1b[201~", 100 * time.Millisecond}, {"\r", 0}}, Yes, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPTYSelector(t)
			before, e := term.GetState(int(p.slave.Fd()))
			if e != nil {
				t.Fatal(e)
			}
			access := p.access()
			access.size = func(*os.File) (int, int, error) { return 100, 40, nil }
			access.env = func(k string) string {
				return map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"}[k]
			}
			access.account = func() string { return "tester" }
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type result struct {
				d Decision
				e error
			}
			done := make(chan result, 1)
			text := selectorTextWith(tc.lang, "")
			go func() {
				d, e := selectDecision(ctx, text, access)
				done <- result{d, e}
			}()
			c := richCopyFor(tc.lang, "", "tester")
			p.waitFor(t, c.title)
			p.waitFor(t, c.yes)
			for _, s := range tc.steps {
				if e := p.write(s.keys); e != nil {
					t.Fatal(e)
				}
				time.Sleep(s.pause)
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("selector did not finish")
			}
			if r.d != tc.want || (r.e != nil) != tc.wantErr || errors.Is(r.e, ErrNoTerminal) {
				t.Fatalf("decision=%v err=%v", r.d, r.e)
			}
			after, e := term.GetState(int(p.slave.Fd()))
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("terminal mode not restored")
			}
			want := c.refused
			if tc.want == Yes {
				want = c.allowed
			}
			p.waitFor(t, want)
			out := p.output()
			for _, marker := range []string{"\x1b[?25l", "\x1b[?2026h", c.mascot, "▀"} {
				if !strings.Contains(out, marker) {
					t.Fatalf("rich output lacks %q", marker)
				}
			}
			if strings.Contains(out, "[ "+text.yes+" ]") {
				t.Fatal("plain selector drawn in rich mode")
			}
			p.waitFor(t, "\x1b[?25h")
			if i := strings.LastIndex(out, want); i < strings.LastIndex(out, c.title) {
				t.Fatal("result must replace the card")
			}
		})
	}
}
