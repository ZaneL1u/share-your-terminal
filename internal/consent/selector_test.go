package consent

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// simulate feeds chunks through the pure decoder and transition exactly as the
// selector loop does, starting from the shipped initial choice (YES). A nil
// chunk stands for the escape wait expiring; the end of chunks without a
// decision stands for EOF.
func simulate(chunks [][]byte) (Decision, outcome, []Decision) {
	selected := selectorTextFor("en").initial
	var st decoderState
	var carry []byte
	var shown []Decision
	for _, chunk := range chunks {
		final := chunk == nil
		input := append(append([]byte(nil), carry...), chunk...)
		var keys []keyKind
		keys, st, carry = decodeKeys(st, input, final)
		for _, k := range keys {
			next, result := applyKey(selected, k)
			if result != pending {
				return next, result, shown
			}
			if next != selected {
				selected = next
				shown = append(shown, selected)
			}
		}
	}
	return No, refusedByKey, shown
}

func TestSelectorKeyPaths(t *testing.T) {
	b := func(s ...string) [][]byte {
		out := make([][]byte, len(s))
		for i, v := range s {
			if v == "<wait>" {
				continue
			}
			out[i] = []byte(v)
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		want   Decision
		result outcome
	}{
		{"enter-without-change-accepts", b("\r"), Yes, committed},
		{"newline-without-change-accepts", b("\n"), Yes, committed},
		{"right-enter-denies", b("\x1b[C\r"), No, committed},
		{"left-enter-denies", b("\x1b[D\r"), No, committed},
		{"right-right-enter-accepts", b("\x1b[C\x1b[C\r"), Yes, committed},
		{"ss3-right-denies", b("\x1bOC\r"), No, committed},
		{"ss3-left-denies", b("\x1bOD\r"), No, committed},
		{"modified-arrow-toggles", b("\x1b[1;5C\r"), No, committed},
		{"l-denies", b("l\r"), No, committed},
		{"h-denies", b("h\r"), No, committed},
		{"tab-denies", b("\t\r"), No, committed},
		{"shift-tab-denies", b("\x1b[Z\r"), No, committed},
		{"tab-tab-accepts", b("\t\t\r"), Yes, committed},
		{"toggle-then-escape-denies", b("\x1b[C\x1b", "<wait>"), No, refusedByKey},
		{"lone-escape-after-wait-denies", b("\x1b", "<wait>"), No, refusedByKey},
		{"escape-then-key-denies", b("\x1bl\r"), No, refusedByKey},
		{"double-escape-denies", b("\x1b\x1b"), No, refusedByKey},
		{"ctrl-c-denies", b("\x1b[C\x03"), No, refusedByKey},
		{"ctrl-d-denies", b("\x1b[C\x04"), No, refusedByKey},
		{"ctrl-z-denies", b("\x1a"), No, refusedByKey},
		{"ctrl-backslash-denies", b("\x1c"), No, refusedByKey},
		{"q-denies", b("\x1b[Cq"), No, refusedByKey},
		{"Q-denies", b("Q"), No, refusedByKey},
		{"eof-denies", b(), No, refusedByKey},
		{"eof-after-toggle-denies", b("\x1b[C"), No, refusedByKey},
		{"typed-yes-ignored-enter-keeps-default", b("yes\r"), Yes, committed},
		{"typed-y-ignored-enter-keeps-default", b("y\r"), Yes, committed},
		{"split-csi-right", b("\x1b", "[", "C", "\r"), No, committed},
		{"split-csi-after-esc", b("\x1b", "[C\r"), No, committed},
		{"split-ss3", b("\x1bO", "C\r"), No, committed},
		{"split-modified-arrow", b("\x1b[1;", "5C", "\r"), No, committed},
		{"unknown-csi-ignored", b("\x1b[A\x1b[B\x1b[3~\x1b[15~\r"), Yes, committed},
		{"unknown-ss3-ignored", b("\x1bOP\x1bOA\r"), Yes, committed},
		{"unknown-csi-param-arrow-ignored", b("\x1b[2C\r"), Yes, committed},
		{"overlong-csi-ignored", b("\x1b[1111111111111111111111C\r"), Yes, committed},
		{"malformed-csi-then-enter", b("\x1b[\r"), Yes, committed},
		{"utf8-ignored", b("是\r"), Yes, committed},
		{"paste-enter-ignored", b("\x1b[200~\r\x1b[201~\r"), Yes, committed},
		{"paste-toggles-ignored", b("\x1b[200~lll\x1b[C\x03q\x1b[201~\r"), Yes, committed},
		{"paste-split-markers", b("\x1b[20", "0~l\r", "q\x1b[2", "01~", "\x1b[C\r"), No, committed},
		{"paste-eof-denies", b("\x1b[200~\r"), No, refusedByKey},
		{"stray-paste-end-ignored", b("\x1b[201~\r"), Yes, committed},
		{"incomplete-csi-after-wait-denies", b("\x1b[1;", "<wait>"), No, refusedByKey},
		{"incomplete-ss3-after-wait-denies", b("\x1bO", "<wait>"), No, refusedByKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, result, _ := simulate(tc.chunks)
			if got != tc.want || result != tc.result {
				t.Fatalf("decision=%v result=%v, want %v %v", got, result, tc.want, tc.result)
			}
		})
	}
}

func TestDecodeKeysPureAndBounded(t *testing.T) {
	in := []byte("\x1b[C\x1b")
	keys, st, rest := decodeKeys(decoderState{}, in, false)
	if !reflect.DeepEqual(keys, []keyKind{keyToggle}) || st.paste || string(rest) != "\x1b" {
		t.Fatalf("keys=%v rest=%q", keys, rest)
	}
	rest[0] = 'x'
	if in[3] != 0x1b {
		t.Fatal("rest aliases input")
	}
	keys, st, rest = decodeKeys(decoderState{}, []byte("\x1b[200~abc\x1b[20"), false)
	if len(keys) != 0 || !st.paste || string(rest) != "\x1b[20" {
		t.Fatalf("paste carry keys=%v paste=%t rest=%q", keys, st.paste, rest)
	}
	keys, st, rest = decodeKeys(st, []byte("\x1b[20"), true)
	if len(keys) != 0 || !st.paste || rest != nil {
		t.Fatal("final paste must drop content")
	}
	if _, _, rest = decodeKeys(decoderState{}, []byte("\x1b[1111"), false); string(rest) != "\x1b[1111" {
		t.Fatal("incomplete csi not carried")
	}
	if keys, _, rest = decodeKeys(decoderState{}, []byte("\x1b["+strings.Repeat("1", 40)), false); len(keys) != 0 || len(rest) != 0 {
		t.Fatal("overlong csi carried")
	}
}

func TestApplyKeyTransitions(t *testing.T) {
	for _, tc := range []struct {
		from Decision
		key  keyKind
		to   Decision
		out  outcome
	}{
		{No, keyToggle, Yes, pending}, {Yes, keyToggle, No, pending},
		{No, keyEnter, No, committed}, {Yes, keyEnter, Yes, committed},
		{No, keyRefuse, No, refusedByKey}, {Yes, keyRefuse, No, refusedByKey},
		{Yes, keyKind(0), Yes, pending}, {Decision(7), keyEnter, No, committed},
	} {
		if to, out := applyKey(tc.from, tc.key); to != tc.to || out != tc.out {
			t.Fatalf("%v+%v = %v %v", tc.from, tc.key, to, out)
		}
	}
}

func TestRenderChoice(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		text := selectorTextFor(locale)
		if strings.Count(text.message, "\n") != strings.Count(text.message, "\r\n") {
			t.Fatal("raw-mode newline without carriage return")
		}
		no, yes := renderChoice(text, No, false), renderChoice(text, Yes, false)
		if !strings.HasPrefix(no, "\r") || len(no) != len(yes) {
			t.Fatalf("redraw widths differ %q %q", no, yes)
		}
		if !strings.Contains(no, "[ "+text.no+" ]") || strings.Contains(no, "[ "+text.yes+" ]") || !strings.Contains(yes, "[ "+text.yes+" ]") {
			t.Fatalf("selection markers %q %q", no, yes)
		}
		if vt := renderChoice(text, No, true); !strings.Contains(vt, "\x1b[1;7m[ "+text.no+" ]\x1b[0m") {
			t.Fatalf("vt highlight %q", vt)
		}
	}
	if got := renderChoice(selectorTextFor("en"), Yes, false); got != "\r  [ YES ]    NO   " {
		t.Fatalf("en layout %q", got)
	}
	if selectorTextFor("en").initial != Yes || selectorTextFor("zh-CN").initial != Yes {
		t.Fatal("YES must be the initial choice (user decision 2026-12-04)")
	}
	if !strings.Contains(selectorTextFor("zh-CN").message, "允许远程协助") || !strings.Contains(selectorTextFor("en").message, "Allow remote assistance?") {
		t.Fatal("localized explanation missing")
	}
	if !strings.Contains(NoTerminalHint("en"), "--yes") || !strings.Contains(NoTerminalHint("zh-CN"), "--yes") {
		t.Fatal("no-terminal hint must suggest --yes")
	}
}

func TestSelectorNoTerminalAndRawFailure(t *testing.T) {
	missing := func() (*os.File, error) { return nil, os.ErrNotExist }
	access := defaultSelectorAccess()
	access.input, access.output = missing, missing
	if d, e := selectDecision(t.Context(), selectorTextFor("en"), access); d != No || !errors.Is(e, ErrNoTerminal) {
		t.Fatal("absent terminal must refuse with ErrNoTerminal")
	}
	notTTY := func() (*os.File, error) { return os.Open(os.DevNull) }
	access.input, access.output = notTTY, notTTY
	if d, e := selectDecision(t.Context(), selectorTextFor("en"), access); d != No || !errors.Is(e, ErrNoTerminal) {
		t.Fatal("non-terminal must refuse with ErrNoTerminal")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if d, e := selectDecision(ctx, selectorTextFor("en"), defaultSelectorAccess()); d != No || e == nil || errors.Is(e, ErrNoTerminal) {
		t.Fatal("cancelled selector must refuse")
	}
	g, e := Request(t.Context(), false, func(ctx context.Context) (Decision, error) {
		return selectDecision(ctx, selectorTextFor("en"), access)
	})
	if e == nil || g.Check() == nil {
		t.Fatal("no terminal authorized")
	}
}
