package consent

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/mascot"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"github.com/rivo/uniseg"
)

var sgr = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func plainText(s string) string { return sgr.ReplaceAllString(s, "") }

func TestRichFrameFitsAndKeepsSafetyText(t *testing.T) {
	long := strings.Repeat("本次仅授权 Example Assist（assist.example.com）进行远程协助", 4)
	for _, locale := range []string{"zh-CN", "en"} {
		for _, notice := range []string{"", "本次仅授权 Example Assist（assist.example.com）进行远程协助。", long} {
			for _, account := range []string{"", "alice", strings.Repeat("a", 32)} {
				c := richCopyFor(locale, notice, account)
				for _, sel := range []Decision{Yes, No} {
					for _, size := range [][2]int{{48, 18}, {60, 24}, {80, 24}, {80, 40}, {100, 40}, {220, 60}} {
						if !richFits(c, size[0], size[1]) {
							if notice != long && size[0] >= 60 && size[1] >= 24 {
								t.Fatalf("%s %dx%d: ordinary request must fit", locale, size[0], size[1])
							}
							continue // the selector uses the plain prompt here
						}
						rows := richFrame(c, colorTrue, sel, size[0], size[1], 1234*time.Millisecond, time.Hour)
						if len(rows) > size[1]-1 {
							t.Fatalf("%s %dx%d: %d rows", locale, size[0], size[1], len(rows))
						}
						all := ""
						for _, r := range rows {
							p := plainText(r)
							if w := uniseg.StringWidth(p); w > size[0]-1 {
								t.Fatalf("%s %dx%d: row %q is %d cells", locale, size[0], size[1], p, w)
							}
							all += strings.TrimSpace(strings.Trim(strings.TrimSpace(p), "│"))
						}
						all = strings.ReplaceAll(all, " ", "")
						want := []string{c.title, c.question, c.yes, c.no}
						for _, p := range c.points {
							want = append(want, p.text)
						}
						for _, w := range want {
							if !strings.Contains(all, strings.ReplaceAll(w, " ", "")) {
								t.Fatalf("%s %dx%d: missing %q", locale, size[0], size[1], w)
							}
						}
						if notice != "" && !strings.Contains(all, strings.ReplaceAll(strings.TrimRight(notice, "。"), " ", "")) {
							t.Fatalf("%s: notice missing", locale)
						}
					}
				}
			}
		}
	}
}

func TestRichCopyCoversThePlainSafetyPoints(t *testing.T) {
	zh := richCopyFor("zh-CN", "", "alice")
	en := richCopyFor("en", "", "alice")
	join := func(c richCopy) string {
		s := strings.Join(c.sayYes, "") + c.lead
		for _, p := range c.points {
			s += p.text
		}
		return s
	}
	for _, w := range []string{"远程控制这台电脑", "运行程序、查看和修改文件", "不会取得管理员权限", "请勿关闭此窗口", "Ctrl-C", "只对这一次会话有效"} {
		if !strings.Contains(join(zh), w) {
			t.Fatalf("zh-CN rich copy lacks %q", w)
		}
	}
	for _, w := range []string{"control this computer remotely", "run programs and view or change files", "administrator", "Keep this window open", "Ctrl-C", "this session only"} {
		if !strings.Contains(join(en), w) {
			t.Fatalf("en rich copy lacks %q", w)
		}
	}
	if !strings.Contains(join(richCopyFor("zh-CN", "", "")), "你当前账号") || !strings.Contains(join(richCopyFor("en", "", "")), "your account") {
		t.Fatal("unknown account must fall back to generic wording")
	}
}

func TestTurtleRefusalPullsHeadIn(t *testing.T) {
	yes, no := turtlePixels(true, false, true, false), turtlePixels(false, false, true, false)
	head := func(px [][]byte) bool {
		for _, r := range px {
			for _, c := range r[mascot.HeadCol+1:] {
				if c != '.' {
					return true
				}
			}
		}
		return false
	}
	if !head(yes) || head(no) {
		t.Fatal("refusal must hide the head")
	}
	if string(bytes.Join(turtlePixels(true, true, false, true), nil)) == string(bytes.Join(yes, nil)) {
		t.Fatal("blink, cursor and stride must change the frame")
	}
}

func TestWrapNeverExceedsWidth(t *testing.T) {
	for _, s := range []string{
		"", "a", "这是一段很长的中文说明，用来检查按单元格宽度折行时不会越界。",
		"Keep this window open while they help; close it or press Ctrl-C to disconnect",
		strings.Repeat("x", 90), "mixed 中文 and English words 混排 test",
	} {
		for w := 1; w <= 40; w++ {
			lines := wrap(s, w)
			for _, l := range lines {
				if uniseg.StringWidth(l) > w && uniseg.GraphemeClusterCount(l) > 1 {
					t.Fatalf("wrap(%q,%d) line %q too wide", s, w, l)
				}
			}
			if got, want := strings.ReplaceAll(strings.Join(lines, ""), " ", ""), strings.ReplaceAll(s, " ", ""); got != want {
				t.Fatalf("wrap(%q,%d) lost text: %q", s, w, got)
			}
		}
	}
}

func TestCleanAccount(t *testing.T) {
	for in, want := range map[string]string{
		"alice":                 "alice",
		`CORP\alice`:            "alice",
		"bad\x1b[31mname":       "bad[31mname",
		"rtl\u202eevil\u200b":   "rtlevil",
		"tab\tname":             "tabname",
		strings.Repeat("长", 40): strings.Repeat("长", 32),
		"\x00\x07":              "",
	} {
		if got := cleanAccount(in); got != want {
			t.Fatalf("cleanAccount(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestColorModes(t *testing.T) {
	if to256(rgb{0, 0, 0}) != 16 || to256(rgb{255, 255, 255}) != 231 {
		t.Fatal("cube corners")
	}
	if n := to256(rgb{128, 128, 128}); n < 232 {
		t.Fatalf("mid gray mapped to %d", n)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if colorModeFor(env(map[string]string{"COLORTERM": "truecolor"})) != colorTrue {
		t.Fatal("COLORTERM truecolor")
	}
	if !strings.Contains(color256.style(false, cGreen, nil), "38;5;") || !strings.Contains(colorTrue.style(false, cGreen, nil), "38;2;") {
		t.Fatal("style encodings")
	}
}

func TestPainterRewritesOnlyChangedRows(t *testing.T) {
	var out bytes.Buffer
	p := painter{out: &out}
	if err := p.paint([]string{"a", "b", "c"}, 80); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "\x1b[?2026h\ra\x1b[K\r\n\rb\x1b[K\r\n\rc\x1b[K\x1b[?2026l" {
		t.Fatalf("first paint %q", got)
	}
	out.Reset()
	_ = p.paint([]string{"a", "b", "c"}, 80)
	if out.Len() != 0 {
		t.Fatalf("unchanged frame wrote %q", out.String())
	}
	_ = p.paint([]string{"a", "B", "c"}, 80)
	if got := out.String(); strings.Contains(got, "\x1b[J") || strings.Contains(got, "a\x1b[K") || !strings.Contains(got, "\rB\x1b[K") {
		t.Fatalf("one-row change %q", got)
	}
	out.Reset()
	_ = p.paint([]string{"done"}, 80)
	if got := out.String(); !strings.Contains(got, "\rdone\x1b[K") || strings.Count(got, "\r\x1b[K") != 2 || !strings.HasSuffix(got, "\x1b[2A\x1b[?2026l") {
		t.Fatalf("collapse %q", got)
	}
	out.Reset()
	_ = p.paint([]string{"done"}, 60)
	if !strings.Contains(out.String(), "\x1b[J") {
		t.Fatal("a width change must repaint the whole block")
	}
}

func TestNewViewFallsBackToPlain(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	base := defaultSelectorAccess()
	base.size = func(*os.File) (int, int, error) { return 100, 40, nil }
	base.account = func() string { return "alice" }
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	text := selectorTextFor("zh-CN")
	for name, tc := range map[string]struct {
		vt   bool
		env  map[string]string
		w, h int
		rich bool
	}{
		"rich":      {true, map[string]string{"TERM": "xterm-256color"}, 100, 40, true},
		"no-vt":     {false, nil, 100, 40, false},
		"no-color":  {true, map[string]string{"NO_COLOR": "1"}, 100, 40, false},
		"dumb":      {true, map[string]string{"TERM": "dumb"}, 100, 40, false},
		"narrow":    {true, nil, richMinWidth - 1, 40, false},
		"short":     {true, nil, 100, richMinHeight - 1, false},
		"unsized":   {true, nil, 0, 0, false},
		"threshold": {true, nil, richMinWidth, richMinHeight, true},
	} {
		a := base
		a.env = env(tc.env)
		w, h := tc.w, tc.h
		a.size = func(*os.File) (int, int, error) { return w, h, nil }
		v := newView(text, out, tc.vt, a)
		if _, rich := v.(*richView); rich != tc.rich {
			t.Fatalf("%s: rich=%v", name, rich)
		}
		v.close()
	}
}

// fullTerminal accepts a few bytes per write and reports EAGAIN, like a
// nonblocking terminal whose buffer is full.
type fullTerminal struct {
	got   bytes.Buffer
	calls int
	stuck bool
}

func (f *fullTerminal) Write(b []byte) (int, error) {
	f.calls++
	if f.stuck {
		return 0, syscall.EAGAIN
	}
	n := min(len(b), 7)
	f.got.Write(b[:n])
	if n < len(b) {
		return n, syscall.EAGAIN
	}
	return n, nil
}

func TestWriteAllRetriesFullTerminal(t *testing.T) {
	f := &fullTerminal{}
	frame := strings.Repeat("frame-bytes ", 50)
	if err := writeAll(f, []byte(frame)); err != nil || f.got.String() != frame || f.calls < 2 {
		t.Fatalf("err=%v calls=%d", err, f.calls)
	}
	if testing.Short() {
		return
	}
	stuck := &fullTerminal{stuck: true}
	start := time.Now()
	if err := writeAll(stuck, []byte("x")); !errors.Is(err, syscall.EAGAIN) || time.Since(start) < writeWait {
		t.Fatalf("a terminal that never drains must fail after the wait: %v", err)
	}
}

// TestProjectFooterOnConsent: the card and the plain prompt both name the
// open-source project and link to it; a tight terminal drops the footer
// before the card.
func TestProjectFooterOnConsent(t *testing.T) {
	for _, locale := range []string{"zh-CN", "en"} {
		rows := richFrame(richCopyFor(locale, "", "tester"), colorTrue, Yes, 120, 40, 0, time.Hour)
		if !strings.Contains(plainText(rows[len(rows)-1]), project.RepoURL) {
			t.Fatalf("%s card footer %q", locale, plainText(rows[len(rows)-1]))
		}
		if !strings.Contains(selectorTextFor(locale).message, project.RepoURL) {
			t.Fatalf("%s plain prompt lacks the project link", locale)
		}
	}
	c := richCopyFor("zh-CN", "", "tester")
	if !richFits(c, richMinWidth, richMinHeight) {
		t.Fatal("footer pushed the threshold card out")
	}
	tight := richFrame(c, colorTrue, Yes, richMinWidth, richMinHeight, 0, time.Hour)
	if len(tight) > richMinHeight-1 || !strings.Contains(plainText(strings.Join(tight, "")), c.title) {
		t.Fatal("tight card must keep the card and drop the footer")
	}
}
