package tui

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"github.com/rivo/uniseg"
)

const testCommand = "ssh -J relay.example:2222 syt-k7m2p9x4qa"

func shareModel(t *testing.T, language string, s Share, w, h int) *Model {
	t.Helper()
	m := NewModel(activity.NewStore())
	m.Language = language
	m.SetShare(s)
	m.Resize(w, h)
	return m
}

// checkGeometry asserts the frame fills exactly the terminal: every row is
// the terminal width and there are exactly Height rows, so nothing scrolls.
func checkGeometry(t *testing.T, m *Model) []string {
	t.Helper()
	lines := strings.Split(m.Render(), "\r\n")
	if len(lines) != m.Height {
		t.Fatalf("rows %d want %d: %q", len(lines), m.Height, lines)
	}
	for _, line := range lines {
		if uniseg.StringWidth(line) != m.Width {
			t.Fatalf("width %d want %d: %q", uniseg.StringWidth(line), m.Width, line)
		}
	}
	return lines
}

var ownedControls = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// checkControls asserts a frame emits only the cursor home and SGR styles.
func checkControls(t *testing.T, frame string) {
	t.Helper()
	for _, c := range ownedControls.FindAllString(frame, -1) {
		if c != "\x1b[H" && !strings.HasSuffix(c, "m") {
			t.Fatalf("unexpected control %q", c)
		}
	}
	if strings.ContainsRune(ownedControls.ReplaceAllString(frame, ""), '\x1b') {
		t.Fatal("stray escape")
	}
}

// TestShareCommandShown: the compact view keeps the command alone on the row
// under the title; the panel view sets it on its own slab with the hint.
func TestShareCommandShown(t *testing.T) {
	for language, hint := range map[string]string{
		"en":    "Send this line to your helper so they can connect",
		"zh-CN": "把这一行发给协助方，他用它连进来",
	} {
		m := shareModel(t, language, Share{Command: testCommand}, 80, 12)
		lines := checkGeometry(t, m)
		if strings.TrimSpace(lines[1]) != testCommand {
			t.Fatalf("%s compact command row %q", language, lines[1])
		}
		m.Resize(160, 40)
		out := strings.Join(checkGeometry(t, m), "\n")
		if !strings.Contains(out, testCommand) || !strings.Contains(out, hint) {
			t.Fatalf("%s panel view lacks the command or hint", language)
		}
		var row string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, testCommand) {
				row = l
			}
		}
		if strings.Count(out, testCommand) != 1 || strings.Contains(row, "Helper") {
			t.Fatalf("command not alone on its row: %q", row)
		}
	}
}

// TestShareWaitsForCommand: before registration a fixed localized
// placeholder holds the place; a view without a source has no command.
func TestShareWaitsForCommand(t *testing.T) {
	m := shareModel(t, "zh-CN", Share{}, 80, 10)
	if lines := checkGeometry(t, m); strings.TrimSpace(lines[1]) != "正在等待平台分配会话编号…" {
		t.Fatalf("placeholder %q", lines[1])
	}
	if m.RequestCopy(); m.copyRequested {
		t.Fatal("copy requested before there is a command")
	}
	m.Resize(160, 40)
	if !strings.Contains(m.Render(), "正在等待平台分配会话编号…") {
		t.Fatal("panel view lacks the placeholder")
	}
	plain := NewModel(activity.NewStore())
	plain.Resize(80, 10)
	if lines := checkGeometry(t, plain); !strings.Contains(lines[1], "Commands") {
		t.Fatalf("view without a share source changed: %q", lines[1])
	}
	plain.Resize(160, 40)
	if strings.Contains(plain.Render(), "Connection command") || len(plain.geometry().copies) != 0 {
		t.Fatal("view without a share source shows a command panel")
	}
}

// TestShareWrapsNarrowCommand: a narrow terminal wraps the command so no
// byte is clipped, in the compact view and in a narrow command panel.
func TestShareWrapsNarrowCommand(t *testing.T) {
	m := shareModel(t, "en", Share{Command: testCommand}, 16, 12)
	lines := checkGeometry(t, m)
	joined := ""
	for _, line := range lines[1:4] {
		joined += strings.TrimPrefix(line, " ")
	}
	if strings.TrimSpace(joined) != testCommand {
		t.Fatalf("wrapped command %q", lines[1:4])
	}
	long := "ssh -J " + strings.Repeat("relay", 30) + ".example syt-k7m2p9x4qa"
	n := shareModel(t, "en", Share{Command: long}, 70, 40)
	slab := ""
	for _, l := range checkGeometry(t, n) {
		l = strings.TrimSpace(strings.Trim(strings.TrimSpace(l), "│"))
		if len(l) >= 4 && strings.Contains(long, l) {
			slab += l
		}
	}
	if slab != long {
		t.Fatalf("panel command clipped: %q", slab)
	}
	short := shareModel(t, "en", Share{Command: testCommand}, 80, 5)
	if lines := checkGeometry(t, short); strings.TrimSpace(lines[1]) != testCommand {
		t.Fatalf("short terminal hid the command: %q", lines)
	}
}

// TestShareHelperListSanitized: with show_helpers on, names and
// fingerprints are listed; terminal and bidirectional controls never reach
// the screen even though configuration already validates names.
func TestShareHelperListSanitized(t *testing.T) {
	fingerprint := "SHA256:" + strings.Repeat("A", 43)
	hostile := "ali\x1b[31mce\u202egnp.exe\u2066x\u2069\u200f\n\u2028\u0085\x07"
	m := shareModel(t, "en", Share{Command: testCommand, Helpers: []Helper{{hostile, fingerprint}, {"bob", fingerprint + "\x1b]52;c;aGk=\x07"}}}, 160, 40)
	out := strings.Join(checkGeometry(t, m), "\n")
	if !strings.Contains(out, "ali[31mcegnp.exex") || !strings.Contains(out, "bob") || !strings.Contains(out, "SHA256:AAAA") {
		t.Fatal("helpers or fingerprints missing")
	}
	frame := m.Frame()
	for _, bad := range []string{"\x1b[31m", "\x1b]52", "\u202e", "\u2066", "\u2069", "\u200f", "\u2028", "\u0085", "\x07"} {
		if strings.Contains(frame, bad) {
			t.Fatalf("control %q reached the frame", bad)
		}
	}
	zh := shareModel(t, "zh-CN", Share{Command: testCommand, Helpers: []Helper{{"小王", fingerprint}}}, 160, 40)
	if !strings.Contains(zh.Render(), "可连接    小王") {
		t.Fatal("zh helper row")
	}
}

// TestShareHelperListBounded: a long list never pushes the panel content off
// the screen; the remainder is summarized.
func TestShareHelperListBounded(t *testing.T) {
	var helpers []Helper
	for i := range 20 {
		helpers = append(helpers, Helper{Name: "helper" + string(rune('a'+i)), Fingerprint: "SHA256:fp"})
	}
	m := shareModel(t, "en", Share{Command: testCommand, Helpers: helpers}, 160, 40)
	out := strings.Join(checkGeometry(t, m), "\n")
	if !strings.Contains(out, "helpera") || !strings.Contains(out, "helperb") || strings.Contains(out, "helperc") || !strings.Contains(out, "18 more") {
		t.Fatal("bounded helper list")
	}
}

// TestFrameCommandProminentNoClipboard: the command sits on the bright slab;
// a frame never writes the clipboard or any title/OSC sequence.
func TestFrameCommandProminentNoClipboard(t *testing.T) {
	m := shareModel(t, "en", Share{Command: testCommand}, 160, 40)
	frame := m.Frame()
	if !strings.Contains(frame, sgr(true, rgb{190, 255, 235}, cSlab)+testCommand) {
		t.Fatal("command not on the slab")
	}
	if strings.Contains(frame, "\x1b]") || strings.Contains(frame, "\x1bP") {
		t.Fatal("frame contains an OSC/DCS sequence")
	}
	checkControls(t, frame)
}

func waitingModel(language string, w, h int, snap metrics.Snapshot) *Model {
	m := NewModel(activity.NewStore())
	m.Language = language
	m.SetShare(Share{Command: testCommand})
	m.SetMetrics(snap, metrics.Rate{}, nil)
	m.Resize(w, h)
	return m
}

func TestWaitingStartsWhenCommandIsReady(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en"} {
		m := shareModel(t, lang, Share{}, 120, 30)
		txt := textFor(lang)
		start := time.Unix(1000, 0)
		m.SetMetrics(metrics.Snapshot{}, metrics.Rate{}, nil)
		m.Tick(start)
		checkPending := func(want string) {
			t.Helper()
			out := strings.Join(checkGeometry(t, m), "\n")
			if !strings.Contains(out, want) {
				t.Fatalf("%s missing %q", lang, want)
			}
			for _, bad := range []string{txt.waiting, txt.domoWaiting, txt.domoWaiting2, txt.autoSwitch, strings.TrimSpace(txt.copy), txt.waitFooter, txt.connHint, "00:08"} {
				if strings.Contains(out, bad) {
					t.Fatalf("%s premature %q", lang, bad)
				}
			}
			m.Apply(Input{Text: "c"})
			if _, ok := m.TakeCopy(); ok || len(m.geometry().copies) != 0 {
				t.Fatal("copy enabled before command")
			}
		}
		checkPending(txt.connecting)
		m.SetMetrics(metrics.Snapshot{Connected: true}, metrics.Rate{}, nil)
		m.Tick(start.Add(8 * time.Second))
		checkPending(txt.connWaiting)
		if !strings.Contains(m.Render(), txt.preparing) {
			t.Fatal("missing preparation status")
		}
		m.SetShare(Share{HasSessionID: true})
		checkPending(txt.gatewayPending)
		m.Resize(100, 10)
		checkPending(txt.gatewayPending)
		m.SetShare(Share{HasSessionID: true, GatewayFailed: true})
		checkPending(txt.gatewayFailed)
		m.Resize(120, 30)
		checkPending(txt.gatewayFailed)
		if strings.Contains(m.Render(), txt.connWaiting) || !strings.Contains(m.Render(), txt.domoFailed) {
			t.Fatal("gateway failure misreported as a pending session")
		}
		m.SetShare(Share{HasSessionID: true, Command: testCommand})
		for _, elapsed := range []time.Duration{0, 2 * time.Second} {
			m.Tick(start.Add(9*time.Second + elapsed))
			out := m.Render()
			want := txt.waiting + fmt.Sprintf(txt.waited, clock(elapsed))
			if !strings.Contains(out, want) || !strings.Contains(out, txt.waitFooter) {
				t.Fatalf("%s incorrect wait time or missing copy hint", lang)
			}
		}
	}
}

// TestWaitingPage: until a helper connects and before any activity, the
// view is the centered waiting page with Domo and the command; clicking the
// command or its button, or pressing C, asks to copy it.
func TestWaitingPage(t *testing.T) {
	m := waitingModel("zh-CN", 120, 40, metrics.Snapshot{Connected: true})
	out := strings.Join(checkGeometry(t, m), "\n")
	for _, want := range []string{"等待协助方连接", "准备好啦，就等协助方连进来。", testCommand, "复制命令", "▀"} {
		if !strings.Contains(out, want) {
			t.Fatalf("waiting page lacks %q", want)
		}
	}
	g := m.geometry()
	if g.page != pageWaiting || len(g.copies) != 2 {
		t.Fatalf("waiting geometry %+v", g)
	}
	for _, r := range g.copies {
		m.Apply(Input{Mouse: true, X: r.x + r.w/2, Y: r.y})
		if cmd, ok := m.TakeCopy(); !ok || cmd != testCommand {
			t.Fatalf("click at %+v did not ask to copy", r)
		}
	}
	m.Apply(Input{Text: "c"})
	if _, ok := m.TakeCopy(); !ok {
		t.Fatal("C did not ask to copy")
	}
	m.Apply(Input{Text: "c", Paste: true})
	if _, ok := m.TakeCopy(); ok {
		t.Fatal("pasted c asked to copy")
	}
	if !m.StopInput(Input{Mouse: true, X: g.stop.x, Y: g.stop.y}) || m.StopInput(Input{Mouse: true, X: g.copies[0].x, Y: g.copies[0].y}) {
		t.Fatal("stop region")
	}
	connecting := waitingModel("en", 120, 40, metrics.Snapshot{})
	if !strings.Contains(connecting.Render(), "Connecting to the platform") {
		t.Fatal("connecting page")
	}
	connected := waitingModel("en", 120, 40, metrics.Snapshot{Connected: true, Channels: 1})
	if connected.geometry().page != pageActivity {
		t.Fatal("a connected helper must open the activity page")
	}
}

// TestCopyFeedbackAndSearch: the button reports the outcome for a while; C
// while searching is search text, not a copy.
func TestCopyFeedbackAndSearch(t *testing.T) {
	m := shareModel(t, "en", Share{Command: testCommand}, 160, 40)
	now := time.Unix(1000, 0)
	m.Tick(now)
	for r, want := range map[CopyResult]string{Copied: "✓ Copied", CopiedViaTerminal: "Asked the terminal to copy", CopyFailed: "Copy failed"} {
		m.SetCopyResult(r)
		if !strings.Contains(m.Render(), want) {
			t.Fatalf("feedback %q missing", want)
		}
	}
	m.Tick(now.Add(copyFeedback + time.Second))
	if !strings.Contains(m.Render(), "Copy command") {
		t.Fatal("feedback did not expire")
	}
	m.Apply(Input{Text: "/"})
	m.Apply(Input{Text: "c"})
	if _, ok := m.TakeCopy(); ok || m.Panes[m.Focus].Filter != "c" {
		t.Fatal("C while searching")
	}
}

// TestEveryPageFitsEverySize: all pages fill exactly the terminal in both
// languages, emit only owned controls, and keep stop and copy regions on
// screen.
func TestEveryPageFitsEverySize(t *testing.T) {
	s := activity.NewStore()
	populate(t, s, 6)
	s.TryPublish(activity.Event{Kind: activity.Chunk, ExecutionID: "1", Stream: "stderr", Data: "boom\nmore"})
	s.TryPublish(activity.Event{Kind: activity.FileResult, Operation: "open", Direction: "upload", Path: "/very/long/" + strings.Repeat("目录/", 40) + "file.txt", Bytes: 1 << 20, Result: "completed"})
	snaps := []metrics.Snapshot{{}, {Connected: true}, {Connected: true, Channels: 1}}
	for _, language := range []string{"en", "zh-CN"} {
		for _, w := range []int{1, 7, 20, 44, 59, 60, 79, 80, 100, 131, 132, 160, 220} {
			for _, h := range []int{5, 9, 14, 19, 20, 24, 29, 30, 36, 50} {
				for i, snap := range snaps {
					store := s
					if i < 2 {
						store = activity.NewStore()
					}
					m := NewModel(store)
					m.Language = language
					m.Account = "alice"
					m.SetShare(Share{Command: testCommand, Helpers: []Helper{{"alice", "SHA256:x"}}})
					m.SetMetrics(snap, metrics.Rate{Valid: true, Received: 2048}, []metrics.Rate{{Valid: true, Received: 2048}, {}})
					drain(m)
					m.Resize(w, h)
					checkGeometry(t, m)
					checkControls(t, m.Frame())
					g := m.geometry()
					for _, r := range append(g.copies, g.stop) {
						if r.w > 0 && (r.x < 0 || r.y < 0 || r.x+r.w > m.Width || r.y+r.h > m.Height) {
							t.Fatalf("%dx%d region %+v off screen", w, h, r)
						}
					}
				}
			}
		}
	}
}

// TestStopRegionFollowsLayout: the stop control moves with the page, and a
// press inside it stops while presses elsewhere never do.
func TestStopRegionFollowsLayout(t *testing.T) {
	for _, size := range [][2]int{{80, 10}, {100, 40}, {160, 46}} {
		m := shareModel(t, "en", Share{Command: testCommand}, size[0], size[1])
		g := m.geometry()
		if g.stop.w == 0 {
			t.Fatalf("%v: no stop control", size)
		}
		line := strings.Split(m.Render(), "\r\n")[g.stop.y]
		if !strings.Contains(CellSlice(line, g.stop.x, g.stop.w), "Stop") {
			t.Fatalf("%v: stop region %+v over %q", size, g.stop, CellSlice(line, g.stop.x, g.stop.w))
		}
		if !m.StopInput(Input{Mouse: true, X: g.stop.x + 1, Y: g.stop.y}) {
			t.Fatalf("%v: press on stop did not stop", size)
		}
		if m.StopInput(Input{Mouse: true, X: g.stop.x + 1, Y: g.stop.y, Wheel: 3}) || m.StopInput(Input{Mouse: true, X: 0, Y: m.Height - 1}) {
			t.Fatalf("%v: wheel or other press stopped", size)
		}
	}
}

type shareSequence struct{ calls atomic.Int32 }

func (s *shareSequence) Share() Share {
	if s.calls.Add(1) < 3 {
		return Share{}
	}
	return Share{Command: testCommand}
}

// TestRuntimePollsShare: the live view picks up the command once the
// target learns it, and writes no clipboard sequence unasked.
func TestRuntimePollsShare(t *testing.T) {
	terminal := newFakeTerminal()
	source := &shareSequence{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{Store: activity.NewStore(), Stop: cancel, Open: func() (Terminal, error) { return terminal, nil }, Share: source, Language: "en", Account: "tester"})
	}()
	for {
		terminal.mu.Lock()
		out := terminal.output.String()
		terminal.mu.Unlock()
		if strings.Contains(out, testCommand) {
			if !strings.Contains(out, "Waiting for the platform") || strings.Contains(out, "\x1b]52") {
				t.Fatal("runtime share frames")
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("command never rendered")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
}

// TestRuntimeCopy: C copies through the configured copier with exactly the
// command; without a clipboard tool the terminal is asked once with OSC 52.
func TestRuntimeCopy(t *testing.T) {
	for _, noTool := range []bool{false, true} {
		terminal := newFakeTerminal()
		var mu sync.Mutex
		var got []string
		copier := func(_ context.Context, text string) error {
			mu.Lock()
			got = append(got, text)
			mu.Unlock()
			if noTool {
				return errNoClipboardTool
			}
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Config{Store: activity.NewStore(), Stop: cancel, Open: func() (Terminal, error) { return terminal, nil }, Share: staticShare{}, Language: "en", Account: "tester", Copy: copier})
		}()
		<-terminal.opened
		terminal.input <- []byte("c")
		want := "Copied"
		if noTool {
			want = "Asked the terminal"
		}
		for {
			terminal.mu.Lock()
			out := terminal.output.String()
			terminal.mu.Unlock()
			if strings.Contains(out, want) {
				if noTool != strings.Contains(out, osc52(testCommand)) || strings.Count(out, "\x1b]52") > 1 {
					t.Fatalf("noTool=%v OSC 52 use", noTool)
				}
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("noTool=%v: copy feedback never shown", noTool)
			case <-time.After(10 * time.Millisecond):
			}
		}
		mu.Lock()
		if len(got) != 1 || got[0] != testCommand {
			t.Fatalf("copied %q", got)
		}
		mu.Unlock()
		cancel()
		<-done
	}
}

type staticShare struct{}

func (staticShare) Share() Share { return Share{Command: testCommand} }

// TestProjectFooter: every page ends with the open-source footer, its link
// is the clickable region, and a click asks to open only the project page.
func TestProjectFooter(t *testing.T) {
	cases := []*Model{
		waitingModel("zh-CN", 120, 40, metrics.Snapshot{Connected: true}),
		shareModel(t, "en", Share{Command: testCommand}, 160, 40),
		shareModel(t, "zh-CN", Share{Command: testCommand}, 80, 12),
	}
	for _, m := range cases {
		lines := checkGeometry(t, m)
		last := lines[len(lines)-1]
		g := m.geometry()
		if !strings.Contains(last, project.RepoURL) || CellSlice(last, g.repo.x, g.repo.w) != project.RepoURL || g.repo.y != m.Height-1 {
			t.Fatalf("%v page footer %q region %+v", g.page, last, g.repo)
		}
		m.Apply(Input{Mouse: true, X: g.repo.x, Y: g.repo.y, Wheel: 3})
		if m.TakeRepo() {
			t.Fatal("wheel opened the project page")
		}
		m.Apply(Input{Mouse: true, X: g.repo.x + 2, Y: g.repo.y})
		if !m.TakeRepo() || m.TakeRepo() {
			t.Fatal("click did not ask to open the project page exactly once")
		}
	}
	tiny := shareModel(t, "en", Share{Command: testCommand}, 80, 8)
	if strings.Contains(tiny.Render(), project.RepoURL) || tiny.geometry().repo.w != 0 {
		t.Fatal("tiny terminal must keep its rows for activity")
	}
}

// TestRuntimeOpensProjectPage: a click on the footer link opens exactly the
// project page through the configured browser.
func TestRuntimeOpensProjectPage(t *testing.T) {
	terminal := newFakeTerminal()
	opened := make(chan string, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{Store: activity.NewStore(), Stop: cancel, Open: func() (Terminal, error) { return terminal, nil }, Share: staticShare{}, Language: "en", Account: "tester",
			Browse: func(_ context.Context, url string) error { opened <- url; return nil }})
	}()
	<-terminal.opened
	m := shareModel(t, "en", Share{Command: testCommand}, 80, 10)
	g := m.geometry()
	terminal.input <- []byte(fmt.Sprintf("\x1b[<0;%d;%dM", g.repo.x+3, g.repo.y+1))
	select {
	case url := <-opened:
		if url != project.RepoURL {
			t.Fatalf("opened %q", url)
		}
	case <-ctx.Done():
		t.Fatal("project page never opened")
	}
	cancel()
	<-done
}
