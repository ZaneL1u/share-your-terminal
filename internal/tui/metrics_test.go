package tui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
)

func TestMetricsUnknownStaysMissing(t *testing.T) {
	if rateText(metrics.Rate{}, false) != "—" || rateText(metrics.Rate{Received: 5}, true) != "—" {
		t.Fatal("unknown rate shown as a number")
	}
	if got := rateText(metrics.Rate{Valid: true, Received: 125, Sent: 1536}, false); got != "125 B/s" {
		t.Fatal(got)
	}
	if got := rateText(metrics.Rate{Valid: true, Sent: 1536}, true); got != "1.5 KB/s" {
		t.Fatal(got)
	}
	if relayText(metrics.Snapshot{Connected: true}) != "—" || relayText(metrics.Snapshot{RelayPostWrite: metrics.Latency{Valid: true, Duration: time.Millisecond}}) != "—" {
		t.Fatal("relay latency without a measurement")
	}
	if got := relayText(metrics.Snapshot{Connected: true, RelayPostWrite: metrics.Latency{Valid: true, Duration: 231 * time.Millisecond}}); got != "231 ms" {
		t.Fatal(got)
	}
	for v, want := range map[float64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 3 << 20: "3.0 MB", 420 << 10: "420 KB"} {
		if got := humanBytes(v); got != want {
			t.Fatalf("%v: %s want %s", v, got, want)
		}
	}
}

func TestMetricsSparklineScalesPerDirection(t *testing.T) {
	samples := []metrics.Rate{{}, {Valid: true, Received: 100}, {Valid: true, Sent: 100}}
	if g := sparkline(samples, 10, false) + " " + sparkline(samples, 10, true); g != "·█▁ ·▁█" {
		t.Fatal(g)
	}
	if sparkline(samples, 2, false) != "█▁" || sparkline(samples, 0, false) != "" {
		t.Fatal("window not bounded")
	}
}

// TestTitleBadgeStates: the title says the connection state in words.
func TestTitleBadgeStates(t *testing.T) {
	for _, tc := range []struct {
		snap     metrics.Snapshot
		zh, en   string
		hasBadge bool
	}{
		{metrics.Snapshot{}, "正在连接平台", "Connecting to platform", true},
		{metrics.Snapshot{Connected: true}, "等待协助方连接", "Waiting for helper", true},
		{metrics.Snapshot{Connected: true, Channels: 2}, "协助方已连接", "Helper connected", true},
		{metrics.Snapshot{Connected: true, Invalid: true}, "流量计数异常", "Counter overflow", true},
	} {
		for language, want := range map[string]string{"zh-CN": tc.zh, "en": tc.en} {
			m := NewModel(nil)
			m.Language = language
			m.Resize(100, 10)
			m.SetMetrics(tc.snap, metrics.Rate{}, nil)
			title := strings.Split(m.Render(), "\r\n")[0]
			if !strings.Contains(title, "Share Your Terminal") || !strings.Contains(title, want) {
				t.Fatalf("%s title %q want %q", language, title, want)
			}
		}
	}
	m := NewModel(nil)
	m.Resize(100, 10)
	if title := strings.Split(m.Render(), "\r\n")[0]; strings.Contains(title, "Waiting") || !strings.HasSuffix(title, "[ Stop · F10 ]") {
		t.Fatalf("view without metrics %q", title)
	}
}

// TestStatusShowsNoticesOnlyWhenTheyApply: zero counters stay hidden; real
// loss shows on the compact status row and in the session panel border, the
// filter in the pane title, and the traffic summary when nothing else is due.
func TestStatusShowsNoticesOnlyWhenTheyApply(t *testing.T) {
	m := NewModel(nil)
	m.Language = "zh-CN"
	m.Resize(120, 10)
	// The last row is the project footer; the status row sits above it.
	status := func() string { lines := strings.Split(m.Render(), "\r\n"); return lines[len(lines)-2] }
	if strings.Contains(status(), "漏记") || strings.Contains(status(), "已清理") || !strings.Contains(status(), "翻阅") {
		t.Fatalf("idle status %q", status())
	}
	m.SetMetrics(metrics.Snapshot{Connected: true, Received: 1024, Sent: 2048}, metrics.Rate{}, nil)
	for _, want := range []string{"接收 —", "发送 —", "中继延迟 —"} {
		if !strings.Contains(status(), want) {
			t.Fatalf("status %q missing %q", status(), want)
		}
	}
	m.Gap, m.Evicted, m.ViewEvicted = 3, 4, 5
	m.SetFilter(Commands, "ls")
	for _, want := range []string{"漏记 3 条", "较早的 9 条已清理"} {
		if !strings.Contains(status(), want) {
			t.Fatalf("status %q missing %q", status(), want)
		}
	}
	if !strings.Contains(m.Render(), "筛选：ls") {
		t.Fatal("filter not shown in the pane title")
	}
	m.Resize(160, 40)
	if !strings.Contains(m.Render(), "漏记 3 条") {
		t.Fatal("panel view hides data loss")
	}
	m.Resize(120, 10)
	m.Apply(Input{Text: "/"})
	m.Apply(Input{Text: "x"})
	if !strings.Contains(status(), "搜索：x_") {
		t.Fatalf("search status %q", status())
	}
}

// TestFrameGeometryAndOnlyOwnedControls: every size fills exactly the
// terminal, in both languages, and the frame emits only fixed SGR styles.
func TestFrameGeometryAndOnlyOwnedControls(t *testing.T) {
	s := activity.NewStore()
	s.TryPublish(activity.Event{Kind: activity.Started, ExecutionID: "a1b2c3d4", Command: "uname -a"})
	s.TryPublish(activity.Event{Kind: activity.Chunk, ExecutionID: "a1b2c3d4", Stream: "stdout", Data: "Darwin\n"})
	s.TryPublish(activity.Event{Kind: activity.FileOperation, Operation: "open", Direction: "download", Path: "/tmp/中文.log", Bytes: 2048})
	controls := regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	for _, language := range []string{"en", "zh-CN"} {
		for _, w := range []int{1, 7, 20, 59, 60, 80, 200} {
			for _, h := range []int{5, 9, 24} {
				m := NewModel(s)
				m.Language = language
				m.SetShare(Share{Command: testCommand})
				m.SetMetrics(metrics.Snapshot{Connected: true, Channels: 1}, metrics.Rate{Valid: true, Received: 2048}, []metrics.Rate{{Valid: true, Received: 2048}})
				for m.Refresh() {
				}
				m.Resize(w, h)
				checkGeometry(t, m)
				for _, c := range controls.FindAllString(m.Frame(), -1) {
					if c != "\x1b[H" && !strings.HasSuffix(c, "m") {
						t.Fatalf("unexpected control %q", c)
					}
				}
				if plain := controls.ReplaceAllString(m.Frame(), ""); strings.ContainsRune(plain, '\x1b') {
					t.Fatal("stray escape")
				}
			}
		}
	}
	m := NewModel(s)
	for m.Refresh() {
	}
	m.Resize(200, 12)
	if out := m.Render(); !strings.Contains(out, "$ uname -a") || !strings.Contains(out, "#a1b2") || !strings.Contains(out, "Darwin") {
		t.Fatal(out)
	}
	m.Apply(Input{Key: "tab"})
	if out := m.Render(); !strings.Contains(out, "Read  /tmp/中文.log") || !strings.Contains(out, "2.0 KB") {
		t.Fatal(out)
	}
}

// TestMouseFollowsHeaderRows: with the command header shown, clicks land on
// the pane header and rows below it, not on fixed screen rows.
func TestMouseFollowsHeaderRows(t *testing.T) {
	s := activity.NewStore()
	for _, c := range []string{"one", "two", "three"} {
		s.TryPublish(activity.Event{Kind: activity.Started, Command: c})
	}
	m := shareModel(t, "en", Share{Command: testCommand}, 80, 12)
	m.Store = s
	for m.Refresh() {
	}
	top := m.geometry().panes[Commands].frame.y
	if top != 2 || !strings.Contains(strings.Split(m.Render(), "\r\n")[top], "Commands") {
		t.Fatalf("pane header row %d", top)
	}
	m.Apply(Input{Mouse: true, X: 4, Y: 1})
	if m.Panes[Commands].Expanded[m.Rows[0].Seq] {
		t.Fatal("click on the command row expanded an activity row")
	}
	if cmd, ok := m.TakeCopy(); !ok || cmd != testCommand {
		t.Fatal("click on the command row did not ask to copy it")
	}
	m.Apply(Input{Mouse: true, X: 4, Y: top + 1})
	if !m.Panes[Commands].Expanded[m.Rows[0].Seq] || m.Panes[Commands].Expanded[m.Rows[1].Seq] {
		t.Fatal("click did not land on the first row")
	}
	m.Apply(Input{Mouse: true, X: 4, Y: top + 1, Wheel: 1})
	if m.Panes[Commands].AtBottom {
		t.Fatal("wheel did not leave follow")
	}
	m.Apply(Input{Mouse: true, X: 4, Y: top})
	if !m.Panes[Commands].AtBottom {
		t.Fatal("pane header click did not restore follow")
	}
}
