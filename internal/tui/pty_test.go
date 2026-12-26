package tui

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
)

func ptyEvent(t *testing.T, m *Model, id string, kind activity.Kind, data string) {
	t.Helper()
	if !m.Store.TryPublish(activity.Event{Kind: kind, ExecutionID: id, PTY: true, Stream: "stdout", Data: data}) {
		t.Fatal("publish")
	}
	drain(m)
}

func ptyLines(m *Model) []string {
	var lines []string
	for _, r := range m.Rows {
		if r.stream == "pty" {
			_, data, _ := strings.Cut(r.Text, "\n")
			lines = append(lines, data)
		}
	}
	return lines
}

func TestPTYLinesIndependentOfReads(t *testing.T) {
	raw := "echo 测试\r\n\r\nwrong\rnew\x1b[K\r\nabc\bD\x1b[2DXY\r\n\x1b]52;c;hidden\r\n\a% "
	want := []string{"echo 测试", "", "new", "aXY", "% "}
	for _, step := range []int{1, 3, 8, len(raw)} {
		m := NewModel(activity.NewStore())
		ptyEvent(t, m, "a", activity.Started, "")
		for i := 0; i < len(raw); i += step {
			ptyEvent(t, m, "a", activity.Chunk, raw[i:min(i+step, len(raw))])
		}
		if got := ptyLines(m); !reflect.DeepEqual(got, want) {
			t.Fatalf("read size %d: %q", step, got)
		}
		if !strings.Contains(m.Render(), "echo 测试") || strings.Contains(m.Render(), "hidden") {
			t.Fatal("broken echo or leaked control")
		}
		checkControls(t, m.Frame())
	}
}

func TestPTYLiveLinesKeepTheirStreamAndAnchor(t *testing.T) {
	m := NewModel(activity.NewStore())
	for _, id := range []string{"a", "b"} {
		ptyEvent(t, m, id, activity.Started, "")
		ptyEvent(t, m, id, activity.Chunk, id)
	}
	m.Scroll(Commands, 1)
	p := &m.Panes[Commands]
	anchor := p.AnchorSeq
	p.Expanded[anchor] = true
	ptyEvent(t, m, "a", activity.Chunk, "1\r")
	ptyEvent(t, m, "b", activity.Chunk, "2\n")
	ptyEvent(t, m, "a", activity.Chunk, "\nnext\nlast")
	if got := ptyLines(m); !reflect.DeepEqual(got, []string{"a1", "b2", "next", "last"}) || p.AnchorSeq != anchor || !p.Expanded[anchor] || p.Unread != 2 {
		t.Fatal(got, p)
	}
	ptyEvent(t, m, "b", activity.Chunk, strings.Repeat("界", MaxRowText))
	r := m.Rows[len(m.Rows)-1]
	if !r.Truncated || len(r.Text) > MaxRowText {
		t.Fatal("unbounded line")
	}
	ptyEvent(t, m, "b", activity.Chunk, "\r\x1b[2Kok\n")
	if r := m.Rows[len(m.Rows)-1]; r.Truncated || !strings.HasSuffix(r.Text, "\nok") {
		t.Fatal("redraw failed")
	}
	total := 0
	for _, r := range m.Rows {
		total += rowBytes(r)
	}
	if total != m.RetainedBytes() {
		t.Fatal("retention accounting")
	}
}

func TestPTYFilterAndEviction(t *testing.T) {
	m := NewModel(activity.NewStore())
	ptyEvent(t, m, "a", activity.Started, "")
	m.Scroll(Commands, 0)
	m.SetFilter(Commands, "match")
	ptyEvent(t, m, "a", activity.Chunk, "mat")
	ptyEvent(t, m, "a", activity.Chunk, "ch")
	if m.Panes[Commands].Unread != 1 {
		t.Fatal("missed partial match")
	}
	ptyEvent(t, m, "a", activity.Chunk, "\r\x1b[Khide")
	if m.Panes[Commands].Unread != 0 {
		t.Fatal("stale partial match")
	}
	ptyEvent(t, m, "a", activity.Chunk, "\n"+strings.Repeat("\n", MaxRows-1))
	ptyEvent(t, m, "a", activity.Chunk, "next")
	if len(m.Rows) != MaxRows || m.ViewEvicted == 0 || !strings.HasSuffix(m.Rows[MaxRows-1].Text, "\nnext") {
		t.Fatal("lost terminal state across eviction")
	}
}
