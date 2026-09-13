package tui

import (
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/rivo/uniseg"
	"strings"
	"testing"
)

func TestNarrowUnicodeResizeAndHorizontal(t *testing.T) {
	for _, text := range []string{"中文 cafe\u0301 🌍", "\tlong text", "combining e\u0301", "👩‍🔬 family 👨‍👩‍👧"} {
		for w := 1; w < 20; w++ {
			for x := 0; x < 20; x++ {
				s := CellSlice(text, x, w)
				if uniseg.StringWidth(s) != w {
					t.Fatalf("%q width=%d got=%d", s, w, uniseg.StringWidth(s))
				}
			}
		}
	}
	s := activity.NewStore()
	s.TryPublish(activity.Event{Kind: activity.Started, Command: "中文\x1b]52;c;hidden\a cafe\u0301"})
	m := NewModel(s)
	drain(m)
	for _, w := range []int{1, 5, 20, 59, 60, 80, 200} {
		m.Resize(w, 8)
		for _, line := range strings.Split(m.Render(), "\r\n") {
			if uniseg.StringWidth(line) != w {
				t.Fatal(w, line, uniseg.StringWidth(line))
			}
			if strings.Contains(line, "hidden") {
				t.Fatal("control payload")
			}
		}
	}
	before := m.Render()
	m.Apply(Input{Key: "right"})
	if m.Render() == before {
		t.Fatal("horizontal")
	}
}
func TestExpandedRowsAndStableFocus(t *testing.T) {
	s := activity.NewStore()
	s.TryPublish(activity.Event{Kind: activity.Started, Command: "first\nsecond"})
	m := NewModel(s)
	drain(m)
	if !strings.Contains(m.Render(), "first | second") {
		t.Fatal("collapsed")
	}
	m.Apply(Input{Key: "enter"})
	if strings.Contains(m.Render(), "first | second") {
		t.Fatal("expand")
	}
	m.Apply(Input{Key: "tab"})
	m.Resize(15, 8)
	if m.Focus != Files || !strings.Contains(m.Render(), "Files") {
		t.Fatal("focus")
	}
}
