package tui

import (
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"reflect"
	"strings"
	"testing"
)

func TestKeyMouseEquivalenceAndGlobalStop(t *testing.T) {
	s := activity.NewStore()
	populate(t, s, 15)
	a, b := NewModel(s), NewModel(s)
	a.Resize(80, 10)
	b.Resize(80, 10)
	drain(a)
	drain(b)
	a.Apply(Input{Key: "pageup"})
	b.Apply(Input{Mouse: true, X: 4, Y: 4, Wheel: -a.bodyHeight(Commands)})
	if !reflect.DeepEqual(a.Panes, b.Panes) {
		t.Fatal("scroll")
	}
	a.Apply(Input{Key: "enter"})
	b.Apply(Input{Mouse: true, X: 4, Y: 2})
	if !reflect.DeepEqual(a.Panes, b.Panes) {
		t.Fatal("expand")
	}
	a.Apply(Input{Key: "end"})
	b.Apply(Input{Mouse: true, X: 4, Y: 1})
	if !reflect.DeepEqual(a.Panes, b.Panes) {
		t.Fatal("end")
	}
	for _, pane := range []Pane{Commands, Files} {
		a.Focus = pane
		a.Searching = true
		if !a.StopInput(Input{Key: "stop"}) || !a.StopInput(Input{Mouse: true, X: 70, Y: 0}) {
			t.Fatal("stop")
		}
	}
}
func TestSplitLocalDecoderAndBound(t *testing.T) {
	var d Decoder
	var got []Input
	data := []byte("\x1b[A\x1b[6~\x1b[21~\x1b[<0;4;3M中文\x03")
	for _, b := range data {
		d.Feed([]byte{b}, func(i Input) { got = append(got, i) })
	}
	want := []Input{{Key: "up"}, {Key: "pagedown"}, {Key: "stop"}, {Mouse: true, X: 3, Y: 2}, {Text: "中"}, {Text: "文"}, {Key: "stop"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	d.Feed(make([]byte, 10000), func(Input) {})
	if d.n > 64 {
		t.Fatal("bounds")
	}
}

func TestMouseStopRegionRejectsNavigation(t *testing.T) {
	m := NewModel(activity.NewStore())
	m.Resize(80, 10)
	for _, in := range []Input{{Mouse: true, X: 70, Y: 0, Wheel: -3}, {Mouse: true, X: 70, Y: 0, Wheel: 3}, {Mouse: true, X: 4, Y: 0}, {Mouse: true, X: 80, Y: 0}, {Mouse: true, X: -1, Y: 0}, {Mouse: true, X: 70, Y: 1}} {
		if m.StopInput(in) {
			t.Fatal("navigation stopped session", in)
		}
	}
	if !m.StopInput(Input{Mouse: true, X: 70, Y: 0}) {
		t.Fatal("stop click")
	}
	var d Decoder
	calls := 0
	d.Feed([]byte("\x1b[<0;70;1m"), func(Input) { calls++ })
	if calls != 0 {
		t.Fatal("mouse release is not a stop press")
	}
}

func TestBracketedPasteIsBoundedDataOnly(t *testing.T) {
	for _, chunk := range []int{1, 2, 7, 64} {
		var d Decoder
		s := activity.NewStore()
		populate(t, s, 20)
		m := NewModel(s)
		drain(m)
		before := m.Panes
		raw := []byte("\x1b[200~qec/\x1b[A\x1b[<0;70;1M\t\r中文\x1b[201~")
		var pasted strings.Builder
		for i := 0; i < len(raw); i += chunk {
			d.Feed(raw[i:min(i+chunk, len(raw))], func(in Input) {
				if m.StopInput(in) {
					t.Fatal("paste caused stop", in)
				}
				if in.Paste {
					pasted.WriteString(in.Text)
				}
				m.Apply(in)
			})
		}
		if m.Searching || m.Focus != Commands || m.Panes[0].AnchorSeq != before[0].AnchorSeq || m.Panes[0].ExpandAll || len(m.Panes[0].Expanded) > 0 || pasted.String() != "qec/中文" {
			t.Fatal("paste executed view intent", pasted.String())
		}
		m.Searching = true
		d.Feed([]byte("\x1b[200~qec中文\x1b[201~"), func(in Input) { m.Apply(in) })
		if m.Panes[0].Filter != "qec中文" {
			t.Fatal("paste search data")
		}
		stop := 0
		d.Feed([]byte("\x1b[200~\x03\x1b[21~\x1b[201~"), func(in Input) {
			if m.StopInput(in) {
				stop++
			}
		})
		if stop != 2 {
			t.Fatal("emergency stop suppressed")
		}
	}
}

func TestEmergencyStopInterruptsMalformedLocalPrefix(t *testing.T) {
	for _, prefix := range []string{"\x1b[12", "\x1b]unfinished", "\xe2\x80"} {
		for _, stop := range []string{"\x03", "\x1b[21~"} {
			var d Decoder
			stops := 0
			d.Feed([]byte(prefix+stop), func(in Input) {
				if in.Key == "stop" {
					stops++
				}
			})
			if stops != 1 {
				t.Fatal("emergency swallowed", prefix, stop, stops)
			}
		}
	}
}
