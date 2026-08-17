package mascot

import (
	"bytes"
	"testing"
)

func TestArtIsRectangularAndPosesDiffer(t *testing.T) {
	for _, r := range append(append([]string{}, art[:]...), stride[:]...) {
		if len(r) != Width {
			t.Fatalf("row %q is %d pixels, want %d", r, len(r), Width)
		}
		for i := 0; i < len(r); i++ {
			if r[i] != '.' && colors[r[i]] == (RGB{}) {
				t.Fatalf("pixel %q has no color", r[i])
			}
		}
	}
	idle := bytes.Join(Pixels(Pose{}), nil)
	for _, p := range []Pose{{Blink: true}, {CursorOff: true}, {Step: true}, {Hidden: true}} {
		if bytes.Equal(bytes.Join(Pixels(p), nil), idle) {
			t.Fatalf("pose %+v draws the idle frame", p)
		}
	}
	for _, r := range Pixels(Pose{Hidden: true}) {
		for _, c := range r[HeadCol+1:] {
			if c != '.' {
				t.Fatal("hidden pose shows the head")
			}
		}
	}
	cells := Cells(Pixels(Pose{}))
	if len(cells) != Rows() || len(cells[0]) != Width {
		t.Fatalf("cells %dx%d", len(cells), len(cells[0]))
	}
}
