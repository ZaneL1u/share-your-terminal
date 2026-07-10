package tui

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Input is a closed set of local viewing actions. Stop is handled by Runtime
// before its render queue; the model cannot request execution or network RPC.
type Input struct {
	Key         string
	Text        string
	X, Y, Wheel int
	Mouse       bool
	Paste       bool
}

// Decoder bounds incomplete local key/mouse sequences. It never accepts paste
// as a command or synthesizes session authority from observation payloads.
type Decoder struct {
	pending [64]byte
	n       int
	pasting bool
}

// Feed decodes bounded local input fragments and emits typed viewing actions.
// Bracketed paste is tagged as data, except deliberate emergency stop controls.
func (d *Decoder) Feed(p []byte, emit func(Input)) {
	for _, b := range p {
		// Emergency stop cannot be swallowed by an unfinished local escape/rune.
		if b == 3 {
			d.n = 0
			emit(Input{Key: "stop"})
			continue
		}
		if b == 27 && d.n > 0 {
			d.n = 0
		}
		if d.n == len(d.pending) {
			d.n = 0
		}
		d.pending[d.n] = b
		d.n++
		s := string(d.pending[:d.n])
		if d.pending[0] == 27 {
			if d.n == 1 {
				continue
			}
			if s == "\x1b[" || s == "\x1bO" {
				continue
			}
			if d.n >= 3 && s[1] == '[' && s[2] == '<' {
				if b != 'M' && b != 'm' {
					continue
				}
				if b == 'M' && !d.pasting {
					parts := strings.Split(s[3:len(s)-1], ";")
					if len(parts) == 3 {
						v, e := strconv.Atoi(parts[0])
						x, e2 := strconv.Atoi(parts[1])
						y, e3 := strconv.Atoi(parts[2])
						if e == nil && e2 == nil && e3 == nil && x > 0 && y > 0 && x <= 32767 && y <= 32767 {
							wheel := 0
							if v == 64 {
								wheel = -3
							}
							if v == 65 {
								wheel = 3
							}
							if v == 0 || wheel != 0 {
								emit(Input{Mouse: true, X: x - 1, Y: y - 1, Wheel: wheel})
							}
						}
					}
				}
				d.n = 0
				continue
			}
			keys := map[string]string{"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left", "\x1b[5~": "pageup", "\x1b[6~": "pagedown", "\x1b[F": "end", "\x1bOF": "end", "\x1b[4~": "end", "\x1b[1~": "home", "\x1b[H": "home", "\x1b[21~": "stop"}
			if s == "\x1b[200~" {
				d.pasting = true
				d.n = 0
				continue
			}
			if s == "\x1b[201~" {
				d.pasting = false
				d.n = 0
				continue
			}
			if key, ok := keys[s]; ok {
				if !d.pasting || key == "stop" {
					emit(Input{Key: key})
				}
				d.n = 0
				continue
			}
			if b >= 0x40 && b <= 0x7e && d.n >= 3 || d.n == 2 && b != '[' && b != 'O' {
				d.n = 0
			}
			continue
		}
		if !utf8.FullRune(d.pending[:d.n]) {
			continue
		}
		r, n := utf8.DecodeRune(d.pending[:d.n])
		d.n = 0
		if r == utf8.RuneError && n == 1 {
			continue
		}
		key := ""
		switch r {
		case 3:
			key = "stop"
		case 9:
			key = "tab"
		case 10, 13:
			key = "enter"
		case 8, 127:
			key = "backspace"
		default:
			if r >= 32 {
				emit(Input{Text: string(r), Paste: d.pasting})
			}
		}
		if key != "" && (!d.pasting || key == "stop") {
			emit(Input{Key: key})
		}
	}
}

// stopHit is a left press inside the stop control of the current layout.
func stopHit(in Input, stop rect) bool {
	return in.Mouse && in.Wheel == 0 && stop.w > 0 && stop.has(in.X, in.Y)
}

// StopInput is independent of pane focus, filtering and observation backlog.
func (m *Model) StopInput(in Input) bool {
	return in.Key == "stop" || in.Text == "q" && !in.Paste && !m.Searching || stopHit(in, m.geometry().stop)
}

// Apply mutates local view state only. Runtime checks StopInput first.
func (m *Model) Apply(in Input) {
	if in.Paste {
		if m.Searching && in.Text != "" {
			m.SetFilter(m.Focus, m.Panes[m.Focus].Filter+in.Text)
		}
		return
	}
	if in.Mouse {
		m.mouse(in)
		return
	}
	p := &m.Panes[m.Focus]
	if m.Searching {
		switch in.Key {
		case "enter":
			m.Searching = false
		case "backspace":
			_, n := utf8.DecodeLastRuneInString(p.Filter)
			if n > 0 {
				m.SetFilter(m.Focus, p.Filter[:len(p.Filter)-n])
			}
		case "tab":
			m.Searching = false
			m.Focus = 1 - m.Focus
		}
		if in.Text != "" {
			m.SetFilter(m.Focus, p.Filter+in.Text)
		}
		return
	}
	switch in.Key {
	case "tab":
		m.Focus = 1 - m.Focus
	case "up":
		m.Scroll(m.Focus, -1)
	case "down":
		m.Scroll(m.Focus, 1)
	case "pageup":
		m.Scroll(m.Focus, -m.bodyHeight(m.Focus))
	case "pagedown":
		m.Scroll(m.Focus, m.bodyHeight(m.Focus))
	case "home":
		m.Scroll(m.Focus, -MaxRows)
	case "end":
		m.End(m.Focus)
	case "left":
		p.Horizontal = max(0, p.Horizontal-4)
	case "right":
		p.Horizontal = min(MaxRowText, p.Horizontal+4)
	case "enter":
		m.toggle(p.SelectedSeq)
	}
	switch in.Text {
	case "/":
		m.Searching = true
		m.SetFilter(m.Focus, "")
	case "E", "e":
		// One key toggles every row of the pane open or closed.
		p.ExpandAll = !p.ExpandAll
		if !p.ExpandAll {
			clear(p.Expanded)
		}
		if p.AtBottom {
			m.follow(m.Focus)
		}
	case "C", "c":
		m.RequestCopy()
	}
}
func (m *Model) toggle(seq uint64) {
	p := &m.Panes[m.Focus]
	if seq == 0 {
		return
	}
	p.Expanded[seq] = !p.Expanded[seq]
	if !p.Expanded[seq] {
		delete(p.Expanded, seq)
	}
	if p.AtBottom {
		m.follow(m.Focus)
	}
}

// mouse maps a press or wheel step onto the current layout: the copy
// targets, a pane title (restore follow), a pane row (select and expand) or a
// wheel over a pane (scroll it).
func (m *Model) mouse(in Input) {
	g := m.geometry()
	if in.Wheel == 0 && g.repo.has(in.X, in.Y) {
		m.RequestRepo()
		return
	}
	if in.Wheel == 0 {
		for _, r := range g.copies {
			if r.has(in.X, in.Y) {
				m.RequestCopy()
				return
			}
		}
	}
	for pane := Commands; pane <= Files; pane++ {
		pg := g.panes[pane]
		if !pg.visible || !pg.frame.has(in.X, in.Y) {
			continue
		}
		m.Focus = pane
		if in.Wheel != 0 {
			m.Scroll(pane, in.Wheel)
			return
		}
		if in.Y == pg.frame.y {
			m.End(pane)
			return
		}
		if !pg.body.has(in.X, in.Y) {
			return
		}
		p := &m.Panes[pane]
		at := pg.body.y
		for _, r := range m.paneRows(pane) {
			if r.Seq < p.AnchorSeq {
				continue
			}
			n := m.rowLines(r, p)
			if in.Y >= at && in.Y < at+n {
				p.SelectedSeq = r.Seq
				m.toggle(r.Seq)
				return
			}
			at += n
		}
		return
	}
}
