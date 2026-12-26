package controller

import (
	"unicode"
	"unicode/utf8"
)

// Sanitizer is a single-owner incremental display parser. It never emits raw
// terminal controls or accumulates control payloads. Its zero value is ready.
// Feed consumes every byte even when its caller discards the returned text.
type Sanitizer struct {
	state     uint8
	pending   [utf8.UTFMax]byte
	n         int
	discarded uint64
	param     int // bounded single CSI parameter, -1 for unsupported forms
}

const (
	textState uint8 = iota
	escapeState
	intermediateState
	csiState
	stringState
	stringEscapeState
)

// PendingBytes reports the only retained untrusted bytes (an incomplete rune).
func (s *Sanitizer) PendingBytes() int { return s.n }

// Discarded reports suppressed code points, saturating rather than wrapping.
func (s *Sanitizer) Discarded() uint64 { return s.discarded }
func (s *Sanitizer) drop() {
	if s.discarded != ^uint64(0) {
		s.discarded++
	}
}

// SuppressUntilBoundary is used after a missing stream prefix. It deliberately
// hides an ambiguous tail until BEL/ST or a new independently identified stream.
func (s *Sanitizer) SuppressUntilBoundary() { s.state = stringState; s.n = 0 }

// LineEdit describes a local edit to a single display line.
type LineEdit uint8

const (
	// LineHome returns to the start of the line.
	LineHome LineEdit = iota
	// LineLeft and LineRight move within the bounded line.
	LineLeft
	LineRight
	// LineErase clears from the cursor (0) or the entire line (2).
	LineErase
)

func (s *Sanitizer) rune(r rune, emit func(rune), edit func(LineEdit, int)) {
	// C1 controls are recognized both as raw bytes and decoded UTF-8.
	switch r {
	case 0x1b:
		if s.state == stringState || s.state == stringEscapeState {
			s.state = stringEscapeState
		} else {
			s.state = escapeState
		}
		s.drop()
		return
	case 0x9c:
		s.state = textState
		s.drop()
		return
	case 0x90, 0x98, 0x9d, 0x9e, 0x9f:
		s.state = stringState
		s.drop()
		return
	case 0x9b:
		if s.state != stringState && s.state != stringEscapeState {
			s.state, s.param = csiState, 0
		}
		s.drop()
		return
	case 7:
		if s.state == stringState || s.state == stringEscapeState {
			s.state = textState
		}
		s.drop()
		return
	}
	switch s.state {
	case stringState:
		s.drop()
		return
	case stringEscapeState:
		s.drop()
		if r == '\\' {
			s.state = textState
		} else {
			s.state = stringState
		}
		return
	case escapeState:
		s.drop()
		switch r {
		case '[':
			s.state, s.param = csiState, 0
		case ']', 'P', 'X', '^', '_':
			s.state = stringState
		default:
			if r >= 0x20 && r <= 0x2f {
				s.state = intermediateState
			} else {
				s.state = textState
			}
		}
		return
	case intermediateState:
		s.drop()
		if r < 0x20 || r > 0x2f {
			s.state = textState
		}
		return
	case csiState:
		s.drop()
		if r >= 0x40 && r <= 0x7e {
			s.state = textState
			if edit != nil && s.param >= 0 {
				switch r {
				case 'K':
					if s.param == 0 || s.param == 2 {
						edit(LineErase, s.param)
					}
				case 'C':
					edit(LineRight, max(1, s.param))
				case 'D':
					edit(LineLeft, max(1, s.param))
				case 'G':
					edit(LineHome, 0)
					edit(LineRight, max(0, s.param-1))
				}
			}
		} else if r >= '0' && r <= '9' && s.param >= 0 && s.param < 1000 {
			s.param = s.param*10 + int(r-'0')
		} else {
			s.param = -1
		}
		return
	}
	if edit != nil {
		switch r {
		case '\r':
			edit(LineHome, 0)
		case '\b':
			edit(LineLeft, 1)
		}
	}
	if r == '\n' || r == '\t' {
		emit(r)
		return
	}
	if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
		s.drop()
		return
	}
	emit(r)
}

// Feed emits safe UTF-8 incrementally without modifying p. Invalid encodings
// become ASCII question marks; raw C1 bytes are consumed as controls.
func (s *Sanitizer) Feed(p []byte, emit func(rune)) {
	s.FeedLine(p, emit, nil)
}

// FeedLine also reports a small allowlist of horizontal line edits. String
// payloads (including OSC and DCS) are discarded before either callback.
func (s *Sanitizer) FeedLine(p []byte, emit func(rune), edit func(LineEdit, int)) {
	for len(p) > 0 || s.n > 0 {
		if s.n > 0 {
			for !utf8.FullRune(s.pending[:s.n]) && len(p) > 0 {
				s.pending[s.n] = p[0]
				s.n++
				p = p[1:]
			}
			if !utf8.FullRune(s.pending[:s.n]) {
				return
			}
			raw := s.pending[0]
			r, n := utf8.DecodeRune(s.pending[:s.n])
			copy(s.pending[:], s.pending[n:s.n])
			s.n -= n
			if r == utf8.RuneError && n == 1 {
				r = '?'
				if raw >= 0x80 && raw <= 0x9f {
					r = rune(raw)
				}
			}
			s.rune(r, emit, edit)
			continue
		}
		b := p[0]
		if b >= 0x80 && b <= 0x9f {
			p = p[1:]
			s.rune(rune(b), emit, edit)
			continue
		}
		if !utf8.FullRune(p) {
			s.n = copy(s.pending[:], p)
			return
		}
		r, n := utf8.DecodeRune(p)
		p = p[n:]
		if r == utf8.RuneError && n == 1 {
			r = '?'
		}
		s.rune(r, emit, edit)
	}
}

// Finish marks an incomplete text rune invalid. Unterminated controls stay
// suppressed to EOF; Finish resets state for a new independently owned stream.
func (s *Sanitizer) Finish(emit func(rune)) {
	for s.n > 0 {
		s.n--
		s.rune('?', emit, nil)
	}
	s.state = textState
}
