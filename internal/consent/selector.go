package consent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"time"

	"golang.org/x/term"
)

// ErrNoTerminal reports that no interactive local terminal could be opened or
// put into raw mode. The selector then denies; callers may suggest --yes.
var ErrNoTerminal = errors.New("consent: no interactive terminal")

// keyKind is one decoded selector key. Unknown input decodes to nothing.
type keyKind uint8

const (
	keyToggle keyKind = iota + 1
	keyEnter
	keyRefuse
)

// decoderState carries the only cross-read state: an open bracketed paste.
type decoderState struct{ paste bool }

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
	// maxEscape bounds one escape sequence; longer sequences are ignored.
	maxEscape = 16
	// maxSelectorInput bounds all bytes read by one selector; exceeding denies.
	maxSelectorInput = 4096
	// escapeWait is how long a lone ESC prefix may wait for the rest of a
	// sequence before it is treated as the Esc key.
	escapeWait = 100 * time.Millisecond
)

// decodeKeys is a pure decoder from raw terminal bytes to selector keys.
// Incomplete escape sequences and a split paste-end marker are returned in
// rest unless final is set, in which case an incomplete escape is the Esc key.
// Bracketed paste content is ignored entirely, so pasted text never selects or
// confirms. Unknown keys and sequences, and non-ASCII bytes, are ignored.
func decodeKeys(st decoderState, in []byte, final bool) (keys []keyKind, next decoderState, rest []byte) {
	for i := 0; i < len(in); {
		if st.paste {
			if j := bytes.Index(in[i:], []byte(pasteEnd)); j >= 0 {
				i += j + len(pasteEnd)
				st.paste = false
				continue
			}
			if final {
				return keys, st, nil
			}
			k := partialPrefixSuffix(in[i:], pasteEnd)
			return keys, st, append([]byte(nil), in[len(in)-k:]...)
		}
		c := in[i]
		switch {
		case c == 0x1b:
			kind, n, complete := decodeEscape(in[i:])
			if !complete {
				if !final {
					return keys, st, append([]byte(nil), in[i:]...)
				}
				return append(keys, keyRefuse), st, nil
			}
			switch kind {
			case escapeToggle:
				keys = append(keys, keyToggle)
			case escapeRefuse:
				keys = append(keys, keyRefuse)
			case escapePaste:
				st.paste = true
			}
			i += n
			continue
		case c == '\r' || c == '\n':
			keys = append(keys, keyEnter)
		case c == '\t' || c == 'h' || c == 'l':
			keys = append(keys, keyToggle)
		case c == 'q' || c == 'Q' || c == 3 || c == 4 || c == 0x1a || c == 0x1c:
			// q, Ctrl-C, Ctrl-D, Ctrl-Z and Ctrl-\ all refuse in raw mode.
			keys = append(keys, keyRefuse)
		}
		i++
	}
	return keys, st, nil
}

type escapeKind uint8

const (
	escapeIgnore escapeKind = iota
	escapeToggle
	escapeRefuse
	escapePaste
)

// decodeEscape decodes one sequence starting at ESC. complete is false when
// more bytes are needed; n is the number of bytes consumed when complete.
func decodeEscape(b []byte) (kind escapeKind, n int, complete bool) {
	if len(b) < 2 {
		return escapeIgnore, 0, false
	}
	switch b[1] {
	case '[':
		j := 2
		for ; j < len(b) && j < maxEscape; j++ {
			c := b[j]
			if c >= 0x40 && c <= 0x7e {
				return csiKind(b[2:j], c), j + 1, true
			}
			if c < 0x20 || c > 0x3f {
				// Malformed: drop the prefix and let the byte decode on its own.
				return escapeIgnore, j, true
			}
		}
		if j >= maxEscape {
			return escapeIgnore, j, true
		}
		return escapeIgnore, 0, false
	case 'O':
		if len(b) < 3 {
			return escapeIgnore, 0, false
		}
		if b[2] == 'C' || b[2] == 'D' {
			return escapeToggle, 3, true
		}
		return escapeIgnore, 3, true
	default:
		// A lone Esc key followed by another key: Esc refuses on its own.
		return escapeRefuse, 1, true
	}
}

func csiKind(params []byte, final byte) escapeKind {
	switch final {
	case 'C', 'D':
		if len(params) == 0 || (len(params) >= 3 && params[0] == '1' && params[1] == ';' && digits(params[2:])) {
			return escapeToggle
		}
	case 'Z':
		if len(params) == 0 {
			return escapeToggle
		}
	case '~':
		if string(params) == "200" {
			return escapePaste
		}
	}
	return escapeIgnore
}

func digits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(b) > 0
}

// partialPrefixSuffix returns the length of the longest suffix of b that is a
// proper prefix of marker.
func partialPrefixSuffix(b []byte, marker string) int {
	for k := len(marker) - 1; k > 0; k-- {
		if k <= len(b) && string(b[len(b)-k:]) == marker[:k] {
			return k
		}
	}
	return 0
}

// outcome is the selector state after one key.
type outcome uint8

const (
	pending outcome = iota
	committed
	refusedByKey
)

// applyKey is the pure selector transition. Enter commits the current choice,
// so Enter without a prior toggle commits the initial choice.
func applyKey(selected Decision, k keyKind) (Decision, outcome) {
	switch k {
	case keyToggle:
		if selected == Yes {
			return No, pending
		}
		return Yes, pending
	case keyEnter:
		if selected == Yes {
			return Yes, committed
		}
		return No, committed
	case keyRefuse:
		return No, refusedByKey
	}
	return selected, pending
}

// selectorText is the immutable localized selector copy. initial is the
// choice highlighted before any key; refusal keys always yield No.
type selectorText struct {
	message, no, yes string
	initial          Decision
	// locale and notice feed the rich view; message stays the plain prompt.
	locale, notice string
}

// view draws the selector. plainView is the original text prompt; richView
// is the mascot card. Both only draw: decisions never depend on the view.
type view interface {
	// show draws the current choice (the first call draws the whole prompt).
	show(Decision) error
	// tick redraws an animation frame; nextFrame is when one is due (zero:
	// never).
	tick() error
	nextFrame() time.Time
	// result draws the final choice and ends the prompt; abort ends it
	// without one (EOF, cancellation, read or write failure).
	result(Decision)
	abort()
	close()
}

type plainView struct {
	out   io.Writer
	text  selectorText
	vt    bool
	shown bool
	ended bool
}

func (p *plainView) show(d Decision) error {
	s := renderChoice(p.text, d, p.vt)
	if !p.shown {
		s, p.shown = p.text.message+s, true
	}
	_, err := io.WriteString(p.out, s)
	return err
}
func (p *plainView) tick() error          { return nil }
func (p *plainView) nextFrame() time.Time { return time.Time{} }
func (p *plainView) result(d Decision) {
	_, _ = io.WriteString(p.out, renderChoice(p.text, d, p.vt))
	p.abort()
}
func (p *plainView) abort() {
	if !p.ended {
		p.ended = true
		_, _ = io.WriteString(p.out, "\r\n")
	}
}
func (p *plainView) close() {}

// Rich view thresholds: below them, or without VT output or color, the plain
// prompt is used. NO_COLOR (https://no-color.org) also selects plain text.
const (
	richMinWidth  = 48
	richMinHeight = 18
)

func newView(text selectorText, out *os.File, vt bool, access selectorAccess) view {
	plain := &plainView{out: out, text: text, vt: vt}
	if !vt || access.size == nil || access.env == nil || access.env("NO_COLOR") != "" || access.env("TERM") == "dumb" {
		return plain
	}
	w, h, err := access.size(out)
	if err != nil || w < richMinWidth || h < richMinHeight {
		return plain
	}
	account := ""
	if access.account != nil {
		account = access.account()
	}
	c := richCopyFor(text.locale, text.notice, account)
	if !richFits(c, w, h) {
		return plain
	}
	r := &richView{
		out:  out,
		copy: c,
		mode: colorModeFor(access.env),
		size: func() (int, int) {
			// A failed size read mid-prompt keeps the last known size.
			if nw, nh, err := access.size(out); err == nil && nw > 0 && nh > 0 {
				w, h = nw, nh
			}
			return w, h
		},
		p:     painter{out: out},
		start: time.Now(),
	}
	if writeAll(out, []byte("\x1b[?25l")) != nil {
		return plain
	}
	return r
}

// colorModeFor picks 24-bit color where the terminal says it has it.
func colorModeFor(env func(string) string) colorMode {
	switch env("COLORTERM") {
	case "truecolor", "24bit":
		return colorTrue
	}
	if env("WT_SESSION") != "" || runtime.GOOS == "windows" {
		return colorTrue
	}
	switch env("TERM_PROGRAM") {
	case "iTerm.app", "WezTerm", "ghostty", "vscode", "WarpTerminal", "Hyper", "Tabby":
		return colorTrue
	}
	return color256
}

type richView struct {
	out      io.Writer
	copy     richCopy
	mode     colorMode
	size     func() (int, int)
	p        painter
	selected Decision
	drawn    bool
	start    time.Time
	typedAt  time.Time
	ended    bool
}

func (r *richView) show(d Decision) error {
	if !r.drawn || d != r.selected {
		r.typedAt = time.Now() // the turtle says its new line
	}
	r.selected, r.drawn = d, true
	return r.tick()
}

func (r *richView) tick() error {
	w, h := r.size()
	now := time.Now()
	return r.p.paint(richFrame(r.copy, r.mode, r.selected, w, h, now.Sub(r.start), now.Sub(r.typedAt)), w)
}

func (r *richView) nextFrame() time.Time { return time.Now().Add(frameEvery) }

func (r *richView) result(d Decision) {
	if r.ended {
		return
	}
	r.ended = true
	w, _ := r.size()
	if r.p.paint([]string{richResult(r.copy, r.mode, d == Yes, w)}, w) == nil {
		_ = writeAll(r.out, []byte("\r\n"))
	}
}

func (r *richView) abort() { r.result(No) }

func (r *richView) close() { _ = writeAll(r.out, []byte("\x1b[?25h")) }

// renderChoice draws the selector line. Both states have the same visible
// width, so a carriage return redraws it without clearing; the brackets mark
// the choice even when the terminal ignores escape sequences.
func renderChoice(t selectorText, selected Decision, vt bool) string {
	item := func(label string, on bool) string {
		if !on {
			return "  " + label + "  "
		}
		if vt {
			return "\x1b[1;7m[ " + label + " ]\x1b[0m"
		}
		return "[ " + label + " ]"
	}
	return "\r  " + item(t.yes, selected == Yes) + "  " + item(t.no, selected != Yes) + " "
}

// selectorAccess lets same-package tests observe real owned resources.
type selectorAccess struct {
	localTerminalAccess
	raw  func(int) (*term.State, error)
	read func(context.Context, *os.File, []byte) (int, error)
	// size, env and account choose and fill the rich view.
	size    func(*os.File) (int, int, error)
	env     func(string) string
	account func() string
}

func defaultSelectorAccess() selectorAccess {
	return selectorAccess{
		localTerminalAccess: localTerminalAccess{openTerminal, openTerminalOutput, term.Restore},
		raw:                 enterRaw,
		read:                readSelector,
		size:                func(f *os.File) (int, int, error) { return term.GetSize(int(f.Fd())) },
		env:                 os.Getenv,
		account:             localAccount,
	}
}

// selectDecision runs the raw-mode selector on the local terminal only. It
// never reads process stdin. Every return restores the terminal mode before
// the owned descriptors close, including panics unwinding through it.
func selectDecision(ctx context.Context, text selectorText, access selectorAccess) (decision Decision, err error) {
	if ctx == nil || ctx.Err() != nil {
		return No, refused()
	}
	in, e := access.input()
	if e != nil {
		return No, ErrNoTerminal
	}
	defer in.Close()
	if !term.IsTerminal(int(in.Fd())) {
		return No, ErrNoTerminal
	}
	out, e := access.output()
	if e != nil {
		return No, ErrNoTerminal
	}
	defer out.Close()
	if !term.IsTerminal(int(out.Fd())) {
		return No, ErrNoTerminal
	}
	restoreFile, e := access.input()
	if e != nil {
		return No, ErrNoTerminal
	}
	defer restoreFile.Close()
	if !term.IsTerminal(int(restoreFile.Fd())) {
		return No, ErrNoTerminal
	}
	state, e := access.raw(int(in.Fd()))
	if e != nil {
		return No, ErrNoTerminal
	}
	defer func() {
		if access.restore(int(restoreFile.Fd()), state) != nil {
			decision, err = No, refused()
		}
	}()
	vt, restoreOutput := enableVirtualTerminalOutput(out)
	defer restoreOutput()
	// Keys typed before the question was visible never count.
	discardTypeahead(in)
	selected := text.initial
	v := newView(text, out, vt, access)
	defer v.close()
	if e = v.show(selected); e != nil {
		return No, refused()
	}
	finish := func(d Decision, e error) (Decision, error) {
		v.abort()
		return d, e
	}
	var st decoderState
	var carry []byte
	var escapeBy time.Time
	buf := make([]byte, 64)
	total := 0
	for {
		if ctx.Err() != nil {
			return finish(No, refused())
		}
		// One read waits for input, for a pending escape sequence to time
		// out, or for the next animation frame, whichever comes first.
		var deadline time.Time
		if len(carry) > 0 && !st.paste {
			deadline = escapeBy
		}
		if frame := v.nextFrame(); !frame.IsZero() && (deadline.IsZero() || frame.Before(deadline)) {
			deadline = frame
		}
		readCtx, cancel := ctx, context.CancelFunc(func() {})
		if !deadline.IsZero() {
			readCtx, cancel = context.WithDeadline(ctx, deadline)
		}
		n, e := access.read(readCtx, in, buf)
		timedOut := e != nil && ctx.Err() == nil && readCtx.Err() != nil
		cancel()
		var input []byte
		final := false
		switch {
		case timedOut && len(carry) > 0 && !st.paste && !time.Now().Before(escapeBy):
			input, final = carry, true
		case timedOut:
			if v.tick() != nil {
				return finish(No, refused())
			}
			continue
		case e != nil || n <= 0:
			// EOF, read failure or cancellation is never consent.
			return finish(No, refused())
		default:
			total += n
			if total > maxSelectorInput {
				return finish(No, refused())
			}
			input = append(carry, buf[:n]...)
		}
		var keys []keyKind
		keys, st, carry = decodeKeys(st, input, final)
		if len(carry) > 0 && !st.paste {
			// Each read that leaves an incomplete sequence restarts its wait.
			escapeBy = time.Now().Add(escapeWait)
		}
		for _, k := range keys {
			next, result := applyKey(selected, k)
			switch result {
			case committed:
				v.result(next)
				return next, nil
			case refusedByKey:
				v.result(No)
				return No, refused()
			}
			if next != selected {
				selected = next
				if e = v.show(selected); e != nil {
					return finish(No, refused())
				}
			}
		}
	}
}
