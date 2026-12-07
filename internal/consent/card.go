package consent

import "time"

// Card renders the rich consent card without a terminal. It exists for
// documentation tooling, such as the docs playground generator, that needs
// the exact frames the selector paints from synthetic input. It is a pure
// function of its fields and arguments: it reads no terminal, environment,
// clock or local account, and the interactive prompt never uses it, so key
// decoding, the YES default and every refusal path are unchanged.
type Card struct {
	// Locale is "zh-CN" for Chinese; any other value renders English.
	Locale string
	// Notice is the operator sentence naming who is authorized; empty uses
	// the default lead line, as the selector does.
	Notice string
	// Account is the account name the card mentions. It is cleaned the same
	// way as the real local account name; empty says "your account".
	Account string
	// Width and Height are the terminal size in cells.
	Width, Height int
}

// Fits reports whether the selector would use the card, rather than the
// plain prompt, on a terminal of this size.
func (c Card) Fits() bool {
	return c.Width >= richMinWidth && c.Height >= richMinHeight && richFits(c.copy(), c.Width, c.Height)
}

// Frame returns the rows of one 24-bit color frame with selected
// highlighted. elapsed is the time since the card appeared (the mascot's
// steps, blinks and cursor) and typing the time since its current line
// started (how much of it is typed out). Rows hold text and SGR styles only;
// none is wider than Width-1 cells.
func (c Card) Frame(selected Decision, elapsed, typing time.Duration) []string {
	return richFrame(c.copy(), colorTrue, selected, c.Width, c.Height, elapsed, typing)
}

// Result returns the single 24-bit color line the card collapses to once
// the decision is made.
func (c Card) Result(allowed bool) string {
	return richResult(c.copy(), colorTrue, allowed, c.Width)
}

func (c Card) copy() richCopy { return richCopyFor(c.Locale, c.Notice, cleanAccount(c.Account)) }
