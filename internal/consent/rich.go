package consent

import (
	"errors"
	"fmt"
	"io"
	"os/user"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/ZaneL1u/share-your-terminal/internal/mascot"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"github.com/rivo/uniseg"
)

// The rich consent view draws the same decision as the plain prompt: a pixel
// turtle mascot (Domo) introduces the request, a card lists what the helper
// can and cannot do, and the choice collapses to one line once made. It only
// draws; key decoding and transitions stay in selector.go. Every byte it
// writes is fixed local text, the validated operator notice or the sanitized
// local account name, wrapped in SGR styles and cursor movement it owns.

type rgb [3]uint8

type colorMode uint8

const (
	color256 colorMode = iota
	colorTrue
)

var (
	cDim    = rgb{125, 143, 138}
	cWhite  = rgb{244, 250, 248}
	cGreen  = rgb{134, 239, 172}
	cCyan   = rgb{103, 232, 249}
	cAmber  = rgb{252, 211, 77}
	cRed    = rgb{252, 165, 165}
	cInk    = rgb{14, 19, 21}
	cKeyBg  = rgb{38, 53, 58}
	cKeyFg  = rgb{159, 177, 172}
	cNoText = rgb{59, 13, 10}
)

// to256 maps a color to the nearest xterm-256 cube or grayscale entry for
// terminals that do not advertise 24-bit color.
func to256(c rgb) int {
	sq := func(v int) int { return v * v }
	levels := [6]int{0, 95, 135, 175, 215, 255}
	q := func(v int) int {
		switch {
		case v < 48:
			return 0
		case v < 115:
			return 1
		}
		return (v - 35) / 40
	}
	r, g, b := int(c[0]), int(c[1]), int(c[2])
	cr, cg, cb := q(r), q(g), q(b)
	gi := 0
	if avg := (r + g + b) / 3; avg > 238 {
		gi = 23
	} else if avg >= 8 {
		gi = (avg - 8) / 10
	}
	gv := 8 + 10*gi
	if sq(r-gv)+sq(g-gv)+sq(b-gv) < sq(r-levels[cr])+sq(g-levels[cg])+sq(b-levels[cb]) {
		return 232 + gi
	}
	return 16 + 36*cr + 6*cg + cb
}

func (m colorMode) color(layer int, c rgb) string {
	if m == colorTrue {
		return fmt.Sprintf("%d;2;%d;%d;%d", layer, c[0], c[1], c[2])
	}
	return fmt.Sprintf("%d;5;%d", layer, to256(c))
}

// style is a complete SGR reset plus attributes, so spans never inherit.
func (m colorMode) style(bold bool, fg rgb, bg *rgb) string {
	s := "\x1b[0"
	if bold {
		s += ";1"
	}
	s += ";" + m.color(38, fg)
	if bg != nil {
		s += ";" + m.color(48, *bg)
	}
	return s + "m"
}

type span struct{ text, style string }
type row []span

func (r row) width() int {
	n := 0
	for _, s := range r {
		n += uniseg.StringWidth(s.text)
	}
	return n
}

// String emits a style only when it changes (every style is a complete
// reset plus attributes) and resets once at the end, keeping frames small.
func (r row) String() string {
	var b strings.Builder
	cur := ""
	for _, s := range r {
		if s.style != cur {
			if s.style == "" {
				b.WriteString("\x1b[0m")
			} else {
				b.WriteString(s.style)
			}
			cur = s.style
		}
		b.WriteString(s.text)
	}
	if cur != "" {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

// fit clips or pads r to exactly w cells at grapheme boundaries.
func fit(r row, w int) row {
	if d := w - r.width(); d >= 0 {
		if d > 0 {
			r = append(append(row{}, r...), span{strings.Repeat(" ", d), ""})
		}
		return r
	}
	out, used := row{}, 0
	for _, s := range r {
		sw := uniseg.StringWidth(s.text)
		if used+sw <= w {
			out, used = append(out, s), used+sw
			continue
		}
		var b strings.Builder
		g := uniseg.NewGraphemes(s.text)
		for g.Next() && used+g.Width() <= w {
			b.WriteString(g.Str())
			used += g.Width()
		}
		out = append(out, span{b.String(), s.style})
		break
	}
	if used < w {
		out = append(out, span{strings.Repeat(" ", w-used), ""})
	}
	return out
}

// wrap breaks text into lines of at most w cells, preferring spaces and
// otherwise breaking between grapheme clusters (as CJK text allows).
func wrap(text string, w int) []string {
	if w <= 0 {
		return []string{text}
	}
	var out []string
	var cur strings.Builder
	cw, lastSpace, lastSpaceW := 0, -1, 0
	g := uniseg.NewGraphemes(text)
	for g.Next() {
		str, gw := g.Str(), g.Width()
		if cw == 0 && str == " " {
			continue
		}
		for cw+gw > w && cw > 0 {
			line := cur.String()
			cur.Reset()
			// Break at the last space unless that leaves a stub line.
			if lastSpace > 0 && lastSpaceW-1 >= w/3 {
				out = append(out, strings.TrimRight(line[:lastSpace], " "))
				cur.WriteString(line[lastSpace:])
				cw -= lastSpaceW
			} else {
				out = append(out, line)
				cw = 0
			}
			lastSpace = -1
		}
		if cw == 0 && str == " " {
			continue
		}
		cur.WriteString(str)
		cw += gw
		if str == " " {
			lastSpace, lastSpaceW = cur.Len(), cw
		}
	}
	if cur.Len() > 0 || len(out) == 0 {
		out = append(out, cur.String())
	}
	return out
}

// reveal shows the first n grapheme clusters across lines, typing them out.
func reveal(lines []string, n int) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		var b strings.Builder
		g := uniseg.NewGraphemes(l)
		for n > 0 && g.Next() {
			b.WriteString(g.Str())
			n--
		}
		out[i] = b.String()
	}
	return out
}

const turtleWidth = mascot.Width

// turtlePixels is Domo in one animation state; refusing pulls it into its
// shell.
func turtlePixels(yes, blink, cursor, step bool) [][]byte {
	return mascot.Pixels(mascot.Pose{Hidden: !yes, Blink: blink, CursorOff: !cursor, Step: step})
}

// halfBlocks turns Domo's pixels into styled cells.
func halfBlocks(px [][]byte, m colorMode) []row {
	var out []row
	for _, cells := range mascot.Cells(px) {
		var r row
		for _, c := range cells {
			switch {
			case !c.HasColor:
				r = append(r, span{c.Glyph, ""})
			case c.HasBG:
				bg := rgb(c.BG)
				r = append(r, span{c.Glyph, m.style(false, rgb(c.FG), &bg)})
			default:
				r = append(r, span{c.Glyph, m.style(false, rgb(c.FG), nil)})
			}
		}
		out = append(out, r)
	}
	return out
}

// richCopy is the fixed localized wording of the rich view.
type richCopy struct {
	sayYes, sayNo       []string
	lead                string
	points              []richPoint
	title, yes, no      string
	question            string
	keys                string
	allowed, refused    string
	mascot, productName string
	locale              string
}

type richPoint struct {
	allowed bool
	text    string
}

func richCopyFor(locale, notice, account string) richCopy {
	if locale == "zh-CN" {
		who, hi := "你当前账号", "嗨，"
		if account != "" {
			who, hi = " "+account+" ", "嗨 "+account+"，"
		}
		lead := strings.TrimRight(notice, "。.")
		if lead == "" {
			lead = "有人请求远程控制这台电脑"
		}
		return richCopy{
			sayYes: []string{hi + "有人想远程控制这台电脑。", "看完下面几条，再决定让不让他进来。"},
			sayNo:  []string{"好的，那我缩回壳里啦。", "按回车确认，没有人能连进这台电脑。"},
			lead:   lead,
			points: []richPoint{
				{true, "对方能以" + who + "的身份运行程序、查看和修改文件"},
				{false, "不会取得管理员权限"},
				{true, "只对这一次会话有效，断开后立即收回"},
				{true, "协助中请勿关闭此窗口；结束后关闭窗口或按 Ctrl-C 断开"},
			},
			title: "▲ 远程协助请求", question: "是否允许远程协助？", yes: "允许", no: "拒绝", keys: "← → 选择 · 回车确认",
			allowed: "已允许远程协助 · 仅本次会话有效", refused: "已拒绝 · 没有人能连进这台电脑",
			mascot: "Domo", productName: "Share Your Terminal", locale: locale,
		}
	}
	who, hi := "your account", "Hi, "
	if account != "" {
		who, hi = account, "Hi "+account+", "
	}
	lead := strings.TrimRight(notice, "。.")
	if lead == "" {
		lead = "Someone is asking to control this computer remotely"
	}
	return richCopy{
		sayYes: []string{hi + "someone wants to control this computer remotely to help you.", "Read the points below, then decide whether to let them in."},
		sayNo:  []string{"Okay, I'll stay in my shell.", "Press Enter and nobody can connect to this computer."},
		lead:   lead,
		points: []richPoint{
			{true, "They can run programs and view or change files as " + who},
			{false, "They do not get administrator rights"},
			{true, "This permission covers this session only and ends with it"},
			{true, "Keep this window open while they help; close it or press Ctrl-C to disconnect"},
		},
		title: "▲ Remote assistance request", question: "Allow remote assistance?", yes: "Allow", no: "Deny", keys: "←/→ choose · Enter confirm",
		allowed: "Remote assistance allowed · this session only", refused: "Refused · nobody can connect to this computer",
		mascot: "Domo", productName: "Share Your Terminal", locale: "en",
	}
}

// localAccount is the current account's short name with every control,
// format and non-printing rune removed, capped at 32 runes; empty if unknown.
func localAccount() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return cleanAccount(u.Username)
}

func cleanAccount(name string) string {
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	n := 0
	for _, r := range name {
		if n >= 32 {
			break
		}
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// Animation pacing: typing speed, walking stride, cursor blink and the blink
// of the eyes (closed for the last blinkShut of every blinkEvery).
const (
	typeStep   = 45 * time.Millisecond
	walkStep   = 380 * time.Millisecond
	cursorStep = 530 * time.Millisecond
	blinkEvery = 3 * time.Second
	blinkShut  = 160 * time.Millisecond
	frameEvery = 50 * time.Millisecond
	cardMax    = 66
)

// richFrame lays out one frame for a terminal of width x height cells:
// header, mascot and speech, then the card, centered as one fixed-width
// block so typing never shifts it. It never returns a row wider than
// width-1 cells, which keeps the last column free of automatic wrapping.
func richFrame(c richCopy, m colorMode, selected Decision, width, height int, elapsed, typing time.Duration) []string {
	avail := width - 1
	bw := min(avail, cardMax)
	margin := strings.Repeat(" ", max((avail-bw)/2, 0))
	yes := selected == Yes
	dim := m.style(false, cDim, nil)
	cardRows := richCard(c, m, yes, bw)
	header := row{{" " + c.productName + " ", m.style(true, cInk, &cGreen)}}
	say := c.sayYes
	if !yes {
		say = c.sayNo
	}
	typed := int(typing / typeStep)
	// The project footer under the card: open source, auditable, a star.
	// It may be wider than the card: it is centered on the whole terminal.
	fb, fu, fa := project.Footer(c.locale, avail, uniseg.StringWidth)
	link := strings.Replace(m.style(false, cCyan, nil), "\x1b[0;", "\x1b[0;4;", 1)
	footer := row{{strings.Repeat(" ", max((avail-uniseg.StringWidth(fb+fu+fa))/2, 0)), ""}, {fb, dim}, {fu, link}, {fa, dim}}
	// level 0 shows the turtle and its speech, 1 the speech only, 2 neither.
	build := func(level int) []row {
		out := []row{header, {}}
		if level == 0 {
			body := halfBlocks(turtlePixels(yes,
				elapsed%blinkEvery >= blinkEvery-blinkShut,
				(elapsed/cursorStep)%2 == 0,
				(elapsed/walkStep)%2 == 1), m)
			var lines []string
			for _, s := range say {
				lines = append(lines, wrap(s, bw-turtleWidth-3)...)
			}
			talk := []row{{{c.mascot, m.style(true, cGreen, nil)}, {":", dim}}}
			for _, l := range reveal(lines, typed) {
				talk = append(talk, row{{l, ""}})
			}
			start := max((len(body)-len(talk))/2, 0)
			for i := 0; i < max(len(body), start+len(talk)); i++ {
				var r row
				if i < len(body) {
					r = body[i]
				}
				r = fit(r, turtleWidth+3)
				if j := i - start; j >= 0 && j < len(talk) {
					r = append(r, talk[j]...)
				}
				out = append(out, r)
			}
		} else if level == 1 {
			var lines []string
			for _, s := range say {
				lines = append(lines, wrap(s, bw)...)
			}
			for _, l := range reveal(lines, typed) {
				out = append(out, row{{l, dim}})
			}
		} else {
			return append(out, cardRows...)
		}
		return append(append(out, row{}), cardRows...)
	}
	level := 0
	if bw < turtleWidth+3+20 {
		level = 1
	}
	rows := build(level)
	for len(rows) > height-1 && level < 2 {
		level++
		rows = build(level)
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = margin + fit(r, bw).String()
	}
	if len(out)+1 <= height-1 { // the footer is the first thing to go
		out = append(out, fit(footer, avail).String())
	}
	return out
}

// richFits reports whether even the most compact frame fits the terminal;
// the painter can only redraw a block shorter than the screen.
func richFits(c richCopy, width, height int) bool {
	return len(richFrame(c, color256, Yes, width, height, 0, 0)) <= height-1 &&
		len(richFrame(c, color256, No, width, height, 0, 0)) <= height-1
}

func richCard(c richCopy, m colorMode, yes bool, bw int) []row {
	border := m.style(false, cAmber, nil)
	dim := m.style(false, cDim, nil)
	inner := bw - 4
	pad := 0
	if bw >= 58 {
		pad = 2 // breathing room when the card is wide enough
	}
	in := strings.Repeat(" ", pad)
	text := inner - pad
	body := []row{{}}
	for _, l := range wrap(c.lead, text) {
		body = append(body, row{{in, ""}, {l, m.style(true, cCyan, nil)}})
	}
	body = append(body, row{})
	for _, p := range c.points {
		icon := span{"✓ ", m.style(false, cGreen, nil)}
		if !p.allowed {
			icon = span{"✗ ", m.style(false, cRed, nil)}
		}
		for i, l := range wrap(p.text, text-2) {
			lead := span{"  ", ""}
			if i == 0 {
				lead = icon
			}
			body = append(body, row{{in, ""}, lead, {l, ""}})
		}
	}
	body = append(body, row{})
	label := max(uniseg.StringWidth(c.yes), uniseg.StringWidth(c.no))
	button := func(text string, on bool, onStyle string) span {
		w := uniseg.StringWidth(text)
		left := (label - w) / 2
		s := strings.Repeat(" ", 3+left) + text + strings.Repeat(" ", 3+label-w-left)
		if on {
			return span{s, onStyle}
		}
		return span{s, m.style(false, cKeyFg, &cKeyBg)}
	}
	buttons := row{button(c.yes, yes, m.style(true, cInk, &cGreen)), {"   ", ""}, button(c.no, !yes, m.style(true, cNoText, &cRed))}
	// The question sits beside the buttons, or above them when too narrow.
	q := span{c.question, m.style(true, cWhite, nil)}
	if gap := text - uniseg.StringWidth(c.question) - buttons.width(); gap >= 3 {
		body = append(body, append(row{{in, ""}, q, {strings.Repeat(" ", gap), ""}}, buttons...))
	} else {
		for _, l := range wrap(c.question, text) {
			body = append(body, row{{in, ""}, {l, q.style}})
		}
		body = append(body, append(row{{strings.Repeat(" ", max((inner-buttons.width())/2, 0)), ""}}, buttons...))
	}
	body = append(body, row{})

	top := row{{"╭─ ", border}, {c.title, m.style(true, cAmber, nil)}, {" ", ""}}
	if r := bw - 1 - top.width(); r > 0 {
		top = append(top, span{strings.Repeat("─", r), border})
	}
	top = append(top, span{"╮", border})
	out := []row{top}
	for _, r := range body {
		out = append(out, append(append(row{{"│ ", border}}, fit(r, inner)...), span{" │", border}))
	}
	ft := " " + c.keys + " "
	n := max(bw-3-uniseg.StringWidth(ft), 0)
	return append(out, row{{"╰" + strings.Repeat("─", n), border}, {ft, dim}, {"─╯", border}})
}

// richResult is the single line left in scrollback once the choice is made.
func richResult(c richCopy, m colorMode, allowed bool, width int) string {
	avail := width - 1
	margin := strings.Repeat(" ", max((avail-min(avail, cardMax))/2, 0))
	r := row{{"✗ ", m.style(false, cRed, nil)}, {c.refused, ""}}
	if allowed {
		r = row{{"✓ ", m.style(false, cGreen, nil)}, {c.allowed, ""}}
	}
	badge := row{{" " + c.productName + " ", m.style(true, cInk, &cGreen)}, {"  ", ""}}
	if badge.width()+r.width() <= avail-len(margin) {
		r = append(badge, r...)
	}
	if r.width() > avail-len(margin) {
		r = fit(r, avail-len(margin))
	}
	return margin + r.String()
}

// painter rewrites only rows that changed, each followed by erase-to-end-of-
// line, so no blank frame is ever shown; each update sits inside a
// synchronized-output pair (DEC 2026), ignored by terminals without it. The
// cursor rests on the block's last row between updates.
type painter struct {
	out   io.Writer
	prev  []string
	width int
}

func (p *painter) paint(next []string, width int) error {
	if p.width == width && strings.Join(p.prev, "\n") == strings.Join(next, "\n") && len(p.prev) == len(next) {
		return nil
	}
	var b strings.Builder
	b.WriteString("\x1b[?2026h")
	if len(p.prev) > 0 {
		b.WriteString("\r")
		if len(p.prev) > 1 {
			fmt.Fprintf(&b, "\x1b[%dA", len(p.prev)-1)
		}
	}
	full := len(p.prev) == 0 || p.width != width
	if full && len(p.prev) > 0 {
		b.WriteString("\x1b[J") // the terminal reflowed; start the block over
	}
	rows := max(len(p.prev), len(next))
	if full {
		rows = len(next)
	}
	for i := 0; i < rows; i++ {
		if i > 0 {
			if !full && i < len(p.prev) {
				b.WriteString("\x1b[B")
			} else {
				b.WriteString("\r\n")
			}
		}
		switch {
		case i >= len(next):
			b.WriteString("\r\x1b[K")
		case full || i >= len(p.prev) || next[i] != p.prev[i]:
			b.WriteString("\r" + next[i] + "\x1b[K")
		}
	}
	if extra := rows - len(next); extra > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", extra)
	}
	b.WriteString("\x1b[?2026l")
	p.prev, p.width = next, width
	return writeAll(p.out, []byte(b.String()))
}

// writeAll finishes a write on the nonblocking terminal handle: when the
// terminal's buffer is full the write returns EAGAIN with part of the data
// written, so the rest is retried until writeWait passes. Any other error, or
// a terminal that stays full, is a failed write (which refuses consent).
func writeAll(w io.Writer, b []byte) error {
	deadline := time.Now().Add(writeWait)
	for len(b) > 0 {
		n, err := w.Write(b)
		b = b[n:]
		switch {
		case err == nil:
		case errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR):
			if time.Now().After(deadline) {
				return err
			}
			time.Sleep(2 * time.Millisecond)
		default:
			return err
		}
	}
	return nil
}

const writeWait = 3 * time.Second
