package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/mascot"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"github.com/rivo/uniseg"
)

// stopWidth is the stop region at the right of the compact title row.
const stopWidth = 20

// Every style is a complete SGR reset plus colors, so no span inherits
// another's attributes. The view paints its own dark background (DESIGN.md).
type rgb [3]uint8

var bgBase = rgb{17, 23, 24}

func sgr(bold bool, fg, bg rgb) string {
	b := ""
	if bold {
		b = "1;"
	}
	return fmt.Sprintf("\x1b[0;%s38;2;%d;%d;%d;48;2;%d;%d;%dm", b, fg[0], fg[1], fg[2], bg[0], bg[1], bg[2])
}

// sgrReverse draws the glyph in bg and the cell in fg: a bar that hangs from
// the top of a cell.
func sgrReverse(fg, bg rgb) string {
	return fmt.Sprintf("\x1b[0;7;38;2;%d;%d;%d;48;2;%d;%d;%dm", fg[0], fg[1], fg[2], bg[0], bg[1], bg[2])
}

var (
	cText   = rgb{224, 233, 230}
	cDim    = rgb{125, 143, 138}
	cFaint  = rgb{64, 80, 78}
	cWhite  = rgb{240, 246, 244}
	cGreen  = rgb{134, 239, 172}
	cCyan   = rgb{103, 232, 249}
	cAmber  = rgb{252, 211, 77}
	cRed    = rgb{252, 165, 165}
	cSelect = rgb{34, 49, 50}
	cSlab   = rgb{18, 58, 66}
	cSlabOK = rgb{26, 84, 52}

	stBase     = sgr(false, cText, bgBase)
	stDim      = sgr(false, cDim, bgBase)
	stFaint    = sgr(false, cFaint, bgBase)
	stTitle    = sgr(true, cWhite, bgBase)
	stAccent   = sgr(true, cGreen, bgBase)
	stGreen    = sgr(false, cGreen, bgBase)
	stCyan     = sgr(false, cCyan, bgBase)
	stCyanBold = sgr(true, cCyan, bgBase)
	stWarn     = sgr(false, cAmber, bgBase)
	stRed      = sgr(false, cRed, bgBase)
	stRxBold   = sgr(true, rgb{140, 245, 255}, bgBase)
	stTxBold   = sgr(true, rgb{170, 250, 190}, bgBase)
	stStop     = sgr(true, rgb{254, 202, 202}, rgb{110, 46, 40})
	stCopy     = sgr(true, bgBase, cCyan)
	stCopied   = sgr(true, bgBase, cGreen)
	stKey      = sgr(false, cText, rgb{44, 60, 62})
	stBadgeC   = sgr(false, cText, rgb{50, 64, 66})
	stBadgeW   = sgr(true, bgBase, cAmber)
	stBadgeOn  = sgr(true, bgBase, cGreen)
	stBadgeBad = sgr(false, rgb{254, 202, 202}, rgb{110, 46, 40})
	stBrand    = sgr(true, bgBase, cGreen)
	stLink     = strings.Replace(sgr(false, cCyan, bgBase), "\x1b[0;", "\x1b[0;4;", 1)

	bdSession = sgr(false, rgb{70, 110, 96}, bgBase)
	bdNet     = sgr(false, rgb{52, 98, 112}, bgBase)
	bdCmd     = sgr(false, rgb{64, 104, 80}, bgBase)
	bdFile    = sgr(false, rgb{72, 92, 120}, bgBase)
	bdFocus   = sgr(false, cGreen, bgBase)
	bdConn    = sgr(false, cCyan, bgBase)

	rxLow, rxHigh = rgb{18, 78, 92}, rgb{140, 245, 255}
	txLow, txHigh = rgb{22, 84, 52}, rgb{170, 250, 190}
)

const baseBG = "48;2;17;23;24"

// selected recolors a row's background to the selection color.
func selected(l line) line {
	out := make(line, len(l))
	for i, s := range l {
		out[i] = span{s.text, strings.Replace(s.style, baseBG, "48;2;34;49;50", 1)}
	}
	return out
}

func lerp(a, b rgb, t float64) rgb {
	t = max(0, min(1, t))
	return rgb{uint8(float64(a[0]) + (float64(b[0])-float64(a[0]))*t), uint8(float64(a[1]) + (float64(b[1])-float64(a[1]))*t), uint8(float64(a[2]) + (float64(b[2])-float64(a[2]))*t)}
}

// span is one styled run of already-safe text; line spans total exactly the
// terminal width once fitted.
type span struct{ text, style string }
type line []span

func (l line) plain() string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.text)
	}
	return b.String()
}

func (l line) width() int {
	n := 0
	for _, s := range l {
		n += cells(s.text)
	}
	return n
}

func join(ls ...line) line {
	var out line
	for _, l := range ls {
		out = append(out, l...)
	}
	return out
}

// CellSlice clips whole grapheme clusters at terminal-cell boundaries. A tab
// becomes four owned spaces; combining clusters cannot alter adjacent layout.
func CellSlice(text string, offset, width int) string {
	if width <= 0 {
		return ""
	}
	text = strings.ReplaceAll(text, "\t", "    ")
	g := uniseg.NewGraphemes(text)
	var b strings.Builder
	position, used := 0, 0
	for g.Next() {
		w := g.Width()
		s := g.Str()
		if position+w <= offset {
			position += w
			continue
		}
		if position < offset {
			position += w
			continue
		}
		if w == 0 && b.Len() == 0 {
			continue
		}
		if used+w > width {
			break
		}
		b.WriteString(s)
		used += w
		position += w
	}
	b.WriteString(strings.Repeat(" ", width-used))
	return b.String()
}

func cells(text string) int { return uniseg.StringWidth(strings.ReplaceAll(text, "\t", "    ")) }

// fit lays spans left to right, clips at width and pads the rest with pad.
func fit(width int, pad string, spans ...span) line {
	out := make(line, 0, len(spans)+1)
	used := 0
	for _, s := range spans {
		if used >= width {
			break
		}
		take := min(cells(s.text), width-used)
		if take <= 0 {
			continue
		}
		out = append(out, span{CellSlice(s.text, 0, take), s.style})
		used += take
	}
	if used < width {
		out = append(out, span{strings.Repeat(" ", width-used), pad})
	}
	return out
}

// spread fits left and right-aligns right in width cells; right wins.
func spread(width int, left, right line) line {
	rw := min(right.width(), width)
	return join(fit(width-rw, stBase, left...), fit(rw, stBase, right...))
}

func centered(width int, l line) line {
	return fit(width, stBase, append(line{{strings.Repeat(" ", max((width-l.width())/2, 0)), stBase}}, l...)...)
}

// elide shortens a path to width cells by dropping its middle, keeping the
// start and the final element.
func elide(p string, width int) string {
	if cells(p) <= width || width < 8 {
		return p
	}
	tail := p
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		tail = p[i:]
	}
	keep := width - 1 - cells(tail)
	if keep < 4 {
		return "…" + CellSlice(tail, max(cells(tail)-width+1, 0), width-1)
	}
	return strings.TrimRight(CellSlice(p, 0, keep), " ") + "…" + tail
}

// elideMiddle shortens text to width cells keeping its start and end, for
// fingerprints where both ends identify the key.
func elideMiddle(text string, width int) string {
	n := cells(text)
	if n <= width || width < 5 {
		return text
	}
	head := (width - 1) / 2
	tail := width - 1 - head
	return strings.TrimRight(CellSlice(text, 0, head), " ") + "…" + CellSlice(text, n-tail, tail)
}

// uiText is the fixed local wording; remote data never selects it.
type uiText struct {
	stop, stopShort, connecting, waiting, helper, invalid         string
	shared, helpers, more, account, crypto, cryptoValue, stats    string
	domoNote, network, relay, recv, sent, peak, total, netFoot    string
	conn, connLocal, connHint, connWaiting, copy, copyHint        string
	copied, copiedNote, osc, oscNote, copyFail, copyFailNote      string
	commands, files, count, tabSwitch, unread, history, filter    string
	search, searchHelp, emptyCommands, emptyFiles, noMatch        string
	gaps, evicted, anchor, exhausted, truncated, displayTruncated string
	read, write, stat, pending, failed, cancelled, begun          string
	statsValue                                                    string
	domoConnecting, domoWaiting, domoWaiting2, waited, autoSwitch string
	preparing, gatewayPending, gatewayFailed, gatewayHelp         string
	domoPreparing, domoFailed                                     string
	waitFooter, stopFooter                                        string
	cmdKeys, fileKeys, singleKeys                                 [][2]string
}

func textFor(language string) uiText {
	if language == "zh-CN" {
		return uiText{
			stop: " F10 停止共享 ", stopShort: "[ 停止 F10 ]", connecting: "正在连接平台", waiting: "等待协助方连接", helper: "协助方已连接", invalid: "流量计数异常",
			shared: "已共享    ", helpers: "可连接    ", more: "另有 %d 个", account: "本机账号  ", crypto: "加密      ", cryptoValue: "端到端 SSH", stats: "统计      ",
			domoNote: "Domo 会把对方的每一步记下来", network: "网络", relay: "中继延迟 ", recv: "↓ 接收", sent: "↑ 发送", peak: "峰值 %s/s", total: "累计 %s", netFoot: "仅本次协助的流量",
			conn: "连接命令", connLocal: "只在这台电脑上显示", connHint: "把这一行发给协助方，他用它连进来", connWaiting: "正在等待平台分配会话编号…",
			copy: "  复制命令  ", copyHint: "点色块也能复制，或按 C", copied: "  ✓ 已复制到剪贴板  ", copiedNote: "粘贴发给协助方就行",
			osc: "  已请求终端复制  ", oscNote: "没生效就按住 Option/Shift 拖选", copyFail: "  复制失败  ", copyFailNote: "请按住 Option/Shift 拖选命令",
			commands: "命令", files: "文件", count: "%d 条", tabSwitch: " · Tab 切换", unread: "%d 条新记录 · End 回到最新", history: "正在看历史 · End 回到最新", filter: " · 筛选：%s",
			search: "搜索：%s_", searchHelp: "Enter 完成 · Backspace 删除",
			emptyCommands: "协助方运行的每条命令和输出都会按时间出现在这里", emptyFiles: "协助方读取、修改或传输的文件会逐条记在这里", noMatch: "没有包含「%s」的记录",
			gaps: "漏记 %d 条", evicted: "较早的 %d 条已清理", anchor: "阅读位置已被清理", exhausted: "记录编号已用尽", truncated: " [已截断]", displayTruncated: "[显示行数已截断]",
			read: "读取", write: "写入", stat: "查看", pending: "进行中", failed: "失败", cancelled: "已取消", begun: "已开始",
			statsValue:     "%d 条命令 · %d 次文件操作",
			domoConnecting: "正在连接平台，马上就好。", domoWaiting: "准备好啦，就等协助方连进来。", domoWaiting2: "请把下方的连接命令私发给协助方。",
			preparing: "正在准备连接命令", gatewayPending: "正在获取 SSH 网关地址…", gatewayFailed: "无法获取 SSH 网关地址", domoPreparing: "连接命令准备好后会显示在下方。", domoFailed: "已有会话编号，但无法生成连接命令。", gatewayHelp: "请联系管理员检查 SSH 网关配置。",
			stopFooter: "Ctrl-C / F10 停止共享", waited: " · 已等待 %s", autoSwitch: "协助方连上后，会自动切换到活动记录", waitFooter: "按 C 复制命令 · Ctrl-C / F10 停止共享",
			cmdKeys:    [][2]string{{"↑↓", "翻阅"}, {"Enter", "展开"}, {"E", "全部展开"}, {"/", "搜索"}, {"End", "最新"}},
			fileKeys:   [][2]string{{"Tab", "切换"}, {"C", "复制命令"}},
			singleKeys: [][2]string{{"↑↓", "翻阅"}, {"Enter", "展开"}, {"/", "搜索"}, {"End", "最新"}, {"C", "复制"}},
		}
	}
	return uiText{
		stop: " F10 Stop sharing ", stopShort: "[ Stop · F10 ]", connecting: "Connecting to platform", waiting: "Waiting for helper", helper: "Helper connected", invalid: "Counter overflow",
		shared: "Sharing     ", helpers: "Can connect ", more: "%d more", account: "Account     ", crypto: "Encryption  ", cryptoValue: "End-to-end SSH", stats: "Activity    ",
		domoNote: "Domo records every step your helper takes", network: "Network", relay: "Relay ", recv: "↓ In", sent: "↑ Out", peak: "Peak %s/s", total: "Total %s", netFoot: "This session only",
		conn: "Connection command", connLocal: "Shown on this computer only", connHint: "Send this line to your helper so they can connect", connWaiting: "Waiting for the platform to assign a session…",
		copy: "  Copy command  ", copyHint: "Click the command or press C", copied: "  ✓ Copied  ", copiedNote: "Paste it to your helper",
		osc: "  Asked the terminal to copy  ", oscNote: "If nothing happened, hold Option/Shift and drag", copyFail: "  Copy failed  ", copyFailNote: "Hold Option/Shift and drag the command",
		commands: "Commands", files: "Files", count: "%d", tabSwitch: " · Tab to switch", unread: "%d new · End for latest", history: "History · End for latest", filter: " · Filter: %s",
		search: "Search: %s_", searchHelp: "Enter done · Backspace delete",
		emptyCommands: "Every command your helper runs shows up here with its output", emptyFiles: "Files your helper opens, changes or transfers show up here", noMatch: "Nothing matches \"%s\"",
		gaps: "%d missed", evicted: "%d older trimmed", anchor: "reading position trimmed", exhausted: "sequence exhausted", truncated: " [truncated]", displayTruncated: "[display lines truncated]",
		read: "Read", write: "Write", stat: "Stat", pending: "in progress", failed: "failed", cancelled: "cancelled", begun: "started",
		statsValue:     "%d commands · %d file operations",
		domoConnecting: "Connecting to the platform, almost there.", domoWaiting: "All set, waiting for your helper.", domoWaiting2: "Send the command below to your helper privately.",
		preparing: "Preparing command", gatewayPending: "Getting the SSH gateway address…", gatewayFailed: "SSH gateway unavailable", domoPreparing: "The command will appear below when ready.", domoFailed: "Session assigned, but no command is available.", gatewayHelp: "Ask your admin to check the SSH gateway.",
		stopFooter: "Ctrl-C / F10 stop sharing", waited: " · waiting %s", autoSwitch: "The activity view opens once your helper connects", waitFooter: "C copy command · Ctrl-C / F10 stop sharing",
		cmdKeys:    [][2]string{{"↑↓", "scroll"}, {"Enter", "expand"}, {"E", "all"}, {"/", "search"}, {"End", "latest"}},
		fileKeys:   [][2]string{{"Tab", "switch"}, {"C", "copy command"}},
		singleKeys: [][2]string{{"↑↓", "scroll"}, {"Enter", "expand"}, {"/", "search"}, {"End", "latest"}, {"C", "copy"}},
	}
}

// --- animation -----------------------------------------------------------

// Tick advances the view clock; the first tick starts it. A model that is
// never ticked draws its first frame forever, which keeps tests exact.
func (m *Model) Tick(now time.Time) {
	if m.started.IsZero() {
		m.started = now
	}
	m.now = now
	if m.state() != stateWaiting {
		m.waitingSince = time.Time{}
	} else if m.waitingSince.IsZero() {
		m.waitingSince = now
	}
}

func (m *Model) elapsed() time.Duration {
	if m.started.IsZero() {
		return 0
	}
	return m.now.Sub(m.started)
}

func (m *Model) spinner() string {
	return []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}[(m.elapsed()/(120*time.Millisecond))%10]
}

func clock(d time.Duration) string {
	s := int(max(d, 0).Seconds())
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

func (m *Model) domo(walk bool) []line {
	e := m.elapsed()
	px := mascot.Pixels(mascot.Pose{
		Blink:     e%(3*time.Second) >= 3*time.Second-160*time.Millisecond,
		CursorOff: (e/(530*time.Millisecond))%2 == 1,
		Step:      walk && (e/(380*time.Millisecond))%2 == 1,
	})
	var out []line
	for _, row := range mascot.Cells(px) {
		var l line
		for _, c := range row {
			switch {
			case !c.HasColor:
				l = append(l, span{" ", stBase})
			case c.HasBG:
				l = append(l, span{c.Glyph, sgr(false, rgb(c.FG), rgb(c.BG))})
			default:
				l = append(l, span{c.Glyph, sgr(false, rgb(c.FG), bgBase)})
			}
		}
		out = append(out, l)
	}
	return out
}

// --- copy feedback --------------------------------------------------------

// CopyResult says how the last copy request went.
type CopyResult uint8

const (
	CopyNone CopyResult = iota
	// Copied: the system clipboard tool took the command.
	Copied
	// CopiedViaTerminal: no tool, so the terminal was asked (OSC 52).
	CopiedViaTerminal
	// CopyFailed: neither worked.
	CopyFailed
)

const copyFeedback = 2500 * time.Millisecond

// RequestCopy asks the runtime to copy the connection command; the model
// itself never touches the clipboard.
func (m *Model) RequestCopy() {
	if m.ShowShare && m.Share.Command != "" {
		m.copyRequested = true
	}
}

// RequestRepo asks the runtime to open the project page in the local
// browser (a click on the footer link).
func (m *Model) RequestRepo() { m.repoRequested = true }

// TakeRepo reports a pending request to open the project page, once.
func (m *Model) TakeRepo() bool {
	r := m.repoRequested
	m.repoRequested = false
	return r
}

// TakeCopy returns the command to copy if one was requested, once.
func (m *Model) TakeCopy() (string, bool) {
	if !m.copyRequested {
		return "", false
	}
	m.copyRequested = false
	return m.Share.Command, true
}

// SetCopyResult shows the outcome of a copy next to the command.
func (m *Model) SetCopyResult(r CopyResult) {
	m.copyResult = r
	m.copyAt = m.now
}

func (m *Model) copyShown() CopyResult {
	if m.copyResult == CopyNone || m.now.Sub(m.copyAt) > copyFeedback {
		return CopyNone
	}
	return m.copyResult
}

// --- geometry ---------------------------------------------------------------

type rect struct{ x, y, w, h int }

func (r rect) has(x, y int) bool { return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h }

type page uint8

const (
	pageCompact page = iota
	pageWaiting
	pageActivity
)

type paneGeom struct {
	frame, body rect
	visible     bool
}

// connGeom is the connection-command panel or card. full adds the hint and
// spacing rows; airy adds blank rows inside the slab.
type connGeom struct {
	frame      rect
	full, airy bool
	lines      []string
}

type geom struct {
	page    page
	session rect
	domo    bool
	net     rect
	conn    connGeom
	panes   [2]paneGeom
	stop    rect
	copies  []rect
	single  bool
	waitTop int
	// repo is the clickable project link in the footer row.
	repo rect
}

func (r rect) inner() rect {
	pad := 1
	if r.w >= 40 {
		pad = 2
	}
	return rect{r.x + 1 + pad, r.y + 1, max(r.w-2-2*pad, 0), max(r.h-2, 0)}
}

// slabWidth is the text width inside the command slab of a panel w wide.
func slabLines(command string, panelW int) []string {
	w := max(rect{0, 0, panelW, 3}.inner().w-4, 1)
	if command == "" {
		return []string{""}
	}
	return wrapCells(command, w)
}

func (c connGeom) height() int {
	h := 2 + len(c.lines) + 1 // borders, command lines, button
	if c.airy {
		h += 2
	}
	if c.full {
		h += 4
	}
	return h
}

// slabTop is the first slab row; the button follows the slab.
func (c connGeom) slabTop() int {
	if c.full {
		return c.frame.y + 4
	}
	return c.frame.y + 1
}

func (c connGeom) slabRows() int {
	if c.airy {
		return len(c.lines) + 2
	}
	return len(c.lines)
}

func (c connGeom) buttonRow() int {
	r := c.slabTop() + c.slabRows()
	if c.full {
		r++
	}
	return r
}

func (m *Model) showWaiting() bool {
	s := m.state()
	return m.ShowShare && (s == stateConnecting || s == statePreparing || s == stateWaiting) && m.cursor == 0 && len(m.Rows) == 0
}

// geometry lays out the current page. Render and mouse use the same result.
func (m *Model) geometry() geom {
	g, ok := geom{}, false
	if m.showWaiting() {
		g, ok = m.waitingGeometry()
	}
	if !ok {
		g, ok = m.activityGeometry()
	}
	if !ok {
		g = m.compactGeometry()
	}
	if m.footerShown() {
		before, url, _ := m.footer()
		x := (m.Width - m.footerWidth()) / 2
		if url != "" {
			g.repo = rect{x + cells(before), m.Height - 1, cells(url), 1}
		}
	}
	return g
}

// footerShown says whether the last row holds the project footer; tiny
// terminals keep every row for the activity itself.
func (m *Model) footerShown() bool { return m.Height >= 10 && m.Width >= 20 }

func (m *Model) footer() (before, url, after string) {
	return project.Footer(m.Language, m.Width-2, cells)
}

func (m *Model) footerWidth() int {
	b, u, a := m.footer()
	return cells(b + u + a)
}

// footerLine is the dim project footer with the underlined link.
func (m *Model) footerLine() line {
	b, u, a := m.footer()
	return centered(m.Width, line{{b, stFaint}, {u, stLink}, {a, stFaint}})
}

// height is the rows above the footer.
func (m *Model) height() int {
	if m.footerShown() {
		return m.Height - 1
	}
	return m.Height
}

func (m *Model) stopRect(frame rect) rect {
	w := cells(textFor(m.Language).stop) + 4
	x1 := frame.x + frame.w - 2
	return rect{max(x1-w, frame.x), frame.y, min(w, frame.w), 1}
}

func (m *Model) waitingGeometry() (geom, bool) {
	H := m.height()
	if m.Width < 44 || H < 14 {
		return geom{}, false
	}
	bw := min(m.Width-4, 76)
	c := connGeom{lines: slabLines(m.Share.Command, bw), full: false, airy: true}
	c.frame.w = bw
	cardH := c.height() + 2 // a blank row above and below the slab group
	g := geom{page: pageWaiting}
	block := cardH + 3
	if H-2 >= block+mascot.Rows()+1 && m.Width >= 60 {
		g.domo = true
		block += mascot.Rows() + 1
	}
	if H-2 < block {
		return geom{}, false
	}
	g.waitTop = max((H-1-block)/2, 1)
	top := g.waitTop
	if g.domo {
		top += mascot.Rows() + 1
	}
	c.frame = rect{(m.Width - bw) / 2, top, bw, cardH}
	g.conn = c
	g.stop = rect{max(m.Width-1-cells(textFor(m.Language).stop), 0), 0, cells(textFor(m.Language).stop), 1}
	slab := c.frame.y + 2
	if m.Share.Command != "" {
		g.copies = []rect{{c.frame.x, slab, bw, c.slabRows()}, {c.frame.x, slab + c.slabRows() + 1, bw, 1}}
	}
	return g, true
}

func (m *Model) activityGeometry() (geom, bool) {
	const margin, gapX = 1, 2
	W := m.Width - 2*margin
	H := m.height()
	if W < 56 || H < 20 {
		return geom{}, false
	}
	gapY := 0
	if H >= 30 {
		gapY = 1
	}
	wide := W >= 130
	lw, rw := W, W
	if wide {
		rw = max((W-gapX)*2/5, 68)
		lw = W - gapX - rw
	}
	sessionH := 6
	if H >= 36 {
		sessionH = mascot.Rows() + 2
	}
	g := geom{page: pageActivity, domo: sessionH > 6}
	y := gapY
	g.session = rect{margin, y, lw, sessionH}
	g.stop = m.stopRect(g.session)
	conn := func(w, room int) (connGeom, bool) {
		if !m.ShowShare {
			return connGeom{}, true
		}
		c := connGeom{lines: slabLines(m.Share.Command, w), full: true, airy: true}
		for _, try := range []connGeom{{full: true, airy: true}, {airy: true}, {}} {
			c.full, c.airy = try.full, try.airy
			if c.height() <= room {
				return c, true
			}
		}
		return c, false
	}
	if wide {
		g.net = rect{margin + lw + gapX, y, rw, sessionH}
		y += sessionH + gapY
		bodyH := H - y
		x := margin + lw + gapX
		c, ok := conn(rw, bodyH-gapY-6)
		if !ok || bodyH < 8 {
			return geom{}, false
		}
		g.panes[Commands] = paneGeom{frame: rect{margin, y, lw, bodyH}, visible: true}
		fy := y
		if m.ShowShare {
			c.frame = rect{x, y, rw, c.height()}
			g.conn = c
			fy += c.frame.h + gapY
		}
		g.panes[Files] = paneGeom{frame: rect{x, fy, rw, H - fy}, visible: true}
	} else {
		g.single = true
		y += sessionH + gapY
		c, ok := conn(W, H-y-gapY-6)
		if !ok {
			return geom{}, false
		}
		if m.ShowShare {
			c.frame = rect{margin, y, W, c.height()}
			g.conn = c
			y += c.frame.h + gapY
		}
		if H-y >= 6+gapY+10 {
			g.net = rect{margin, y, W, 6}
			y += 6 + gapY
		}
		if H-y < 6 {
			return geom{}, false
		}
		g.panes[m.Focus] = paneGeom{frame: rect{margin, y, W, H - y}, visible: true}
	}
	for p := range g.panes {
		if g.panes[p].visible {
			g.panes[p].body = g.panes[p].frame.inner()
		}
	}
	if m.ShowShare && m.Share.Command != "" {
		c := g.conn
		g.copies = []rect{{c.frame.x, c.slabTop(), c.frame.w, c.slabRows()}, {c.frame.x, c.buttonRow(), c.frame.w, 1}}
	}
	return g, true
}

func (m *Model) commandPlaceholder() string {
	t := textFor(m.Language)
	switch {
	case m.Share.GatewayFailed:
		return t.gatewayFailed
	case m.Share.HasSessionID:
		return t.gatewayPending
	default:
		return t.connWaiting
	}
}

func (m *Model) compactCommandRows() []string {
	if !m.ShowShare {
		return nil
	}
	room := max(0, m.height()-4)
	if m.Share.Command == "" {
		return []string{m.commandPlaceholder()}[:min(1, room)]
	}
	rows := wrapCells(m.Share.Command, max(m.Width-1, 1))
	return rows[:min(len(rows), room)]
}

func (m *Model) compactGeometry() geom {
	g := geom{page: pageCompact, single: true}
	g.stop = rect{max(0, m.Width-stopWidth), 0, min(stopWidth, m.Width), 1}
	if m.Width < 5 {
		g.stop = rect{}
	}
	cmd := len(m.compactCommandRows())
	if cmd > 0 && m.Share.Command != "" {
		g.copies = []rect{{0, 1, m.Width, cmd}}
	}
	top := 1 + cmd
	H := m.height()
	g.panes[m.Focus] = paneGeom{frame: rect{0, top, m.Width, H - top - 1}, body: rect{0, top + 1, m.Width, max(H-top-2, 1)}, visible: true}
	return g
}

// --- panels ---------------------------------------------------------------

func tab(bc string, l line) line {
	if len(l) == 0 {
		return nil
	}
	return join(line{{"┤ ", bc}}, l, line{{" ├", bc}})
}

func (m *Model) keyTabs(keys [][2]string) line {
	var l line
	for _, k := range keys {
		if k[0] == "C" && m.Share.Command == "" {
			continue
		}
		if len(l) > 0 {
			l = append(l, span{"  ·  ", stFaint})
		}
		l = append(l, span{k[0], stTitle}, span{" " + k[1], stDim})
	}
	return l
}

// panel draws a rounded box at r with labels set into its top and bottom
// borders (btop style). Labels that do not fit are dropped, right first.
func panel(r rect, bc string, title, right, foot, footRight line, body []line) []line {
	edge := func(l, rr string, a, b line) line {
		left := join(line{{l + "─", bc}}, tab(bc, a))
		end := join(tab(bc, b), line{{"─" + rr, bc}})
		if left.width()+end.width() > r.w {
			end = line{{"─" + rr, bc}}
		}
		if left.width()+end.width() > r.w {
			left = fit(max(r.w-end.width(), 0), bc, left...)
		}
		return join(left, fit(max(r.w-left.width()-end.width(), 0), bc, span{strings.Repeat("─", max(r.w-left.width()-end.width(), 0)), bc}), end)
	}
	in := r.inner()
	pad := in.x - r.x - 1
	out := []line{fit(r.w, bc, edge("╭", "╮", title, right)...)}
	for i := 0; i < r.h-2; i++ {
		var b line
		if i < len(body) {
			b = body[i]
		}
		out = append(out, join(line{{"│" + strings.Repeat(" ", pad), bc}}, fit(in.w, stBase, b...), line{{strings.Repeat(" ", max(r.w-2-pad-in.w, 0)) + "│", bc}}))
	}
	return append(out, fit(r.w, bc, edge("╰", "╯", foot, footRight)...))
}

func (m *Model) stateText(t uiText) (string, string) {
	switch m.state() {
	case stateConnecting:
		return m.spinner() + " " + t.connecting, stBadgeC
	case statePreparing:
		if m.Share.GatewayFailed {
			return t.gatewayFailed, stBadgeBad
		}
		return m.spinner() + " " + t.preparing, stBadgeC
	case stateWaiting:
		return m.spinner() + " " + t.waiting, stBadgeW
	case stateHelper:
		return "● " + t.helper, stBadgeOn
	case stateInvalid:
		return t.invalid, stBadgeBad
	}
	return "", ""
}

func (m *Model) notices(t uiText) line {
	var l line
	add := func(s string) {
		if len(l) > 0 {
			l = append(l, span{" · ", stFaint})
		}
		l = append(l, span{s, stWarn})
	}
	if m.Gap > 0 {
		add(fmt.Sprintf(t.gaps, m.Gap))
	}
	if trimmed := m.Evicted + m.ViewEvicted; trimmed > 0 && trimmed >= m.Evicted {
		add(fmt.Sprintf(t.evicted, trimmed))
	}
	if m.AnchorEvicted[m.Focus] {
		add(t.anchor)
	}
	if m.Exhausted {
		add(t.exhausted)
	}
	return l
}

func (m *Model) counts() (commands, files int) {
	for _, r := range m.Rows {
		switch {
		case r.kind == kindStart:
			commands++
		case r.kind == kindFile && r.Text != "" && !r.file.progress && r.file.result != "":
			files++
		}
	}
	return
}

func (m *Model) sessionPanel(t uiText, r rect, domo bool) []line {
	kv := func(k string, v ...span) line { return append(line{{k, stDim}}, v...) }
	in := r.inner()
	infoW := in.w
	if domo && in.w >= mascot.Width+3+24 {
		infoW -= mascot.Width + 3
	}
	// Rows in display order with a priority: lower numbers stay when the
	// panel is short.
	type item struct {
		l    line
		rank int
	}
	var items []item
	if s, st := m.stateText(t); s != "" {
		items = append(items, item{line{{s, st}}, 0})
	}
	if !m.started.IsZero() {
		items = append(items, item{kv(t.shared, span{clock(m.elapsed()), stTitle}), 3})
	}
	if m.ShowShare {
		for i, h := range m.Share.Helpers {
			label := t.helpers
			if i > 0 {
				label = strings.Repeat(" ", cells(t.helpers))
			}
			if i == 2 {
				items = append(items, item{kv(label, span{fmt.Sprintf(t.more, len(m.Share.Helpers)-2), stDim}), 1})
				break
			}
			fp := elideMiddle(h.Fingerprint, max(infoW-cells(label)-cells(h.Name)-2, 9))
			items = append(items, item{kv(label, span{h.Name, stBase}, span{"  " + fp, stFaint}), 1})
		}
	}
	if m.Account != "" {
		items = append(items, item{kv(t.account, span{m.Account, stBase}), 4})
	}
	items = append(items, item{kv(t.crypto, span{t.cryptoValue, stBase}), 5})
	nc, nf := m.counts()
	items = append(items, item{kv(t.stats, span{fmt.Sprintf(t.statsValue, nc, nf), stBase}), 2})
	for rank := 5; len(items) > in.h && rank > 0; rank-- {
		kept := items[:0]
		for _, it := range items {
			if it.rank != rank {
				kept = append(kept, it)
			}
		}
		items = kept
	}
	var info []line
	for _, it := range items {
		info = append(info, it.l)
	}
	body := make([]line, in.h)
	var art []line
	if domo && in.w >= mascot.Width+3+24 {
		art = m.domo(false)
	}
	start := max((in.h-len(info))/2, 0)
	for i := range body {
		var l line
		if art != nil {
			if i < len(art) {
				l = fit(mascot.Width+3, stBase, art[i]...)
			} else {
				l = fit(mascot.Width+3, stBase)
			}
		}
		if j := i - start; j >= 0 && j < len(info) {
			l = join(l, info[j])
		}
		body[i] = l
	}
	foot := line{{t.domoNote, stDim}}
	if n := m.notices(t); len(n) > 0 {
		foot = n
	}
	return panel(r, bdSession, line{{"syt", stTitle}, {" · Share Your Terminal", stDim}}, line{{t.stop, stStop}}, foot, nil, body)
}

func (m *Model) netPanel(t uiText, r rect) []line {
	in := r.inner()
	v := m.metrics
	values := func(sent bool) ([]float64, []bool, float64) {
		var vals []float64
		var ok []bool
		peak := 0.0
		for _, s := range v.samples {
			x := s.Received
			if sent {
				x = s.Sent
			}
			vals = append(vals, x)
			ok = append(ok, s.Valid)
			if s.Valid {
				peak = max(peak, x)
			}
		}
		return vals, ok, peak
	}
	rx, rxOK, rxPeak := values(false)
	tx, txOK, txPeak := values(true)
	hi := max(2048, max(rxPeak, txPeak))
	label := 16
	gw := max(in.w-label, 0)
	up := in.h / 2
	down := in.h - up
	rg := graph(rx, rxOK, hi, gw, up, rxLow, rxHigh, false)
	tg := graph(tx, txOK, hi, gw, down, txLow, txHigh, true)
	labels := func(head, rate, peak, total, st string) []line {
		return []line{{{head, stDim}}, {{rate, st}}, {{fmt.Sprintf(t.peak, peak), stDim}}, {{fmt.Sprintf(t.total, total), stDim}}}
	}
	peakText := func(p float64, any bool) string {
		if !any {
			return "—"
		}
		return humanBytes(p)
	}
	rl := labels(t.recv, rateText(v.rate, false), peakText(rxPeak, len(rx) > 0), humanBytes(float64(v.snap.Received)), stRxBold)
	tl := labels(t.sent, rateText(v.rate, true), peakText(txPeak, len(tx) > 0), humanBytes(float64(v.snap.Sent)), stTxBold)
	body := make([]line, in.h)
	for i := 0; i < up; i++ {
		var l line
		if i < len(rl) {
			l = rl[i]
		}
		body[i] = join(fit(label, stBase, l...), rg[i])
	}
	for i := 0; i < down; i++ {
		var l line
		if i < len(tl) {
			l = tl[i]
		}
		body[up+i] = join(fit(label, stBase, l...), tg[i])
	}
	return panel(r, bdNet, line{{t.network, stTitle}}, line{{t.relay, stDim}, {relayText(v.snap), stTitle}}, line{{t.netFoot, stDim}}, nil, body)
}

// graph draws samples as bars rows tall with eight levels per cell, newest
// at the right. down hangs the bars from the top, using reverse video for
// partial cells. Unknown samples and empty history keep a faint baseline.
func graph(v []float64, ok []bool, hi float64, w, rows int, low, high rgb, down bool) []line {
	lower := []string{" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"}
	if len(v) > w {
		v, ok = v[len(v)-w:], ok[len(ok)-w:]
	}
	out := make([]line, rows)
	for r := 0; r < rows; r++ {
		depth := rows - 1 - r
		if down {
			depth = r
		}
		base := " "
		if depth == 0 {
			base = "▁"
			if down {
				base = "▔"
			}
		}
		t := float64(depth) / max(float64(rows-1), 1)
		col := lerp(low, high, t)
		l := line{{strings.Repeat(base, w-len(v)), stFaint}}
		for i, x := range v {
			level := 0
			if ok[i] && hi > 0 {
				level = int(x / hi * float64(rows*8))
			}
			k := max(min(level-depth*8, 8), 0)
			switch {
			case k == 0:
				l = append(l, span{base, stFaint})
			case k == 8:
				l = append(l, span{"█", sgr(false, col, bgBase)})
			case down:
				l = append(l, span{lower[8-k], sgrReverse(col, bgBase)})
			default:
				l = append(l, span{lower[k], sgr(false, col, bgBase)})
			}
		}
		out[r] = l
	}
	return out
}

// slab draws the command on a colored block, the brightest thing on screen;
// it turns green for a moment after a copy.
func (m *Model) slab(c connGeom, w int) []line {
	bg := cSlab
	if m.copyShown() == Copied || m.copyShown() == CopiedViaTerminal {
		bg = cSlabOK
	}
	text, fill := sgr(true, rgb{190, 255, 235}, bg), sgr(false, cText, bg)
	var out []line
	blank := line{{strings.Repeat(" ", w), fill}}
	if c.airy {
		out = append(out, blank)
	}
	for _, l := range c.lines {
		l = strings.TrimRight(l, " ")
		if m.Share.Command == "" {
			l = m.commandPlaceholder()
			text = sgr(false, cDim, bg)
		}
		lw := cells(l)
		left := max((w-lw)/2, 0)
		out = append(out, fit(w, fill, span{strings.Repeat(" ", left), fill}, span{l, text}))
	}
	if c.airy {
		out = append(out, blank)
	}
	return out
}

func (m *Model) copyButton(t uiText, w int) line {
	switch m.copyShown() {
	case Copied:
		return centered(w, line{{t.copied, stCopied}, {"  " + t.copiedNote, stDim}})
	case CopiedViaTerminal:
		return centered(w, line{{t.osc, stCopied}, {"  " + t.oscNote, stDim}})
	case CopyFailed:
		return centered(w, line{{t.copyFail, stStop}, {"  " + t.copyFailNote, stDim}})
	}
	if m.Share.Command == "" {
		return line{}
	}
	return centered(w, line{{t.copy, stCopy}, {"  " + t.copyHint, stDim}})
}

func (m *Model) connBody(t uiText, c connGeom, w int) []line {
	var body []line
	if c.full {
		var hint line
		if m.Share.Command != "" {
			hint = line{{t.connHint, stTitle}}
		}
		body = append(body, line{}, hint, line{})
	}
	body = append(body, m.slab(c, w)...)
	if c.full {
		body = append(body, line{})
	}
	return append(body, m.copyButton(t, w))
}

func (m *Model) connPanel(t uiText, c connGeom) []line {
	return panel(c.frame, bdConn, line{{t.conn, stCyanBold}}, line{{t.connLocal, stDim}}, nil, nil, m.connBody(t, c, c.frame.inner().w))
}

// --- activity rows ----------------------------------------------------------

type execStatus uint8

const (
	execRunning execStatus = iota
	execOK
	execFailed
)

// settled lists file operations that already have a final result row.
func (m *Model) settled() map[string]bool {
	done := make(map[string]bool)
	for _, r := range m.Rows {
		if r.kind == kindFile && r.file.opID != "" && !r.file.progress {
			done[r.file.opID] = true
		}
	}
	return done
}

func (m *Model) execStatuses() map[string]execStatus {
	st := make(map[string]execStatus)
	for _, r := range m.Rows {
		if r.exec == "" {
			continue
		}
		switch r.kind {
		case kindStart:
			if _, seen := st[r.exec]; !seen {
				st[r.exec] = execRunning
			}
		case kindExit:
			if r.failed {
				st[r.exec] = execFailed
			} else {
				st[r.exec] = execOK
			}
		}
	}
	return st
}

// rowSpans is one row's display: a fixed lead, the text that scrolls
// horizontally, and a right-aligned tag.
func (m *Model) rowSpans(t uiText, r Row, status map[string]execStatus, done map[string]bool, expanded bool) (lead line, lines []string, style string, tag line) {
	style = stBase
	switch r.kind {
	case kindFile:
		f := r.file
		icon := span{"· ", stFaint}
		switch f.dir {
		case "download":
			icon = span{"↓ ", stCyan}
		case "upload":
			icon = span{"↑ ", stGreen}
		}
		verb := f.op
		switch {
		case f.op == "open" && f.dir == "upload":
			verb = t.write
		case f.op == "open":
			verb = t.read
		case f.op == "Lstat":
			verb = t.stat
		}
		lead = line{icon, {verb + "  ", stDim}}
		switch {
		case r.failed:
			tag = line{{"  " + t.failed + " ✗", stRed}}
		case f.progress && done[f.opID]:
			tag = line{{"  " + t.begun, stFaint}}
		case f.progress:
			tag = line{{"  " + m.spinner() + " " + t.pending, stWarn}}
		default:
			tag = line{{"  ✓", stGreen}}
		}
		if f.bytes > 0 {
			tag = append(line{{"  " + humanBytes(float64(f.bytes)), stFaint}}, tag...)
		}
		return lead, []string{f.path}, stBase, tag
	case kindStart, kindOutput, kindExit:
		bar := stGreen
		switch status[r.exec] {
		case execRunning:
			bar = stWarn
		case execFailed:
			bar = stRed
		}
		if r.exec == "" {
			bar = stFaint
		}
		lead = line{{"▎ ", bar}}
	}
	text := strings.TrimSuffix(r.Text, r.id)
	switch r.kind {
	case kindStart:
		lead = append(lead, span{"$ ", stAccent})
		style = stTitle
		text = strings.TrimPrefix(text, "$ ")
		tag = line{{r.id, stFaint}}
	case kindExit:
		icon := "✓ "
		style = stGreen
		if r.failed {
			icon, style = "✗ ", stRed
		}
		lead = append(lead, span{"  " + icon, style})
		tag = line{{r.id, stFaint}}
	case kindOutput:
		lead = append(lead, span{"  ", stBase})
		style = stDim
		if r.stream == "stderr" {
			style = stRed
		}
		if i := strings.IndexByte(r.Text, '\n'); i >= 0 {
			text = r.Text[i+1:]
		} else {
			text = ""
		}
		if expanded {
			text = r.Text[:max(strings.IndexByte(r.Text, '\n'), 0)] + "\n" + text
		}
	}
	if r.Truncated {
		text += t.truncated
	}
	if !expanded {
		return lead, []string{strings.ReplaceAll(text, "\n", " | ")}, style, tag
	}
	parts := strings.Split(text, "\n")
	if len(parts) > 16 {
		parts = append(parts[:15], t.displayTruncated)
	}
	return lead, parts, style, tag
}

func (m *Model) paneLines(t uiText, pane Pane, width, height int) []line {
	p := &m.Panes[pane]
	status, done := m.execStatuses(), m.settled()
	lines := make([]line, 0, height)
	for _, r := range m.paneRows(pane) {
		if r.Seq < p.AnchorSeq {
			continue
		}
		expanded := p.ExpandAll || p.Expanded[r.Seq]
		lead, parts, style, tag := m.rowSpans(t, r, status, done, expanded)
		for i, part := range parts {
			l := lead
			if i > 0 {
				l = line{{strings.Repeat(" ", lead.width()), stBase}}
				if len(lead) > 0 && r.kind != kindFile {
					l = line{lead[0], {strings.Repeat(" ", max(lead.width()-cells(lead[0].text), 0)), stBase}}
				}
			}
			avail := max(width-l.width(), 0)
			var right line
			if i == 0 && tag.width() < avail/2 {
				right = tag
			}
			textW := max(avail-right.width(), 0)
			if r.kind == kindFile {
				part = elide(part, textW+p.Horizontal)
			}
			row := join(l, line{{CellSlice(part, p.Horizontal, textW), style}}, right)
			row = fit(width, stBase, row...)
			if r.Seq == p.SelectedSeq && pane == m.Focus {
				row = selected(row)
			}
			lines = append(lines, row)
			if len(lines) >= height {
				return lines
			}
		}
	}
	if len(lines) == 0 {
		empty := t.emptyCommands
		if pane == Files {
			empty = t.emptyFiles
		}
		if p.Filter != "" {
			empty = fmt.Sprintf(t.noMatch, p.Filter)
		}
		for i := 0; i < max(height/2-1, 0); i++ {
			lines = append(lines, line{})
		}
		lines = append(lines, centered(width, line{{empty, stFaint}}))
	}
	return lines
}

func (m *Model) paneTitle(t uiText, pane Pane, single bool) (title, right line) {
	p := &m.Panes[pane]
	name := t.commands
	if pane == Files {
		name = t.files
	}
	title = line{{name, stTitle}}
	if single {
		title = append(title, span{t.tabSwitch, stDim})
	}
	if p.Filter != "" && !m.Searching {
		title = append(title, span{fmt.Sprintf(t.filter, p.Filter), stCyan})
	}
	nc, nf := m.counts()
	n := nc
	if pane == Files {
		n = nf
	}
	right = line{{fmt.Sprintf(t.count, n), stDim}}
	switch {
	case !p.AtBottom && p.Unread > 0:
		right = line{{fmt.Sprintf(t.unread, p.Unread), stWarn}}
	case !p.AtBottom:
		right = line{{t.history, stWarn}}
	}
	return title, right
}

func (m *Model) panePanel(t uiText, pane Pane, pg paneGeom, single bool) []line {
	bc := bdCmd
	if pane == Files {
		bc = bdFile
	}
	if pane == m.Focus {
		bc = bdFocus
	}
	title, right := m.paneTitle(t, pane, single)
	keys := t.cmdKeys
	switch {
	case single:
		keys = t.singleKeys
	case pane == Files:
		keys = t.fileKeys
	}
	foot := m.keyTabs(keys)
	if m.Searching && pane == m.Focus {
		foot = line{{fmt.Sprintf(t.search, m.Panes[pane].Filter), stAccent}, {"  " + t.searchHelp, stDim}}
	}
	return panel(pg.frame, bc, title, right, foot, nil, m.paneLines(t, pane, pg.body.w, pg.body.h))
}

// --- pages ------------------------------------------------------------------

type canvas struct {
	rows []line
	w    int
}

func newCanvas(w, h int) *canvas {
	c := &canvas{rows: make([]line, h), w: w}
	for i := range c.rows {
		c.rows[i] = line{{strings.Repeat(" ", w), stBase}}
	}
	return c
}

// put draws block lines at x,y, replacing the cells they cover.
func (c *canvas) put(x, y int, block []line) {
	for i, l := range block {
		if y+i < 0 || y+i >= len(c.rows) {
			continue
		}
		row := c.rows[y+i]
		lw := min(l.width(), c.w-x)
		if lw <= 0 {
			continue
		}
		left := cutLine(row, 0, x)
		right := cutLine(row, x+lw, c.w-x-lw)
		c.rows[y+i] = join(left, fit(lw, stBase, l...), right)
	}
}

// cutLine returns the cells [from, from+n) of a fitted line.
func cutLine(l line, from, n int) line {
	if n <= 0 {
		return nil
	}
	var out line
	pos := 0
	for _, s := range l {
		w := cells(s.text)
		if pos+w <= from || pos >= from+n {
			pos += w
			continue
		}
		start := max(from-pos, 0)
		end := min(from+n-pos, w)
		out = append(out, span{CellSlice(s.text, start, end-start), s.style})
		pos += w
	}
	return fit(n, stBase, out...)
}

func (m *Model) renderWaiting(t uiText, g geom) []line {
	c := newCanvas(m.Width, m.Height)
	s, st := m.stateText(t)
	header := line{{" ", stBase}, {" syt ", stBrand}, {"  Share Your Terminal   ", stTitle}, {" " + s + " ", st}}
	c.put(0, 0, []line{spread(m.Width, header, line{{t.stop, stStop}, {" ", stBase}})})
	bw := g.conn.frame.w
	x := g.conn.frame.x
	if g.domo {
		art := m.domo(true)
		say := []line{{{"Domo", stAccent}, {":", stDim}}}
		switch m.state() {
		case stateConnecting:
			say = append(say, line{{t.domoConnecting, stBase}})
		case statePreparing:
			if m.Share.GatewayFailed {
				say = append(say, line{{t.domoFailed, stWarn}})
			} else {
				say = append(say, line{{t.domoPreparing, stBase}})
			}
		case stateWaiting:
			say = append(say, line{{t.domoWaiting, stBase}}, line{{t.domoWaiting2, stDim}})
		}
		var block []line
		for i, a := range art {
			l := fit(mascot.Width+3, stBase, a...)
			if j := i - 2; j >= 0 && j < len(say) {
				l = join(l, say[j])
			}
			block = append(block, l)
		}
		bwid := 0
		for _, b := range block {
			bwid = max(bwid, b.width())
		}
		c.put(x+max((bw-bwid)/2, 0), g.waitTop, block)
	}
	inner := g.conn.frame.inner()
	body := append([]line{{}}, m.slab(g.conn, inner.w)...)
	body = append(body, line{}, m.copyButton(t, inner.w), line{})
	c.put(x, g.conn.frame.y, panel(g.conn.frame, bdConn, line{{t.conn, stCyanBold}}, line{{t.connLocal, stDim}}, nil, nil, body))
	status := line{{s, stBase}}
	var hint line
	if m.state() == statePreparing && m.Share.GatewayFailed {
		status = line{{t.gatewayHelp, stWarn}}
	} else if m.state() == stateWaiting {
		var waited time.Duration
		if !m.waitingSince.IsZero() {
			waited = m.now.Sub(m.waitingSince)
		}
		status = line{{m.spinner() + " ", stWarn}, {t.waiting, stBase}, {fmt.Sprintf(t.waited, clock(waited)), stDim}}
		hint = line{{t.autoSwitch, stFaint}}
	}
	y := g.conn.frame.y + g.conn.frame.h + 1
	c.put(x, y, []line{centered(bw, status), centered(bw, hint)})
	footer := t.stopFooter
	if m.Share.Command != "" {
		footer = t.waitFooter
	}
	c.put(0, m.height()-1, []line{centered(m.Width, line{{footer, stFaint}})})
	return c.rows
}

func (m *Model) renderActivity(t uiText, g geom) []line {
	c := newCanvas(m.Width, m.Height)
	c.put(g.session.x, g.session.y, m.sessionPanel(t, g.session, g.domo))
	if g.net.w > 0 {
		c.put(g.net.x, g.net.y, m.netPanel(t, g.net))
	}
	if g.conn.frame.w > 0 {
		c.put(g.conn.frame.x, g.conn.frame.y, m.connPanel(t, g.conn))
	}
	for p := Commands; p <= Files; p++ {
		if pg := g.panes[p]; pg.visible {
			c.put(pg.frame.x, pg.frame.y, m.panePanel(t, p, pg, g.single))
		}
	}
	return c.rows
}

// renderCompact is the fallback for terminals too small for panels: a title
// row with the stop region, the command, the focused pane and a status row.
func (m *Model) renderCompact(t uiText, g geom) []line {
	rows := make([]line, 0, m.Height)
	s, st := m.stateText(t)
	left := line{{" Share Your Terminal ", stAccent}}
	if s != "" {
		left = append(left, span{" ", stBase}, span{" " + s + " ", st})
	}
	stop := g.stop.w
	rows = append(rows, join(fit(m.Width-stop, stBase, left...), fitRightSpan(stop, span{t.stopShort, stStop})))
	for _, r := range m.compactCommandRows() {
		st := stAccent
		if m.Share.Command == "" {
			st = stDim
		}
		rows = append(rows, fit(m.Width, stBase, span{" " + r, st}))
	}
	pg := g.panes[m.Focus]
	title, right := m.paneTitle(t, m.Focus, true)
	rows = append(rows, spread(m.Width, append(line{{">", stAccent}}, title...), right))
	for _, l := range m.paneLines(t, m.Focus, m.Width, pg.body.h) {
		rows = append(rows, fit(m.Width, stBase, l...))
	}
	for len(rows) < m.height()-1 {
		rows = append(rows, fit(m.Width, stBase))
	}
	rows = rows[:m.height()-1]
	status := m.notices(t)
	switch {
	case m.copyShown() != CopyNone:
		b := m.copyButton(t, m.Width-1)
		status = line{{strings.TrimSpace(b.plain()), stAccent}}
		if m.copyShown() == CopyFailed {
			status = line{{strings.TrimSpace(b.plain()), stWarn}}
		}
	case m.Searching:
		status = line{{fmt.Sprintf(t.search, m.Panes[m.Focus].Filter), stAccent}, {"  " + t.searchHelp, stDim}}
	case len(status) == 0 && m.metrics.present:
		status = line{{t.recv + " ", stDim}, {rateText(m.metrics.rate, false), stRxBold}, {"  " + t.sent + " ", stDim}, {rateText(m.metrics.rate, true), stTxBold}, {"  " + t.relay, stDim}, {relayText(m.metrics.snap), stBase}}
	case len(status) == 0:
		status = m.keyTabs(t.singleKeys)
	}
	return append(rows, fit(m.Width, stBase, append(line{{" ", stBase}}, status...)...))
}

// fitRightSpan right-aligns one span in width cells, clipping its end.
func fitRightSpan(width int, s span) line {
	if width <= 0 {
		return nil
	}
	w := cells(s.text)
	if w >= width {
		return line{{CellSlice(s.text, 0, width), s.style}}
	}
	return line{{strings.Repeat(" ", width-w), stBase}, s}
}

// renderLines returns every styled row, exactly Height rows of Width cells.
func (m *Model) renderLines() []line {
	t := textFor(m.Language)
	g := m.geometry()
	var rows []line
	switch g.page {
	case pageWaiting:
		rows = m.renderWaiting(t, g)
	case pageActivity:
		rows = m.renderActivity(t, g)
	default:
		rows = m.renderCompact(t, g)
	}
	out := make([]line, m.Height)
	for i := range out {
		var l line
		if i < len(rows) {
			l = rows[i]
		}
		out[i] = fit(m.Width, stBase, l...)
	}
	if m.footerShown() {
		out[m.Height-1] = m.footerLine()
	}
	return out
}

// Render returns plain safe rows for tests and accessible consumers.
func (m *Model) Render() string {
	lines := m.renderLines()
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.plain()
	}
	return strings.Join(out, "\r\n")
}

// styled writes a row, emitting a style only where it changes; every style
// is a complete reset, so dropping repeats changes nothing on screen.
func styled(b *strings.Builder, l line) {
	cur := ""
	for _, s := range l {
		if s.style != cur {
			b.WriteString(s.style)
			cur = s.style
		}
		b.WriteString(s.text)
	}
}

// Lines returns the styled rows; the runtime rewrites only rows that change.
func (m *Model) Lines() []string {
	lines := m.renderLines()
	out := make([]string, len(lines))
	for i, l := range lines {
		var b strings.Builder
		styled(&b, l)
		b.WriteString("\x1b[0m")
		out[i] = b.String()
	}
	return out
}

// Frame owns every terminal control it emits: only the fixed SGR styles
// above. No untrusted escape reaches it, and nothing here writes the
// clipboard, the title or any other terminal state; a copy the user asks
// for is a separate runtime write.
func (m *Model) Frame() string {
	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, l := range m.renderLines() {
		if i > 0 {
			b.WriteString("\r\n")
		}
		styled(&b, l)
	}
	b.WriteString("\x1b[0m")
	return b.String()
}
