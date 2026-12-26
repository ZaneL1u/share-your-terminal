// Package tui provides a bounded target-local activity view, without remote RPC.
package tui

import (
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxRows bounds sanitized observation rows retained by one model.
const MaxRows = 4096

// MaxViewBytes bounds the model-owned sanitized display payload.
const MaxViewBytes = 2 << 20

// MaxRowText bounds the UTF-8 bytes retained for one display observation.
const MaxRowText = 512

// MaxStreams bounds independently owned incremental output parser contexts.
const MaxStreams = 512

// Pane identifies independent chronological observations.
type Pane uint8

const (
	// Commands identifies the command, output and execution-result pane.
	Commands Pane = iota
	// Files identifies the observed file-operation and transfer pane.
	Files
)

// PaneState is owned by one pane. Only End restores follow after navigation.
type PaneState struct {
	Filter                         string
	AnchorSeq, SelectedSeq, Unread uint64
	AtBottom                       bool
	Horizontal                     int
	Expanded                       map[uint64]bool
	ExpandAll                      bool
	seen                           uint64
}

// Row retains a bounded sanitized display, never an Event or raw payload.
// Text is what filters match. Source sequence and display order are distinct.
type Row struct {
	Seq       uint64 // stable display order, including multiple PTY lines per event
	source    uint64 // first contributing store event
	Pane      Pane
	Text      string
	Truncated bool
	kind      rowKind
	id        string // " #abcd" correlation tag, part of Text
	exec      string // execution key for the status bar color
	stream    string // stdout, stderr or pty for output rows
	failed    bool   // exit/cancel that did not succeed, or a failed file result
	file      fileInfo
}

type rowKind uint8

const (
	kindStart rowKind = iota + 1
	kindOutput
	kindExit
	kindFile
)

// fileInfo is the sanitized, bounded display of one file observation.
type fileInfo struct {
	op, dir, path, result string
	opID                  string // operation key, so a finished result settles its start row
	bytes                 uint64
	progress              bool
}
type streamKey struct{ execution, connection, channel, stream string }
type streamState struct {
	parser controller.Sanitizer
	last   uint64
	line   uint64 // open PTY row, zero after a newline
	column int
}

// Model is single-owner. Refresh reads one bounded page so input has priority
// between pages. A new session store requires a new model, releasing the old one.
type Model struct {
	Store         *activity.Store
	metrics       metricsView
	Panes         [2]PaneState
	Focus         Pane
	Width, Height int
	Rows          []Row
	Gap, Evicted  uint64
	Exhausted     bool
	AnchorEvicted [2]bool
	Searching     bool
	cursor        uint64
	serial        uint64
	bytes         int
	// ViewEvicted counts projection rows retired by its own memory budget.
	ViewEvicted uint64
	// Share is the sanitized local helper command and optional helper list.
	// ShowShare reserves its header rows; a view without a source omits them.
	Share     Share
	ShowShare bool
	// Language selects fixed local wording: "zh-CN" or English.
	Language string
	// Account is the local account name shown in the session panel.
	Account string
	streams map[streamKey]*streamState
	// The view clock (see Tick) and the local copy request and feedback.
	now, started, waitingSince   time.Time
	copyRequested, repoRequested bool
	copyResult                   CopyResult
	copyAt                       time.Time
}

// NewModel creates a single-owner view with independent panes following latest.
// The caller owns store lifecycle and must replace the model for a new store.
func NewModel(store *activity.Store) *Model {
	m := &Model{Store: store, Width: 80, Height: 24, streams: make(map[streamKey]*streamState)}
	for i := range m.Panes {
		m.Panes[i] = PaneState{AtBottom: true, Expanded: make(map[uint64]bool)}
	}
	return m
}
func keyPart(s string) string { return strings.Clone(s[:min(64, len(s))]) }
func fileKind(k activity.Kind) bool {
	return k == activity.FileOperation || k == activity.FileProgress || k == activity.FileResult
}
func safeField(s string, limit int) string {
	var parser controller.Sanitizer
	var b strings.Builder
	emit := func(r rune) {
		if b.Len()+utf8.RuneLen(r) <= limit {
			b.WriteRune(r)
		}
	}
	parser.Feed([]byte(s), emit)
	parser.Finish(emit)
	return b.String()
}
func (m *Model) newStream(key streamKey, seq uint64) *streamState {
	if len(m.streams) >= MaxStreams {
		var oldest streamKey
		seq := ^uint64(0)
		for k, v := range m.streams {
			if v.last < seq {
				seq = v.last
				oldest = k
			}
		}
		delete(m.streams, oldest)
	}
	st := &streamState{last: seq}
	m.streams[key] = st
	return st
}
func (m *Model) outputStream(e activity.Event) *streamState {
	key := streamKey{keyPart(e.ExecutionID), keyPart(e.ConnectionID), keyPart(e.ChannelID), keyPart(e.Stream)}
	st := m.streams[key]
	if st == nil {
		st = m.newStream(key, e.Seq)
		st.parser.SuppressUntilBoundary()
	}
	st.last = e.Seq
	return st
}

func (m *Model) display(e activity.Event) Row {
	pane := Commands
	if fileKind(e.Kind) {
		pane = Files
	}
	var text string
	truncated := e.Truncated
	row := Row{source: e.Seq, Pane: pane}
	if pane == Files {
		parts := []string{e.Operation, e.Direction, e.Path}
		if e.Bytes > 0 {
			parts = append(parts, humanBytes(float64(e.Bytes)))
		}
		raw := strings.Join(strings.Fields(strings.Join(append(parts, e.Result), " ")), " ")
		truncated = truncated || len(raw) > MaxRowText
		text = safeField(raw, MaxRowText)
		row.kind = kindFile
		row.failed = e.Result == "failed"
		row.file = fileInfo{op: safeField(e.Operation, 32), dir: safeField(e.Direction, 16), path: safeField(e.Path, MaxRowText),
			result: safeField(e.Result, 16), bytes: e.Bytes, progress: e.Kind == activity.FileProgress || e.Result == "pending",
			opID: keyPart(safeField(e.OperationID, 160))}
	} else if e.Kind == activity.Chunk {
		st := m.outputStream(e)
		var b strings.Builder
		st.parser.Feed([]byte(e.Data), func(r rune) {
			if b.Len()+utf8.RuneLen(r) <= MaxRowText-48 {
				b.WriteRune(r)
			} else {
				truncated = true
			}
		})
		text = streamLabel(e) + shortID(e.ExecutionID) + "\n" + strings.TrimRight(b.String(), "\r\n")
		row.kind, row.stream = kindOutput, streamLabel(e)
	} else {
		text = executionText(e) + shortID(e.ExecutionID)
		row.kind = kindStart
		if e.Kind != activity.Started {
			row.kind = kindExit
			row.failed = e.Kind == activity.Cancelled || !e.HasExit || e.Exit != 0 || e.Signal != ""
		}
		truncated = truncated || len(text) > MaxRowText
		text = safeField(text, MaxRowText)
		if e.Kind == activity.Started {
			for _, stream := range []string{"stdout", "stderr", "pty"} {
				m.newStream(streamKey{keyPart(e.ExecutionID), keyPart(e.ConnectionID), keyPart(e.ChannelID), stream}, e.Seq)
			}
		}
		if e.Kind == activity.Exited || e.Kind == activity.Cancelled {
			for k := range m.streams {
				if k.execution == keyPart(e.ExecutionID) && k.connection == keyPart(e.ConnectionID) && k.channel == keyPart(e.ChannelID) {
					delete(m.streams, k)
				}
			}
		}
	}
	if len(text) > MaxRowText {
		text = safeField(text, MaxRowText)
		truncated = true
	}
	if pane == Commands {
		row.id = shortID(e.ExecutionID)
		row.exec = keyPart(safeField(e.ExecutionID, 64))
	}
	row.Text, row.Truncated = text, truncated
	return row
}

// rowBytes is what one retained row counts against MaxViewBytes.
func rowBytes(r Row) int { return len(r.Text) + len(r.file.path) + len(r.file.opID) + len(r.exec) }

// shortID is a short correlation tag for interleaved executions.
func shortID(id string) string {
	r := []rune(safeField(id, 64))
	if len(r) == 0 {
		return ""
	}
	return " #" + string(r[:min(4, len(r))])
}

// streamLabel names which output a chunk came from.
func streamLabel(e activity.Event) string {
	switch {
	case e.PTY:
		return "pty"
	case e.Stream == "stderr":
		return "stderr"
	default:
		return "stdout"
	}
}

// executionText is one readable start/end line; the exit status stays visible.
func executionText(e activity.Event) string {
	command := e.Command
	if e.PTY {
		command = strings.TrimSpace(command + " (pty)")
	}
	var text string
	switch {
	case e.Kind == activity.Started:
		text = "$ " + command
	case e.Kind == activity.Cancelled:
		text = "cancelled  " + command
	case e.HasExit:
		text = fmt.Sprintf("exit %d  %s", e.Exit, command)
	default:
		text = "ended  " + command
	}
	if e.Signal != "" {
		text += "  signal " + e.Signal
	}
	return text
}

func matches(row Row, p *PaneState) bool {
	return p.Filter == "" || strings.Contains(strings.ToLower(row.Text), strings.ToLower(p.Filter))
}

// Refresh processes at most one store window. Returned true means more is ready.
func (m *Model) Refresh() bool {
	if m.Store == nil {
		return false
	}
	w := m.Store.ReadWindow(m.cursor, activity.MaxWindow)
	m.Gap = w.Dropped
	m.Evicted = w.Evicted
	m.Exhausted = w.Exhausted
	for len(m.Rows) > 0 && m.Rows[0].source < w.First {
		m.removeFirst()
	}
	for _, e := range w.Events {
		m.cursor = e.Seq
		if e.Kind == activity.Chunk && e.PTY {
			m.displayPTY(e)
		} else {
			m.addRow(m.display(e))
		}
	}
	first := w.First
	if len(m.Rows) > 0 {
		first = m.Rows[0].source
	}
	for k, v := range m.streams {
		if v.last < first {
			delete(m.streams, k)
		}
	}
	for pane := Commands; pane <= Files; pane++ {
		p := &m.Panes[pane]
		rows := m.paneRows(pane)
		retained := make(map[uint64]bool, len(rows))
		for _, r := range rows {
			retained[r.Seq] = true
		}
		for seq := range p.Expanded {
			if !retained[seq] {
				delete(p.Expanded, seq)
			}
		}
		if len(rows) == 0 {
			p.AnchorSeq = 0
			p.SelectedSeq = 0
			continue
		}
		if p.AtBottom {
			m.follow(pane)
		} else if p.AnchorSeq < rows[0].Seq {
			p.AnchorSeq = rows[0].Seq
			p.SelectedSeq = p.AnchorSeq
			m.AnchorEvicted[pane] = true
		}
	}
	return w.More
}
func (m *Model) addRow(row Row) uint64 {
	m.serial++
	row.Seq = m.serial
	m.Rows = append(m.Rows, row)
	m.bytes += rowBytes(row)
	p := &m.Panes[row.Pane]
	if !p.AtBottom && matches(row, p) && p.Unread != ^uint64(0) {
		p.Unread++
	}
	m.trimRows()
	return row.Seq
}

func (m *Model) trimRows() {
	for len(m.Rows) > MaxRows || m.bytes > MaxViewBytes {
		m.ViewEvicted++
		m.removeFirst()
	}
}

func (m *Model) removeFirst() {
	m.bytes -= rowBytes(m.Rows[0])
	m.Rows[0] = Row{}
	m.Rows = m.Rows[1:]
}
func (m *Model) paneRows(pane Pane) []Row {
	rows := make([]Row, 0, len(m.Rows)/2)
	for _, r := range m.Rows {
		if r.Pane == pane && matches(r, &m.Panes[pane]) {
			rows = append(rows, r)
		}
	}
	return rows
}

// bodyHeight is how many rows the pane shows in the current layout.
func (m *Model) bodyHeight(pane Pane) int {
	r := m.geometry().panes[pane].body
	if r.h <= 0 {
		r = m.geometry().panes[m.Focus].body
	}
	return max(1, r.h)
}
func (m *Model) follow(pane Pane) {
	p := &m.Panes[pane]
	rows := m.paneRows(pane)
	p.Unread = 0
	p.seen = m.serial
	if len(rows) == 0 {
		p.AnchorSeq = 0
		p.SelectedSeq = 0
		return
	}
	start := len(rows) - 1
	lines := m.rowLines(rows[start], p)
	for start > 0 && lines+m.rowLines(rows[start-1], p) <= m.bodyHeight(pane) {
		start--
		lines += m.rowLines(rows[start], p)
	}
	p.AnchorSeq = rows[start].Seq
	p.SelectedSeq = rows[len(rows)-1].Seq
}

// End restores follow and clears unread only for this pane.
func (m *Model) End(pane Pane) {
	if pane > Files {
		return
	}
	m.Panes[pane].AtBottom = true
	m.AnchorEvicted[pane] = false
	m.follow(pane)
}

// Scroll preserves a sequence anchor as observations arrive.
func (m *Model) Scroll(pane Pane, delta int) {
	if pane > Files {
		return
	}
	p := &m.Panes[pane]
	rows := m.paneRows(pane)
	if len(rows) == 0 {
		return
	}
	pos := 0
	for i, r := range rows {
		if r.Seq >= p.AnchorSeq {
			pos = i
			break
		}
	}
	pos = max(0, min(len(rows)-1, pos+delta))
	if p.AtBottom {
		p.seen = m.serial
	}
	p.AtBottom = false
	p.AnchorSeq = rows[pos].Seq
	p.SelectedSeq = p.AnchorSeq
}

// SetFilter affects bounded displayed text, never real execution or stream bytes.
func (m *Model) SetFilter(pane Pane, filter string) {
	if pane > Files {
		return
	}
	p := &m.Panes[pane]
	p.Filter = safeField(filter, 128)
	p.Unread = 0
	rows := m.paneRows(pane)
	for _, r := range rows {
		if !p.AtBottom && r.Seq > p.seen {
			p.Unread++
		}
	}
	if p.AtBottom {
		m.follow(pane)
		return
	}
	for _, r := range rows {
		if r.Seq >= p.AnchorSeq {
			p.AnchorSeq = r.Seq
			p.SelectedSeq = r.Seq
			return
		}
	}
	if len(rows) > 0 {
		p.AnchorSeq = rows[len(rows)-1].Seq
		p.SelectedSeq = p.AnchorSeq
	} else {
		p.AnchorSeq = 0
		p.SelectedSeq = 0
	}
}

// Resize clamps frame memory and work even if OS dimensions are broken.
func (m *Model) Resize(w, h int) {
	m.Width = max(1, min(512, w))
	m.Height = max(5, min(200, h))
	for p := Commands; p <= Files; p++ {
		if m.Panes[p].AtBottom {
			m.follow(p)
		}
	}
}
func (m *Model) rowLines(r Row, p *PaneState) int {
	if p.ExpandAll || p.Expanded[r.Seq] {
		return min(16, strings.Count(r.Text, "\n")+1)
	}
	return 1
}

// RetainedBytes excludes fixed row/parser metadata; no raw payload is retained.
func (m *Model) RetainedBytes() int { return m.bytes }
