package tui

import (
	"strings"
	"unicode/utf8"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// displayPTY updates one visible, unfinished line per terminal. Only the
// sanitized row survives a read. Neither read boundaries nor partial UTF-8
// characters create lines. This is a transcript, not a full screen emulator.
func (m *Model) displayPTY(e activity.Event) {
	st := m.outputStream(e)
	id := shortID(e.ExecutionID)
	prefix := "pty" + id + "\n"
	limit := MaxRowText - len(prefix)
	row := Row{Pane: Commands, kind: kindOutput, stream: "pty", id: id,
		source: e.Seq, exec: keyPart(safeField(e.ExecutionID, 64))}
	var line []rune
	if st.line != 0 && len(m.Rows) > 0 && st.line >= m.Rows[0].Seq {
		old := m.Rows[st.line-m.Rows[0].Seq]
		_, text, _ := strings.Cut(old.Text, "\n")
		line = []rune(text)
		row.Truncated = old.Truncated
	} else {
		st.line, st.column = 0, 0
	}
	dirty := e.Truncated
	row.Truncated = row.Truncated || dirty
	flush := func() {
		text := string(line)
		if len(text) > limit {
			text = text[:limit]
			for !utf8.ValidString(text) {
				text = text[:len(text)-1]
			}
			row.Truncated = true
		}
		row.Text = prefix + text
		if st.line == 0 {
			st.line = m.addRow(row)
			return
		}
		// Display IDs are contiguous because eviction only retires a prefix.
		old := &m.Rows[st.line-m.Rows[0].Seq]
		p := &m.Panes[Commands]
		if !p.AtBottom && old.Seq > p.seen && p.Filter != "" && p.Unread != ^uint64(0) {
			before, after := matches(*old, p), matches(row, p)
			if !before && after {
				p.Unread++
			} else if before && !after && p.Unread > 0 {
				p.Unread--
			}
		}
		m.bytes += len(row.Text) - len(old.Text)
		old.Text, old.Truncated = row.Text, row.Truncated
		m.trimRows()
	}
	edit := func(op controller.LineEdit, n int) {
		switch op {
		case controller.LineHome:
			st.column = 0
		case controller.LineLeft:
			st.column = max(0, st.column-n)
		case controller.LineRight:
			st.column = min(limit, st.column+n)
		case controller.LineErase:
			if n == 2 {
				line = line[:0]
			} else {
				line = line[:min(len(line), st.column)]
			}
			row.Truncated = false
			dirty = st.line != 0 || len(line) != 0
		}
	}
	emit := func(r rune) {
		if r == '\n' {
			flush()
			st.line, st.column = 0, 0
			line = line[:0]
			dirty, row.Truncated = false, false
			return
		}
		dirty = true
		if st.column >= limit {
			row.Truncated = true
			return
		}
		for len(line) <= st.column {
			line = append(line, ' ')
		}
		line[st.column] = r
		st.column++
	}
	st.parser.FeedLine([]byte(e.Data), emit, edit)
	if dirty {
		flush()
	}
}
