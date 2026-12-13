package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rivo/uniseg"
)

// Share is the target-local helper connection information shown in the
// header: the one-line helper command and, only while the platform's
// show_helpers switch is on, helper names and fingerprints. It holds no
// secret. The view never writes it to the clipboard or anywhere but the
// local screen.
type Share struct {
	Command       string
	HasSessionID  bool
	GatewayFailed bool
	Helpers       []Helper
}

// Helper is one displayed helper. Both fields are sanitized before display.
type Helper struct {
	Name        string
	Fingerprint string
}

// ShareSource supplies the latest Share; it is polled on every render.
type ShareSource interface {
	Share() Share
}

// maxShareText bounds every displayed share field.
const maxShareText = 512

// displayText removes every control, format (including bidirectional
// overrides and isolates), line/paragraph separator and invalid rune, so a
// remote-supplied name cannot move the cursor, recolor or reorder the screen.
// Configuration already validates helper names; this is the display boundary.
func displayText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			continue
		}
		if unicode.IsSpace(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxShareText {
			break
		}
		b.WriteRune(r)
	}
	return safeField(strings.TrimSpace(b.String()), maxShareText)
}

// SetShare installs a sanitized share. A changed header height re-follows
// panes so their anchors fit the new body.
func (m *Model) SetShare(s Share) {
	next := Share{Command: displayText(s.Command), HasSessionID: s.HasSessionID, GatewayFailed: s.GatewayFailed}
	for _, h := range s.Helpers {
		name, fingerprint := displayText(h.Name), displayText(h.Fingerprint)
		if name == "" || fingerprint == "" {
			continue
		}
		next.Helpers = append(next.Helpers, Helper{Name: name, Fingerprint: fingerprint})
	}
	if m.ShowShare && next.Command == m.Share.Command &&
		next.HasSessionID == m.Share.HasSessionID && next.GatewayFailed == m.Share.GatewayFailed &&
		equalHelpers(next.Helpers, m.Share.Helpers) {
		return
	}
	m.Share = next
	m.ShowShare = true
	m.refollow()
}

func equalHelpers(a, b []Helper) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *Model) refollow() {
	for p := Commands; p <= Files; p++ {
		if m.Panes[p].AtBottom {
			m.follow(p)
		}
	}
}

// wrapCells splits text into rows of exactly width cells. The command is
// never clipped: a narrow terminal wraps it so every byte stays visible.
func wrapCells(text string, width int) []string {
	if width <= 0 {
		return nil
	}
	total := uniseg.StringWidth(text)
	var rows []string
	for offset := 0; offset < total || len(rows) == 0; offset += width {
		rows = append(rows, CellSlice(text, offset, width))
	}
	return rows
}
