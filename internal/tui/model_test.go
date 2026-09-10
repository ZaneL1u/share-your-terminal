package tui

import (
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"strings"
	"testing"
)

func drain(m *Model) {
	for m.Refresh() {
	}
}
func populate(t *testing.T, s *activity.Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		for _, e := range []activity.Event{{Kind: activity.Started, ExecutionID: fmt.Sprint(i), Command: fmt.Sprintf("command %d", i)}, {Kind: activity.FileOperation, OperationID: fmt.Sprint(i), Operation: "download", Path: fmt.Sprintf("file %d", i)}} {
			if !s.TryPublish(e) {
				t.Fatal("publish")
			}
		}
	}
}
func TestIndependentAnchorsUnreadFiltersAndEnd(t *testing.T) {
	s := activity.NewStore()
	populate(t, s, 20)
	m := NewModel(s)
	m.Resize(80, 10)
	drain(m)
	m.Scroll(Commands, -3)
	m.Scroll(Files, -2)
	a, b := m.Panes[Commands].AnchorSeq, m.Panes[Files].AnchorSeq
	m.SetFilter(Files, "download")
	populate(t, s, 2)
	drain(m)
	if m.Panes[Commands].AnchorSeq != a || m.Panes[Files].AnchorSeq != b || m.Panes[Commands].Unread != 2 || m.Panes[Files].Unread != 2 {
		t.Fatal(m.Panes)
	}
	m.SetFilter(Commands, "not present")
	s.TryPublish(activity.Event{Kind: activity.Started, Command: "other"})
	drain(m)
	if m.Panes[Commands].Unread != 0 {
		t.Fatal("nonmatching unread")
	}
	m.End(Files)
	if !m.Panes[Files].AtBottom || m.Panes[Files].Unread != 0 || m.Panes[Commands].AtBottom {
		t.Fatal("independent end")
	}
	m.SetFilter(Commands, "")
	if m.Panes[Commands].AtBottom {
		t.Fatal("filter restored follow")
	}
	m.Scroll(Commands, MaxRows)
	if m.Panes[Commands].AtBottom {
		t.Fatal("down restored follow")
	}
}
func TestEvictionAndBoundedStreams(t *testing.T) {
	s := activity.NewStore()
	populate(t, s, 30)
	m := NewModel(s)
	drain(m)
	m.Scroll(Commands, -MaxRows)
	m.Panes[Commands].Expanded[m.Panes[Commands].AnchorSeq] = true
	for i := 0; i < activity.MaxEntries+10; i++ {
		s.TryPublish(activity.Event{Kind: activity.Started, ExecutionID: fmt.Sprint(i), Command: strings.Repeat("x", 1000)})
	}
	drain(m)
	if !m.AnchorEvicted[Commands] || len(m.Rows) > MaxRows || m.RetainedBytes() > MaxViewBytes || len(m.streams) > MaxStreams || len(m.Panes[Commands].Expanded) != 0 {
		t.Fatal("bounds/eviction", len(m.Rows), m.RetainedBytes(), len(m.streams))
	}
}
func TestRealStoreIncrementalStreams(t *testing.T) {
	s := activity.NewStore()
	m := NewModel(s)
	publish := func(e activity.Event) { e.ExecutionID = "exec"; s.TryPublish(e); drain(m) }
	publish(activity.Event{Kind: activity.Started})
	publish(activity.Event{Kind: activity.Chunk, Stream: "stdout", Data: "\x1b]52;c;"})
	publish(activity.Event{Kind: activity.Chunk, Stream: "stderr", Data: "visible"})
	publish(activity.Event{Kind: activity.Chunk, Stream: "stdout", Data: "hidden\a中文"})
	for _, r := range m.Rows {
		if strings.Contains(r.Text, "hidden") || strings.ContainsRune(r.Text, 27) {
			t.Fatal("unsafe", r.Text)
		}
	}
	if !strings.Contains(m.Rows[2].Text, "visible") || !strings.Contains(m.Rows[3].Text, "中文") {
		t.Fatal(m.Rows)
	}
}

// TestSustainedHundredThousandEventsBounds keeps only one source event at a
// time, repeatedly refreshing the real store projection. It tests steady-state
// retention instead of constructing and draining a 100k input fixture once.
func TestSustainedHundredThousandEventsBounds(t *testing.T) {
	const total = 100000
	const batch = 100
	store := activity.NewStore()
	model := NewModel(store)
	model.Resize(80, 10)
	payload := strings.Repeat("visible match ", 48)
	var retiredExpansion [2]uint64
	var expectedUnread [2]uint64
	var anchor [2]uint64
	var sawViewTrim, sawStoreEviction, sawStreamLimit bool
	peakRows, peakText, peakStreams, peakExpansion := 0, 0, 0, 0
	for index := 0; index < total; index++ {
		execution := fmt.Sprintf("execution-%d", index/4)
		event := activity.Event{ExecutionID: execution, ConnectionID: "connection", ChannelID: "channel"}
		switch index % 4 {
		case 0:
			event.Kind, event.Command = activity.Started, "match "+payload
		case 1:
			event.Kind, event.Stream, event.Data = activity.Chunk, "stdout", "\x1b]52;c;secret"
		case 2:
			event.Kind, event.Stream, event.Data = activity.Chunk, "stdout", "secret\x1b\\"+payload
		case 3:
			event.Kind, event.OperationID = activity.FileOperation, execution
			event.Operation, event.Direction, event.Path = "download", "to-controller", "match "+payload
		}
		if !store.TryPublish(event) {
			t.Fatalf("synthetic producer rejected event %d", index)
		}
		if (index+1)%batch != 0 {
			continue
		}
		drain(model)
		if model.cursor != uint64(index+1) {
			t.Fatalf("projection failed to consume batch: %d/%d", model.cursor, index+1)
		}
		// Every batch crosses real parser and display state, including a split
		// clipboard string. Searching and expanding never retain the raw payload.
		for _, row := range model.Rows {
			if strings.Contains(row.Text, "secret") || strings.ContainsRune(row.Text, '\x1b') || len(row.Text) > MaxRowText {
				t.Fatal("unsafe or unbounded display row")
			}
		}
		if index+1 == batch {
			for pane := Commands; pane <= Files; pane++ {
				model.Scroll(pane, -MaxRows)
				model.SetFilter(pane, "match")
				anchor[pane] = model.Panes[pane].AnchorSeq
				retiredExpansion[pane] = anchor[pane]
				model.Panes[pane].Expanded[anchor[pane]] = true
			}
		} else {
			expectedUnread[Commands] += batch / 2 // start and completed stdout only
			expectedUnread[Files] += batch / 4
			for pane := Commands; pane <= Files; pane++ {
				state := &model.Panes[pane]
				if state.AtBottom || state.Unread != expectedUnread[pane] {
					t.Fatal("historical follow/matching unread drift", pane, state.Unread, expectedUnread[pane])
				}
				if !model.AnchorEvicted[pane] && state.AnchorSeq != anchor[pane] {
					t.Fatal("append moved retained anchor", pane)
				}
			}
		}
		// Exercise per-item and whole-pane expansion while history remains anchored.
		for pane := Commands; pane <= Files; pane++ {
			model.Focus = pane
			rows := model.paneRows(pane)
			if len(rows) == 0 {
				t.Fatal("missing matching pane")
			}
			model.Panes[pane].SelectedSeq = rows[len(rows)-1].Seq
			model.Apply(Input{Key: "enter"})
			model.Apply(Input{Text: "E"})
			if !model.Panes[pane].ExpandAll || model.Panes[pane].AtBottom {
				t.Fatal("expansion changed historical mode")
			}
			model.Panes[pane].ExpandAll = false
			retained := make(map[uint64]bool, len(rows))
			for _, row := range rows {
				retained[row.Seq] = true
			}
			for seq := range model.Panes[pane].Expanded {
				if !retained[seq] {
					t.Fatal("retired expansion retained", seq)
				}
			}
		}
		if len(model.Rows) > MaxRows || model.RetainedBytes() > MaxViewBytes || len(model.streams) > MaxStreams {
			t.Fatal("projection memory bound", len(model.Rows), model.RetainedBytes(), len(model.streams))
		}
		for key, stream := range model.streams {
			if len(key.execution) > 64 || len(key.connection) > 64 || len(key.channel) > 64 || len(key.stream) > 64 || stream.parser.PendingBytes() > 3 {
				t.Fatal("unbounded stream context")
			}
		}
		expanded := len(model.Panes[Commands].Expanded) + len(model.Panes[Files].Expanded)
		if expanded > len(model.Rows) {
			t.Fatal("expansion index exceeded retained rows")
		}
		stats := store.Stats()
		if stats.Entries > activity.MaxEntries || stats.Bytes > activity.MaxBytes || stats.Subscribers != 0 {
			t.Fatal("source store bounds or extra subscriber", stats)
		}
		peakRows = max(peakRows, len(model.Rows))
		peakText = max(peakText, model.RetainedBytes())
		peakStreams = max(peakStreams, len(model.streams))
		peakExpansion = max(peakExpansion, expanded)
		sawViewTrim = sawViewTrim || model.ViewEvicted > 0
		sawStoreEviction = sawStoreEviction || stats.Evicted > 0
		sawStreamLimit = sawStreamLimit || len(model.streams) == MaxStreams
	}
	for pane := Commands; pane <= Files; pane++ {
		if !model.AnchorEvicted[pane] || model.Panes[pane].Expanded[retiredExpansion[pane]] {
			t.Fatal("old anchor/expansion survived sustained eviction", pane)
		}
	}
	if !sawViewTrim || !sawStoreEviction || !sawStreamLimit {
		t.Fatal("test failed to exercise all retention limits", sawViewTrim, sawStoreEviction, sawStreamLimit)
	}
	commandUnread := model.Panes[Commands].Unread
	model.End(Files)
	if !model.Panes[Files].AtBottom || model.Panes[Files].Unread != 0 || model.Panes[Commands].AtBottom || model.Panes[Commands].Unread != commandUnread {
		t.Fatal("End affected the other pane")
	}
	model.SetFilter(Commands, "never-present")
	if model.Panes[Commands].Unread != 0 || model.Panes[Commands].AtBottom {
		t.Fatal("filter changed follow or matching unread")
	}
	model.SetFilter(Commands, "match")
	model.End(Commands)
	if !model.Panes[Commands].AtBottom || model.Panes[Commands].Unread != 0 {
		t.Fatal("final independent follow")
	}
	t.Logf("events=%d batches=%d peak_rows=%d peak_text_bytes=%d peak_streams=%d peak_expanded_ids=%d store_evicted=%d view_trimmed=%d", total, total/batch, peakRows, peakText, peakStreams, peakExpansion, store.Stats().Evicted, model.ViewEvicted)
}
