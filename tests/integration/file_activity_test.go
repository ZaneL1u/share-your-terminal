package integration

import (
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type p04Recorder struct {
	mu      sync.Mutex
	events  []activity.Event
	changed chan struct{}
}

func newP04Recorder() *p04Recorder { return &p04Recorder{changed: make(chan struct{}, 1)} }
func (r *p04Recorder) TryPublish(e activity.Event) bool {
	r.mu.Lock()
	if len(r.events) < 1000 {
		r.events = append(r.events, e)
	}
	r.mu.Unlock()
	select {
	case r.changed <- struct{}{}:
	default:
	}
	return true
}
func (r *p04Recorder) snapshot() []activity.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]activity.Event(nil), r.events...)
}
func TestP04FileActivity(t *testing.T) {
	r := newP04Recorder()
	s := p04SFTP(t, p04Clients(t, r, nil)())
	path := filepath.Join(t.TempDir(), "local event 文件")
	p04RoundTrip(t, s, path, 2<<20)
	if f, e := s.Open(filepath.ToSlash(path + "missing")); e == nil {
		f.Close()
		t.Fatal("missing accepted")
	}
	events := r.snapshot()
	results := map[string]activity.Event{}
	progress := 0
	for _, e := range events {
		if e.ConnectionID == "" || e.ChannelID == "" || e.OperationID == "" || e.Duration < 0 || e.At.IsZero() {
			t.Fatal("missing correlation/time")
		}
		if e.Kind == activity.FileProgress {
			progress++
		}
		if e.Kind == activity.FileResult {
			results[e.Direction] = e
		}
	}
	for _, direction := range []string{"upload", "download"} {
		e := results[direction]
		if direction == "download" && e.Result == "failed" {
			for _, v := range events {
				if v.Kind == activity.FileResult && v.Direction == direction && v.Result == "completed" {
					e = v
				}
			}
		}
		if e.Bytes != 2<<20 || e.Result != "completed" {
			t.Fatal("final transfer outcome", direction, e.Bytes, e.Result)
		}
	}
	if progress < 4 {
		t.Fatal("progress not aggregated")
	}
	failed := false
	for _, e := range events {
		if e.Kind == activity.FileResult && e.Result == "failed" && e.Bytes == 0 {
			failed = true
		}
	}
	if !failed {
		t.Fatal("fake failure completion")
	}
	if st, e := os.Stat(path); e != nil || st.Size() != 2<<20 {
		t.Fatal("actual file")
	}
}
