package process

import "sync"

// CleanupDiagnostics retains one fixed failure bit for this target process.
// It contains no command, path, output, identity or error text. Observe never
// blocks on a consumer, allocates a queue or creates a reporting goroutine.
// The zero value is usable; construct before sharing to use Changed.
type CleanupDiagnostics struct {
	once    sync.Once
	mu      sync.Mutex
	failed  bool
	changed chan struct{}
}

// NewCleanupDiagnostics creates a bounded local failure notification owner.
func NewCleanupDiagnostics() *CleanupDiagnostics {
	return &CleanupDiagnostics{changed: make(chan struct{})}
}

// Observe consumes the final cleanup result independently of remote completion.
// Repeated reports from concurrent Close and stream owners are idempotent.
func (d *CleanupDiagnostics) Observe(r Result) {
	if d == nil || r.CleanupErr == nil {
		return
	}
	d.once.Do(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.failed = true
		if d.changed != nil {
			close(d.changed)
		}
	})
}

// Failed reports the sticky local cleanup failure state.
func (d *CleanupDiagnostics) Failed() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failed
}

// Changed is closed when the first cleanup failure is consumed.
func (d *CleanupDiagnostics) Changed() <-chan struct{} { return d.changed }

// Diagnostics returns the bounded target-local collector owned by this runner.
func (r *Runner) Diagnostics() *CleanupDiagnostics { return r.options.Diagnostics }
