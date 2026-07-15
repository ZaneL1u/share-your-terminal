package main

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
)

const localObservationPrefix = "SYT_SYNTHETIC_LOCAL "
const localObservationSize = 8192
const localObservationCount = 32

// This opt-in is confined to explicit local synthetic acceptance. It adds no
// network endpoint, user data, arbitrary writer/callback, or retained history.
type localObservation struct {
	Version uint8
	Role    uint8 // host 1, the only product role; helpers use standard OpenSSH
	Phase   uint8 // initial 0, active 1, retired registration 2
	Target  session.TargetLocalDiagnostics
}
type localObservationRecord struct {
	bytes [localObservationSize]byte
	n     int
}
type localObserver struct {
	mu     sync.Mutex
	count  int
	closed bool
	queue  chan localObservationRecord
	done   chan struct{}
	cancel context.CancelFunc
}
type localObserverKey struct{}

func observerFrom(ctx context.Context) *localObserver {
	o, _ := ctx.Value(localObserverKey{}).(*localObserver)
	return o
}
func newLocalObserver(enabled bool, output *os.File) *localObserver {
	if !enabled || output == nil {
		return nil
	}
	// This output owner is independent of target cancellation, allowing the final
	// joined observation. Close has a short bounded drain then cancels OS output.
	ctx, cancel := context.WithCancel(context.Background())
	controlled, closeOutput, e := controller.ContextOutput(ctx, output)
	if e != nil {
		cancel()
		return nil
	}
	o := &localObserver{queue: make(chan localObservationRecord, 4), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(o.done)
		defer closeOutput()
		for {
			select {
			case <-ctx.Done():
				return
			case r, ok := <-o.queue:
				if !ok {
					return
				}
				if _, e := controlled.Write(r.bytes[:r.n]); e != nil {
					return
				}
			}
		}
	}()
	return o
}
func (o *localObserver) emit(v localObservation) bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	refused := o.closed || o.count >= localObservationCount || len(o.queue) == cap(o.queue)
	o.mu.Unlock()
	if refused {
		return false
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw)+len(localObservationPrefix)+1 > localObservationSize {
		return false
	}
	var r localObservationRecord
	r.n = copy(r.bytes[:], localObservationPrefix)
	r.n += copy(r.bytes[r.n:], raw)
	r.bytes[r.n] = '\n'
	r.n++
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.count >= localObservationCount {
		return false
	}
	select {
	case o.queue <- r:
		o.count++
		return true
	default:
		return false
	}
}
func (o *localObserver) close() {
	if o == nil {
		return
	}
	o.mu.Lock()
	if !o.closed {
		o.closed = true
		close(o.queue)
	}
	o.mu.Unlock()
	timer := time.NewTimer(100 * time.Millisecond)
	select {
	case <-o.done:
		if !timer.Stop() {
			<-timer.C
		}
	case <-timer.C:
		o.cancel()
		<-o.done
	}
	o.cancel()
}
func (o *localObserver) host(phase uint8, t *session.Target) {
	if o != nil {
		o.emit(localObservation{Version: 1, Role: 1, Phase: phase, Target: t.LocalDiagnostics()})
	}
}
