// Package process owns target-local shell processes and their bounded streams.
package process

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const MaxCommand = 32768

var ErrRequest = errors.New("invalid execution request")
var ErrStart = errors.New("shell startup failed")
var ErrUnsupported = errors.New("unsupported process operation")

// ErrCleanup is a stable target-local diagnostic, never a remote shell status.
var ErrCleanup = errors.New("process cleanup failed")

// Terminal contains already validated RFC4254 dimensions and terminal modes.
type Terminal struct {
	Name          string
	Columns, Rows uint32
	Modes         map[byte]uint32
}

func (t Terminal) Validate() error {
	if t.Columns < 1 || t.Rows < 1 || t.Columns > 32767 || t.Rows > 32767 || len(t.Name) < 1 || len(t.Name) > 128 || strings.ContainsAny(t.Name, "\x00\r\n") || len(t.Modes) > 160 {
		return ErrRequest
	}
	for op, v := range t.Modes {
		if !ValidMode(op, v) {
			return ErrRequest
		}
	}
	return nil
}

// Request is a single process invocation. Cwd and Env are explicit local policy,
// never shell fragments; application stdin remains separate from command text.
type Request struct {
	ConnectionID, ChannelID string
	Command                 string
	Shell                   bool
	Terminal                *Terminal
	Env                     []string
}

// Options are copied at construction and cannot change an active execution.
type Options struct {
	Admission  *lifecycle.Session
	Shell, Cwd string
	// Environment nil inherits the target environment; non-nil, including empty,
	// is caller policy. The default Windows shell rebuilds only an inherited
	// PSModulePath in its own child copy. Explicit Shell preserves that path.
	Environment []string
	Sink        activity.Sink
	Diagnostics *CleanupDiagnostics
}
type Runner struct{ options Options }

func New(o Options) (*Runner, error) {
	if e := o.Admission.Check(); e != nil {
		return nil, e
	}
	if o.Cwd == "" {
		var e error
		o.Cwd, e = os.Getwd()
		if e != nil {
			return nil, ErrStart
		}
	}
	p, e := filepath.Abs(o.Cwd)
	if e != nil {
		return nil, ErrStart
	}
	info, e := os.Stat(p)
	if e != nil || !info.IsDir() {
		return nil, ErrStart
	}
	o.Cwd = p
	var inherited []string
	if o.Environment == nil {
		inherited = os.Environ()
	}
	o.Environment = launchEnvironment(o.Environment, inherited, o.Shell)
	if e = validateShell(&o); e != nil {
		return nil, e
	}
	if o.Diagnostics == nil {
		o.Diagnostics = NewCleanupDiagnostics()
	}
	return &Runner{o}, nil
}

// Result reports the actual shell process exit; a lost result never implies zero.
type Result struct {
	Exit       uint32
	HasExit    bool
	Signal     string
	Cancelled  bool
	Err        error
	CleanupErr error
}
type native struct {
	stdin          io.WriteCloser
	stdout, stderr io.ReadCloser
	wait           func() Result
	stop           func() error
	resize         func(Terminal) error
	signal         func(string) error
	cleanup        func() error
}

// Handle owns the original process identity, endpoints and exactly one wait.
// Call Close on every successful Start, including when streaming never begins.
// RunStreams joins every pump; its source must be closable on cancellation.
type Handle struct {
	id                               string
	connectionID, channelID, command string
	pty                              bool
	native                           *native
	sink                             activity.Sink
	ctx                              context.Context
	cancel                           context.CancelFunc
	waitOnce                         sync.Once
	result                           Result
	done                             chan struct{}
	cancelled                        atomic.Bool
	stateMu                          sync.Mutex
	finished                         bool
	startedAt                        time.Time
}

func (r *Runner) Start(ctx context.Context, q Request) (*Handle, error) {
	if len(q.ConnectionID) > 64 || len(q.ChannelID) > 64 {
		return nil, ErrRequest
	}
	if e := r.options.Admission.Check(); e != nil {
		return nil, e
	}
	if ctx == nil || ctx.Err() != nil || !utf8.ValidString(q.Command) || len(q.Command) > MaxCommand || strings.ContainsRune(q.Command, 0) || q.Shell && q.Command != "" {
		return nil, ErrRequest
	}
	if q.Terminal != nil && q.Terminal.Validate() != nil {
		return nil, ErrRequest
	}
	if len(q.Env) > 64 {
		return nil, ErrRequest
	}
	total := 0
	for _, s := range q.Env {
		total += len(s)
		if !strings.Contains(s, "=") || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return nil, ErrRequest
		}
	}
	if total > 32768 {
		return nil, ErrRequest
	}
	child, cancel := context.WithCancel(ctx)
	// Register creation before entering the native adapter. Stop must join even
	// a launch that raced its admission check and has not returned a handle yet.
	// startupDone publishes started (or nil on failure) to this sole watcher.
	startupDone := make(chan struct{})
	var started *Handle
	if e := r.options.Admission.Go(func(life context.Context) {
		select {
		case <-life.Done():
			cancel()
			<-startupDone
		case <-startupDone:
		}
		if started == nil {
			return
		}
		select {
		case <-life.Done():
			r.options.Diagnostics.Observe(started.Close())
		case <-started.done:
		}
	}); e != nil {
		cancel()
		return nil, e
	}
	defer close(startupDone)
	if child.Err() != nil {
		cancel()
		return nil, ErrStart
	}
	n, e := launch(r.options, q)
	if e != nil {
		cancel()
		return nil, ErrStart
	}
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		_ = n.stop()
		_ = n.wait()
		_ = n.cleanup()
		cancel()
		return nil, ErrStart
	}
	h := &Handle{id: hex.EncodeToString(id[:]), connectionID: q.ConnectionID, channelID: q.ChannelID, command: q.Command, pty: q.Terminal != nil, native: n, sink: r.options.Sink, startedAt: time.Now(), ctx: child, cancel: cancel, done: make(chan struct{})}
	h.emit(activity.Started, "", "", Result{})
	h.command = ""
	started = h
	return h, nil
}
func (h *Handle) ID() string { return h.id }
func (h *Handle) emit(k activity.Kind, stream, data string, r Result) {
	if h.sink != nil {
		command := ""
		if k == activity.Started {
			command = h.command
		}
		outcome, code := "", ""
		if k == activity.Exited || k == activity.Cancelled {
			switch {
			case r.Cancelled || k == activity.Cancelled:
				outcome, code = "cancelled", "CANCELLED"
			case r.HasExit:
				outcome = "exited"
			case r.Signal != "":
				outcome = "signalled"
			default:
				outcome, code = "unknown", "OPERATION_UNKNOWN"
			}
		}
		h.sink.TryPublish(activity.Event{Result: outcome, Code: code, Observation: activity.ExecutionObservation(k, h.pty, stream), OperationID: h.id, Duration: time.Since(h.startedAt), Cancelled: r.Cancelled || k == activity.Cancelled, ExecutionID: h.id, ConnectionID: h.connectionID, ChannelID: h.channelID, Command: command, Kind: k, PTY: h.pty, Stream: stream, Data: data, At: time.Now(), Exit: r.Exit, HasExit: r.HasExit, Signal: r.Signal})
	}
}

// Cancel requests termination and wakes active streams. The external owner must
// call Close to join/reap and clean even when no RunStreams call was made.
func (h *Handle) Cancel() {
	h.stateMu.Lock()
	if h.finished {
		h.stateMu.Unlock()
		return
	}
	initiated := h.cancelled.CompareAndSwap(false, true)
	if initiated {
		h.emit(activity.Cancelled, "", "", Result{})
	}
	h.stateMu.Unlock()
	if !initiated {
		return
	}
	h.cancel()
	// Release our endpoints before joining termination. A saturated PTY can
	// retain kernel output work until the master is closed; the unreaped native
	// process identity remains owned throughout this ordering.
	_ = h.native.stdin.Close()
	_ = h.native.stdout.Close()
	if h.native.stderr != nil {
		_ = h.native.stderr.Close()
	}
	_ = h.native.stop()
}

// Close cancels and joins the owned process and all workers exactly once. It is
// safe before streaming starts and concurrently with RunStreams/other Close calls.
// If Close wins before streaming, it invokes no remote-completion callback.
// An existing RunStreams callback can still report its cancelled result. A final Err may
// report cleanup failure independently of the preserved actual shell exit.
func (h *Handle) Close() Result {
	h.Cancel()
	return h.RunStreams(strings.NewReader(""), io.Discard, io.Discard, func() {}, func(Result) {})
}

func (h *Handle) Resize(t Terminal) error {
	if t.Validate() != nil || h.native.resize == nil {
		return ErrUnsupported
	}
	return h.native.resize(t)
}
func (h *Handle) Signal(s string) error {
	if h.native.signal == nil {
		return ErrUnsupported
	}
	return h.native.signal(s)
}

// RunStreams preserves stdout/stderr bytes with fixed-size backpressure buffers.
// interrupt closes the network endpoints on cancel or completed process, waking
// blocked stdin and writers. It must be idempotent and nonblocking.
func (h *Handle) RunStreams(input io.Reader, out, errout io.Writer, interrupt func(), complete func(Result)) Result {
	h.waitOnce.Do(func() {
		var pumps sync.WaitGroup
		var inputDone = make(chan struct{})
		var waitDone = make(chan struct{})
		var r Result
		go func() {
			defer close(inputDone)
			_, _ = io.CopyBuffer(h.native.stdin, input, make([]byte, 4096))
			_ = h.native.stdin.Close()
		}()
		pump := func(src io.ReadCloser, dst io.Writer, stream string) {
			defer pumps.Done()
			b := make([]byte, activity.MaxChunk)
			for {
				n, e := src.Read(b)
				if n > 0 {
					h.emit(activity.Chunk, stream, string(b[:n]), Result{})
					written, we := dst.Write(b[:n])
					if we != nil || written != n {
						h.Cancel()
						return
					}
				}
				if e != nil {
					return
				}
			}
		}
		pumps.Add(1)
		go pump(h.native.stdout, out, "stdout")
		if h.native.stderr != nil {
			pumps.Add(1)
			go pump(h.native.stderr, errout, "stderr")
		}
		go func() { r = h.native.wait(); _ = h.native.stdin.Close(); close(waitDone) }()
		streamsDone := make(chan struct{})
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			select {
			case <-h.ctx.Done():
				interrupt()
				h.Cancel()
			case <-streamsDone:
			}
		}()
		<-waitDone
		pumps.Wait()
		h.stateMu.Lock()
		h.finished = true
		r.Cancelled = h.cancelled.Load()
		h.emit(activity.Exited, "", "", r)
		h.stateMu.Unlock()
		complete(r)
		<-inputDone
		close(streamsDone)
		<-watchDone
		h.cancel()
		h.result = r
		_ = h.native.stdout.Close()
		if h.native.stderr != nil {
			_ = h.native.stderr.Close()
		}
		if e := h.native.cleanup(); e != nil {
			h.result.CleanupErr = ErrCleanup
			h.result.Err = errors.Join(h.result.Err, ErrCleanup)
		}
		close(h.done)
	})
	<-h.done
	return h.result
}

// AdmittedBy checks that the backend belongs to the same live session owner.
func (r *Runner) AdmittedBy(a *lifecycle.Session) bool {
	return r != nil && r.options.Admission == a && a.Check() == nil
}
