package tui

import (
	"context"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config binds the actual target store and a local synchronous cancel callback.
// Stop must return promptly (normally context.CancelFunc); it never waits for a
// network acknowledgement. Open is injectable for console lifecycle tests.
type Config struct {
	Store        *activity.Store
	Stop         func()
	Open         func() (Terminal, error)
	Metrics      MetricsSource
	GraphSamples int
	// Share, when set, shows the helper command and optional helper list in
	// the header, polled on every render. Language selects its wording.
	Share    ShareSource
	Language string
	// Copy puts the connection command on the local clipboard when the user
	// asks (click or C). Nil uses the system tool, then OSC 52.
	Copy func(context.Context, string) error
	// Account is the local account name shown in the session panel; empty
	// looks it up.
	Account string
	// Browse opens the project page when the footer link is clicked. Nil
	// uses the platform's default browser.
	Browse func(context.Context, string) error
}

// Run owns and joins its input worker, restores the real terminal on all paths,
// and never consumes redirected process stdin/stdout. A missing tty is explicit.
func Run(ctx context.Context, c Config) (result error) {
	if ctx == nil || c.Store == nil || c.Stop == nil {
		return errors.New("invalid local view configuration")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	open := c.Open
	if open == nil {
		open = OpenTerminal
	}
	terminal, err := open()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, terminal.Close()) }()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	const enter = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[2J"
	const leave = "\x1b[0m\x1b[?2004l\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l"
	// Restoration is attempted even after a partial initial write.
	defer func() {
		restore, done := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer done()
		n, e := terminal.Write(restore, []byte(leave))
		if e == nil && n != len(leave) {
			e = io.ErrShortWrite
		}
		result = errors.Join(result, e)
	}()
	model := NewModel(c.Store)
	model.Language = c.Language
	model.Account = c.Account
	if model.Account == "" {
		model.Account = localAccount()
	}
	copier := c.Copy
	if copier == nil {
		copier = systemCopy
	}
	browse := c.Browse
	if browse == nil {
		browse = openBrowser
	}
	if c.Share != nil {
		model.SetShare(c.Share.Share())
	}
	if w, h, e := terminal.Size(); e == nil {
		model.Resize(w, h)
	}
	input := make(chan Input, 64)
	readErr := make(chan error, 1)
	var wg sync.WaitGroup
	var stopOnce sync.Once
	// The input worker checks stop clicks against the latest frame's stop
	// control without touching the model.
	var stopAt atomic.Pointer[rect]
	first := model.geometry().stop
	stopAt.Store(&first)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var decoder Decoder
		var buffer [256]byte
		for {
			n, e := terminal.Read(run, buffer[:])
			if e != nil {
				select {
				case readErr <- e:
				default:
				}
				return
			}
			if n == 0 {
				select {
				case readErr <- io.EOF:
				default:
				}
				return
			}
			decoder.Feed(buffer[:n], func(in Input) {
				if in.Key == "stop" || stopHit(in, *stopAt.Load()) {
					stopOnce.Do(c.Stop)
					cancel()
					return
				}
				select {
				case input <- in:
				default:
				}
			})
		}
	}()
	defer func() { cancel(); wg.Wait() }()
	if n, e := terminal.Write(run, []byte(enter)); e != nil || n != len(enter) {
		if run.Err() != nil && ctx.Err() == nil {
			return nil
		}
		err = e
		if err == nil {
			err = io.ErrShortWrite
		}
		return err
	}

	refresh := time.NewTicker(33 * time.Millisecond)
	defer refresh.Stop()
	resize := time.NewTicker(200 * time.Millisecond)
	defer resize.Stop()
	metricTick := time.NewTicker(metrics.Period)
	defer metricTick.Stop()
	sampler := metrics.NewSampler(c.GraphSamples)
	var latestRate metrics.Rate
	var latestGeneration uint64
	var sampledTotals [2]uint64
	updateMetrics := func() {
		if c.Metrics != nil {
			s := c.Metrics.MetricsSnapshot()
			latestRate = sampler.Sample(s.Observed, s)
			latestGeneration = s.Generation
			sampledTotals = [2]uint64{s.Received, s.Sent}
			model.SetMetrics(s, latestRate, sampler.Samples())
		}
	}
	updateMetrics()
	var prev []string
	prevW, prevH := 0, 0
	copyDone := make(chan error, 1)
	copying := ""
	var browsing atomic.Bool
	startCopy := func() {
		if cmd, ok := model.TakeCopy(); ok && copying == "" {
			copying = cmd
			go func() { copyDone <- copier(run, cmd) }()
		}
		// Only the fixed project page, only after a local click.
		if model.TakeRepo() && browsing.CompareAndSwap(false, true) {
			wg.Add(1)
			go func() { defer wg.Done(); _ = browse(run, project.RepoURL); browsing.Store(false) }()
		}
	}
	// render rewrites only the rows that changed, inside one synchronized
	// update (DEC 2026, ignored where unsupported); a resize repaints all.
	render := func() error {
		model.Tick(time.Now())
		if c.Share != nil {
			model.SetShare(c.Share.Share())
		}
		if c.Metrics != nil {
			s := c.Metrics.MetricsSnapshot()
			// State is live; totals move with the periodic sample, so a busy
			// link does not rewrite the network rows every frame.
			if s.Generation == latestGeneration {
				s.Received, s.Sent = sampledTotals[0], sampledTotals[1]
			}
			r := latestRate
			if !s.Connected || s.Invalid || s.Generation != latestGeneration || s.Observed.Sub(r.Observed) > 2*metrics.Period {
				r.Valid = false
			}
			model.SetMetrics(s, r, sampler.Samples())
		}
		lines := model.Lines()
		stop := model.geometry().stop
		stopAt.Store(&stop)
		var b strings.Builder
		if model.Width != prevW || model.Height != prevH {
			b.WriteString("\x1b[2J")
			prev = nil
		}
		for i, l := range lines {
			if i < len(prev) && prev[i] == l {
				continue
			}
			fmt.Fprintf(&b, "\x1b[%d;1H%s", i+1, l)
		}
		if b.Len() == 0 {
			return nil
		}
		next := "\x1b[?2026h" + b.String() + "\x1b[?2026l"
		prev, prevW, prevH = lines, model.Width, model.Height
		n, e := terminal.Write(run, []byte(next))
		if e == nil && n != len(next) {
			e = io.ErrShortWrite
		}
		return e
	}
	for {
		if err := run.Err(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		}
		select {
		case <-metricTick.C:
			updateMetrics()
		default:
		}
		select {
		case in := <-input:
			if model.StopInput(in) {
				stopOnce.Do(c.Stop)
				cancel()
				continue
			}
			model.Apply(in)
			startCopy()
			if err = render(); err != nil {
				if run.Err() != nil {
					continue
				}
				return err
			}
			continue
		default:
		}
		select {
		case <-run.Done():
			continue
		case e := <-readErr:
			if run.Err() != nil {
				continue
			}
			return e
		case in := <-input:
			if model.StopInput(in) {
				stopOnce.Do(c.Stop)
				cancel()
				continue
			}
			model.Apply(in)
			startCopy()
		case e := <-copyDone:
			result := Copied
			switch {
			case errors.Is(e, errNoClipboardTool):
				// No tool: ask the terminal, with only the command.
				seq := osc52(copying)
				if n, we := terminal.Write(run, []byte(seq)); we == nil && n == len(seq) {
					result = CopiedViaTerminal
				} else {
					result = CopyFailed
				}
			case e != nil:
				result = CopyFailed
			}
			copying = ""
			model.SetCopyResult(result)
		case <-metricTick.C:
			updateMetrics()
		case <-resize.C:
			if w, h, e := terminal.Size(); e == nil {
				model.Resize(w, h)
			}
		case <-refresh.C:
			model.Refresh()
		}
		if err = render(); err != nil {
			if run.Err() != nil {
				continue
			}
			return err
		}
	}
}
