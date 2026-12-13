package main

import (
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
)

// runActivityView binds a local store and immediate cancellation owner.
func runActivityView(ctx context.Context, store *activity.Store, stop context.CancelFunc) error {
	return tui.Run(ctx, tui.Config{Store: store, Stop: stop})
}

// hostView hands the actual console from consent/recovery to the TUI. Pause
// cancels and joins all console workers and restores modes before another prompt.
// It does not cancel target authorization; only the deliberate local Stop does.
type hostView struct {
	cancel   context.CancelFunc
	done     chan error
	headless bool
	// language selects the TUI's fixed local wording ("zh-CN" or "en").
	language string
}

// shareView adapts the target's local helper information for the TUI. The
// command and helper list stay on the local screen only.
type shareView struct{ target *session.Target }

func (s shareView) Share() tui.Share {
	share := s.target.Share()
	out := tui.Share{
		Command:       share.Command(),
		HasSessionID:  share.SessionID != "",
		GatewayFailed: share.GatewayFailed,
	}
	for _, h := range share.Helpers {
		out.Helpers = append(out.Helpers, tui.Helper{Name: h.Name, Fingerprint: h.Fingerprint})
	}
	return out
}

func (v *hostView) start(ctx context.Context, store *activity.Store, target *session.Target, stop context.CancelFunc, window int) error {
	if v.headless || v.cancel != nil {
		return nil
	}
	terminal, e := tui.OpenTerminal()
	if errors.Is(e, tui.ErrNoTerminal) {
		v.headless = true
		return nil
	}
	if e != nil {
		return e
	}
	child, cancel := context.WithCancel(ctx)
	v.cancel = cancel
	v.done = make(chan error, 1)
	done := v.done
	go func() {
		e := tui.Run(child, tui.Config{Store: store, Stop: stop, Open: func() (tui.Terminal, error) { return terminal, nil }, Metrics: target, GraphSamples: window, Share: shareView{target}, Language: v.language})
		done <- errors.Join(e, terminal.Close())
	}()
	return nil
}
func (v *hostView) pause() error {
	if v.cancel == nil {
		return nil
	}
	v.cancel()
	e := <-v.done
	v.cancel = nil
	v.done = nil
	if cancellationOnly(e) {
		return nil
	}
	return e
}

// cancellationOnly never hides restoration or join failures alongside cancellation.
func cancellationOnly(e error) bool {
	if e == nil || e == context.Canceled {
		return true
	}
	if joined, ok := e.(interface{ Unwrap() []error }); ok {
		for _, child := range joined.Unwrap() {
			if !cancellationOnly(child) {
				return false
			}
		}
		return true
	}
	return false
}
