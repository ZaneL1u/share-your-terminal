package session

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/sshserver"
	"github.com/ZaneL1u/share-your-terminal/internal/transfer"
	"net/http"
)

// NewExecutionTarget is the explicit P03 production factory. Consent remains
// required by Authorize; immutable effective access/limits bind every connection.
func NewExecutionTarget(ctx context.Context, d config.Document, client *http.Client, clock lifecycle.Clock, o process.Options) (*Target, error) {
	t, e := NewTarget(ctx, d, client, clock)
	if e != nil {
		return nil, e
	}
	o.Environment = append([]string(nil), o.Environment...)
	t.processOptions = &o
	return t, nil
}

// DialExecutionConfigured is a consent-gated registration seam for embedders.
// P02 DialConfigured continues to authenticate and explicitly refuses execution.
func (i *Identity) DialExecutionConfigured(ctx context.Context, d config.Document, invite [32]byte, client *http.Client, o process.Options) (*Registration, error) {
	if e := i.Check(); e != nil {
		return nil, e
	}
	execution, e := executionPolicy(d, o, i.admission)
	if e != nil {
		return nil, e
	}
	return i.dial(ctx, d, invite, client, nil, nil, execution)
}

func executionPolicy(d config.Document, o process.Options, a *lifecycle.Session) (*sshserver.ExecutionOptions, error) {
	var runner *process.Runner
	if d.Access.AllowExec || d.Access.AllowShell {
		o.Admission = a
		var e error
		runner, e = process.New(o)
		if e != nil {
			return nil, e
		}
	}
	budget, e := transfer.NewBudget(int(d.Limits.MaxParallelTransfersPerSession))
	if e != nil {
		return nil, e
	}
	return &sshserver.ExecutionOptions{Runner: runner, AllowExec: d.Access.AllowExec, AllowShell: d.Access.AllowShell, AllowSFTP: d.Access.AllowSFTP, Transfers: budget, Sink: o.Sink, Directory: o.Cwd, MaxChannels: int(d.Limits.MaxChannelsPerConnection)}, nil
}
