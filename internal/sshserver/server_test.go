package sshserver

import (
	"context"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
)

func TestP02InnerConsentBoundary(t *testing.T) {
	if _, e := New(nil, nil, time.Second, nil, 1); e == nil {
		t.Fatal("missing live admission accepted")
	}
	grant, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	admitted, e := lifecycle.Admit(context.Background(), grant)
	if e != nil {
		t.Fatal(e)
	}
	admitted.Stop()
	if _, e := New(admitted, nil, time.Second, nil, 1); e == nil {
		t.Fatal("stopped admission accepted")
	}
}
