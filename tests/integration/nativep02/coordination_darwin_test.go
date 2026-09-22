package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// The dispatcher runs on macOS. Prove its local public CLI authentication before
// the first remote callback; this does not replace two-host native acceptance.
func TestCoordinatorLocalAuthentication(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	local, err := privateTemp()
	if err != nil {
		t.Fatal(err)
	}
	remove := ownedRemoval(local)
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	called := false
	call := func(action string, _ map[string]string) ([]byte, error) {
		if action != "port" {
			t.Fatal("unexpected remote callback")
		}
		called = true
		return nil, errors.New("intentional local-only boundary")
	}
	_, err = coordinateControllers(ctx, root, local, hostProfile{}, "", call, "")
	if !called {
		t.Fatalf("local authentication did not reach remote boundary: %v", err)
	}
}

func TestP03CoordinatorPublicLocalExecution(t *testing.T) {
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	local, e := privateTemp()
	if e != nil {
		t.Fatal(e)
	}
	remove := ownedRemoval(local)
	t.Cleanup(func() {
		if e := remove(); e != nil {
			t.Error(e)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	called := false
	call := func(action string, _ map[string]string) ([]byte, error) {
		if action != "port" {
			t.Fatal("unexpected remote boundary")
		}
		called = true
		return nil, errors.New("intentional remote boundary")
	}
	_, e = coordinateControllers(ctx, root, local, hostProfile{}, "", call, "", "P03")
	if !called {
		t.Fatalf("public local exec/PTY/cancel did not reach remote boundary: %v", e)
	}
}

func TestP06CoordinatorPublicLocalExecution(t *testing.T) {
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	local, e := privateTemp()
	if e != nil {
		t.Fatal(e)
	}
	remove := ownedRemoval(local)
	t.Cleanup(func() {
		if e := remove(); e != nil {
			t.Error(e)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	called := false
	_, e = coordinateControllers(ctx, root, local, hostProfile{}, "", func(action string, _ map[string]string) ([]byte, error) {
		if action != "port" {
			t.Fatal("unexpected remote boundary")
		}
		called = true
		return nil, errors.New("intentional remote boundary")
	}, "", "P06")
	if !called {
		t.Fatalf("P06 compiled public target/auth/exec/PTY/cancel failed: %v", e)
	}
}
