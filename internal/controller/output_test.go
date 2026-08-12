package controller

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"
)

func TestP03BlockedLocalOutputCancellation(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	output, closeOutput, e := ContextOutput(ctx, write)
	if e != nil {
		t.Fatal(e)
	}
	defer closeOutput()
	done := make(chan error, 1)
	go func() { _, e := output.Write(bytes.Repeat([]byte("x"), 4*1024*1024)); done <- e }()
	first := make([]byte, 1)
	if _, e = io.ReadFull(read, first); e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("blocked output reported full success")
		}
	case <-time.After(3 * time.Second):
		read.Close()
		t.Fatal("cancel did not wake synchronous local output")
	}
}

func TestP03BlockedLocalInputClose(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input, e := ContextInput(ctx, read)
	if e != nil {
		t.Fatal(e)
	}
	defer input.Close()
	done := make(chan error, 1)
	go func() { b := make([]byte, 1); _, e := input.Read(b); done <- e }()
	// Close must work even without context cancellation: a remote command can exit
	// while the user is still holding stdin open, before any local byte/EOF arrives.
	closed := make(chan struct{})
	go func() { input.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		write.Close()
		t.Fatal("input close did not join pending read")
	}
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("closed input succeeded")
		}
	case <-time.After(3 * time.Second):
		write.Close()
		t.Fatal("input read not joined")
	}
}
