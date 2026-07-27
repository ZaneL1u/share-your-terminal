package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func TestP03HostFinalDiagnosticsCancellation(t *testing.T) {
	for _, args := range [][]string{{"host", "--yes"}, {"host", "--yes", "--relay", "bad"}, {"host", "--bad"}} {
		read, write, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		fillPipeForTest(t, read, write)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan int, 1)
		go func() { done <- runContext(ctx, args, io.Discard, write) }()
		cancel()
		select {
		case code := <-done:
			if code == 0 {
				t.Fatal("failure reported success")
			}
		case <-time.After(time.Second):
			t.Fatal("final host Report blocked after cancellation")
		}
		read.Close()
		write.Close()
	}
}

// TestP06ProtectedPipeCancellation keeps a backpressured diagnostic pipe
// cancellable: a blocked write returns an error instead of inventing success.
func TestP06ProtectedPipeCancellation(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	output, closeOutput, e := controller.ContextOutput(ctx, write)
	if e != nil {
		t.Fatal(e)
	}
	defer closeOutput()
	done := make(chan error, 1)
	go func() { _, e := output.Write(bytes.Repeat([]byte("synthetic"), 1<<20)); done <- e }()
	first := make([]byte, 1)
	readDone := make(chan error, 1)
	go func() { _, e := io.ReadFull(read, first); readDone <- e }()
	select {
	case e = <-readDone:
		if e != nil {
			cancel()
			read.Close()
			<-done
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		cancel()
		read.Close()
		<-readDone
		<-done
		t.Fatal("pipe output readiness exceeded1s")
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("backpressured write invented normal completion")
		}
	case <-time.After(time.Second):
		read.Close()
		<-done
		t.Fatal("backpressured write blocked cancellation")
	}
}
