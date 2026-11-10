package integration

import (
	"bytes"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestP04BoundedObserver(t *testing.T) {
	store := activity.NewStore()
	slow := store.Subscribe()
	defer slow.Close()
	connect := p04Clients(t, store, nil)
	client := connect()
	s := p04SFTP(t, client)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 100000 {
			store.TryPublish(activity.Event{Kind: activity.Chunk, Data: strings.Repeat("x", 1024)})
		}
	}()
	session, e := client.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	var out, errout bytes.Buffer
	session.Stdout = &out
	session.Stderr = &errout
	session.Stdin = io.NopCloser(strings.NewReader(""))
	done := make(chan error, 1)
	go func() { done <- session.Run(exactCommand(19)) }()
	p04RoundTrip(t, s, filepath.Join(t.TempDir(), "saturated 文件"), 4<<20)
	e = <-done
	session.Close()
	if e == nil || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
		t.Fatal("observer altered real streams")
	}
	wg.Wait()
	stats := store.Stats()
	if stats.Bytes > activity.MaxBytes || stats.Entries > activity.MaxEntries || stats.Dropped == 0 || stats.Evicted == 0 {
		t.Fatal(stats)
	}
	delivery, ok := slow.Next()
	if !ok || delivery.Gap == 0 {
		t.Fatal("slow observer lost explicit gap")
	}
	results := store.Results()
	if len(results) == 0 {
		t.Fatal("terminal meaning disappeared")
	}
}
