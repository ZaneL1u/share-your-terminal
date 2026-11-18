package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/crypto/ssh"
)

// TestP08FullProduct composes existing production boundaries over real TLS/WSS,
// native gateway SSH, end-to-end SSH, real processes and SFTP. It is a harness
// acceptance, never evidence for a frozen release or unexecuted native matrix.
func TestP08FullProduct(t *testing.T) {
	t.Run("identity-auth", func(t *testing.T) {
		f := newFixture(t)
		id, _ := target(t)
		d := f.document
		d.Server.PublicURL = f.server.URL
		options := process.Options{}
		if runtime.GOOS != "windows" {
			options.Shell = "/bin/sh"
		}
		reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), options)
		if e != nil {
			t.Fatal(e)
		}
		defer reg.Close()
		b := f.route(t, id)
		_, wrong, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(wrong)
		if c, e := gatewayClient(t, f, b, signer); e == nil {
			c.Close()
			t.Fatal("wrong gateway key accepted")
		}
		gs := f.helper.Signer
		g, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		if c, e := innerClient(t, g, b, signer); e == nil {
			c.Close()
			t.Fatal("wrong inner key accepted")
		}
	})
	t.Run("exact-streams-activity", func(t *testing.T) {
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		sink := &p08JoinedActivitySink{store: store, terminal: make(chan struct{}), serialize: true}
		conn, _ := executionConnection(t, sink)
		var out, errout bytes.Buffer
		r := p03Exec(context.Background(), conn, exactCommand(37), bytes.NewReader(nil), &out, &errout)
		if !r.HasExit || r.Exit != 37 || r.Missing || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
			t.Fatal("exact stdout/stderr/status")
		}
		// Execute completion is a transport observation; join the independent local
		// producer before draining its nonblocking subscription.
		select {
		case <-sink.terminal:
		case <-time.After(5 * time.Second):
			t.Fatal("local activity producer did not complete")
		}
		events, gap := p04Deliveries(sub)
		p04AssertEvents(t, events)
		started, exited := false, false
		for _, e := range events {
			started = started || e.Kind == activity.Started
			exited = exited || (e.Kind == activity.Exited && e.HasExit && e.Exit == 37)
		}
		if gap != 0 || !started || !exited {
			t.Fatal("local activity incomplete")
		}
		// Also retain the actual concurrent nonblocking production sink semantics.
		// Under stdout/stderr publication contention complete events OR an explicit
		// visible gap is required, while transport bytes/status must remain exact.
		concurrentStore := activity.NewStore()
		concurrentSub := concurrentStore.Subscribe()
		defer concurrentSub.Close()
		concurrentSink := &p08JoinedActivitySink{store: concurrentStore, terminal: make(chan struct{})}
		concurrent, _ := executionConnection(t, concurrentSink)
		out.Reset()
		errout.Reset()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		actual := p03Exec(ctx, concurrent, exactCommand(37), bytes.NewReader(nil), &out, &errout)
		if ctx.Err() != nil || !actual.HasExit || actual.Exit != 37 || actual.Missing || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
			t.Fatal("concurrent observer blocked or changed exact execution")
		}
		select {
		case <-concurrentSink.terminal:
		case <-ctx.Done():
			t.Fatal("concurrent local producer incomplete")
		}
		observed, lost := p04Deliveries(concurrentSub)
		p04AssertEvents(t, observed)
		kinds := map[activity.Kind]bool{}
		streams := map[string]bool{}
		for _, event := range observed {
			kinds[event.Kind] = true
			streams[event.Stream] = true
		}
		if lost == 0 && (!kinds[activity.Started] || !kinds[activity.Exited] || !streams["stdout"] || !streams["stderr"]) {
			t.Fatal("concurrent activity loss without visible gap")
		}
		terminal := false
		for _, event := range concurrentStore.Results() {
			terminal = terminal || event.Kind == activity.Exited && event.HasExit && event.Exit == 37
		}
		if !terminal {
			t.Fatal("concurrent terminal meaning lost")
		}

	})
	t.Run("sftp", func(t *testing.T) {
		connect := p04Clients(t, nil, nil)
		c := connect()
		s := p04SFTP(t, c)
		p04RoundTrip(t, s, filepath.Join(t.TempDir(), "synthetic-p08"), 1<<20)
		if s.Close() != nil {
			t.Fatal("SFTP close")
		}
		channel, e := c.NewSession()
		if e != nil {
			t.Fatal("SFTP completion broke SSH")
		}
		channel.Close()
	})
	t.Run("reverse-denied", func(t *testing.T) {
		_, client := executionConnection(t, nil)
		for _, kind := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "local-rpc"} {
			if c, _, e := client.OpenChannel(kind, nil); e == nil {
				c.Close()
				t.Fatal("reverse channel accepted")
			}
		}
		if ok, _, e := client.SendRequest("tcpip-forward", true, nil); e != nil || ok {
			t.Fatal("reverse request accepted")
		}
	})
	t.Run("transport-no-replay", TestP03NoReplay)
	t.Run("lifecycle", func(t *testing.T) {
		f := newFixture(t)
		owner := p03Owner(t, f, f.server.URL, clocktest.New(), nil, "")
		conn := p03Dial(t, f, owner)
		owner.Stop()
		if _, e := owner.Identity(); e == nil {
			t.Fatal("stopped identity retained")
		}
		var out, errout bytes.Buffer
		r := p03Exec(context.Background(), conn, exactCommand(19), bytes.NewReader(nil), &out, &errout)
		if r.HasExit || out.Len() != 0 || errout.Len() != 0 {
			t.Fatal("stopped target executed")
		}
		waitOffline(t, f.service.Authority())
	})
}

// p08JoinedActivitySink serializes this fixture's tiny stdout/stderr publications
// before entering the real nonblocking store. This avoids intentional TryLock
// loss under simultaneous stream callbacks; pressure/drop behavior has separate
// P04 coverage. The terminal barrier also prevents the observer from contending
// with publication while checking a complete exact event sequence.
type p08JoinedActivitySink struct {
	mu        sync.Mutex
	store     *activity.Store
	terminal  chan struct{}
	once      sync.Once
	serialize bool
}

func (s *p08JoinedActivitySink) TryPublish(e activity.Event) bool {
	if s.serialize {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	accepted := s.store.TryPublish(e)
	if e.Kind == activity.Exited {
		s.once.Do(func() { close(s.terminal) })
	}
	return accepted
}
