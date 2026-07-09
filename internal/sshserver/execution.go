package sshserver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/transfer"
	"golang.org/x/crypto/ssh"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ExecutionOptions explicitly enables the P03 handler. The inert P02 constructors
// never execute. Environment names are an explicit target-local non-sensitive
// subset; controller values remain bounded and never become shell text.
type ExecutionOptions struct {
	Runner                *process.Runner
	AllowExec, AllowShell bool
	AllowSFTP             bool
	Transfers             *transfer.Budget
	Sink                  activity.Sink
	Directory             string
	MaxChannels           int
	Environment           []string
	// AdmitChannel binds actual channel ownership to the registration census.
	AdmitChannel AuthenticatedAdmission
}

func validateExecution(o ExecutionOptions) bool {
	if ((o.AllowExec || o.AllowShell) && o.Runner == nil) || (o.AllowSFTP && o.Transfers == nil) || o.MaxChannels < 1 || o.MaxChannels > 65536 || len(o.Environment) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range o.Environment {
		switch k {
		case "LANG", "LC_ALL", "LC_CTYPE", "TERM", "COLORTERM":
		default:
			return false
		}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

// NewExecution consumes a live grant and immutable effective policy.
func NewExecution(a *lifecycle.Session, i Identity, handshake time.Duration, pool *protocol.Pool, maxPending int, clock lifecycle.Clock, o ExecutionOptions) (*Server, error) {
	if !validateExecution(o) || (o.Runner != nil && !o.Runner.AdmittedBy(a)) {
		return nil, protocol.ErrProtocol
	}
	s, e := NewWithClock(a, i, handshake, pool, maxPending, clock)
	if e != nil {
		return nil, e
	}
	o.Environment = append([]string(nil), o.Environment...)
	s.execution = &o
	return s, nil
}
func takeString(p *[]byte, max int) (string, bool) {
	if len(*p) < 4 {
		return "", false
	}
	n := binary.BigEndian.Uint32((*p)[:4])
	if n > uint32(max) || uint64(n) > uint64(len(*p)-4) {
		return "", false
	}
	s := string((*p)[4 : 4+int(n)])
	*p = (*p)[4+int(n):]
	return s, true
}
func commandPayload(p []byte) (string, bool) {
	s, ok := takeString(&p, process.MaxCommand)
	return s, ok && len(p) == 0 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
func dimensions(p []byte) (process.Terminal, bool) {
	if len(p) != 16 {
		return process.Terminal{}, false
	}
	t := process.Terminal{Name: "xterm", Columns: binary.BigEndian.Uint32(p[:4]), Rows: binary.BigEndian.Uint32(p[4:8])}
	px, py := binary.BigEndian.Uint32(p[8:12]), binary.BigEndian.Uint32(p[12:])
	return t, t.Validate() == nil && px <= 32767 && py <= 32767
}
func terminalPayload(p []byte) (*process.Terminal, bool) {
	name, ok := takeString(&p, 128)
	if !ok || len(p) < 16 {
		return nil, false
	}
	t, ok := dimensions(p[:16])
	if !ok {
		return nil, false
	}
	t.Name = name
	p = p[16:]
	m, ok := takeString(&p, 1024)
	if !ok || len(p) != 0 {
		return nil, false
	}
	b := []byte(m)
	t.Modes = make(map[byte]uint32)
	for len(b) > 0 {
		op := b[0]
		b = b[1:]
		if op == 0 {
			if len(b) != 0 {
				return nil, false
			}
			return &t, t.Validate() == nil
		}
		if op >= 160 {
			return &t, t.Validate() == nil
		}
		if len(b) < 4 {
			return nil, false
		}
		v := binary.BigEndian.Uint32(b[:4])
		b = b[4:]
		if _, exists := t.Modes[op]; exists {
			return nil, false
		}
		if !process.ValidMode(op, v) {
			return nil, false
		}
		t.Modes[op] = v
	}
	return nil, false
}
func (s *Server) serveChannels(ctx context.Context, channels <-chan ssh.NewChannel, abort func()) {
	var connection [16]byte
	if _, e := rand.Read(connection[:]); e != nil {
		return
	}
	connectionID := hex.EncodeToString(connection[:])
	var channelID uint64
	slots := make(chan struct{}, s.execution.MaxChannels)
	var wg sync.WaitGroup
	for ch := range channels {
		if ch.ChannelType() != "session" || len(ch.ExtraData()) != 0 || s.admission.Check() != nil {
			_ = ch.Reject(ssh.Prohibited, "unsupported")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = ch.Reject(ssh.ResourceShortage, "resource limit")
			continue
		}
		release, e := s.pool.Reserve(protocol.SSHChannelReserve)
		if e != nil {
			<-slots
			_ = ch.Reject(ssh.ResourceShortage, "resource limit")
			continue
		}
		c, requests, e := ch.Accept()
		if e != nil {
			release()
			<-slots
			continue
		}
		var releaseCensus func()
		if s.execution.AdmitChannel != nil {
			releaseCensus, e = s.execution.AdmitChannel(ctx)
			if e != nil || releaseCensus == nil {
				c.Close()
				release()
				<-slots
				continue
			}
		}
		channelID++
		id := strconv.FormatUint(channelID, 10)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if releaseCensus != nil {
				defer releaseCensus()
			}
			defer release()
			defer func() { <-slots }()
			s.serveChannelOwned(ctx, c, requests, connectionID, id, abort)
		}()
	}
	wg.Wait()
}
func (s *Server) serveChannel(parent context.Context, ch ssh.Channel, requests <-chan *ssh.Request, connectionID, channelID string) {
	s.serveChannelOwned(parent, ch, requests, connectionID, channelID, func() {})
}

func (s *Server) serveChannelOwned(parent context.Context, ch ssh.Channel, requests <-chan *ssh.Request, connectionID, channelID string, abort func()) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer ch.Close()
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(interrupted); abort(); _ = ch.Close() })
	var terminal *process.Terminal
	var env []string
	envBytes := 0
	started := false
	var handle *process.Handle
	runDone := make(chan struct{})
	completed := make(chan struct{})
	running := false
	defer func() {
		if !stop() {
			<-interrupted
		}
		// Normal completion closes the channel before its input pump has joined.
		// Do not cancel that completed operation until its workers join: process
		// cancellation must still abort the transport for unfinished/busy writes.
		normal := false
		select {
		case <-completed:
			normal = true
		default:
		}
		if !normal {
			cancel()
		}
		if handle != nil {
			s.execution.Runner.Diagnostics().Observe(handle.Close())
		}
		if running {
			<-runDone
		}
		cancel()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-runDone:
			return
		case r, ok := <-requests:
			if !ok {
				return
			}
			accepted := false
			switch r.Type {
			case "env":
				if !started && len(env) < 64 {
					p := r.Payload
					k, ok := takeString(&p, 128)
					v, ok2 := takeString(&p, 32768)
					allowed := false
					for _, a := range s.execution.Environment {
						if k == a {
							allowed = true
						}
					}
					if ok && ok2 && len(p) == 0 && allowed && utf8.ValidString(v) && !strings.ContainsRune(v, 0) && envBytes+len(k)+len(v)+1 <= 32768 {
						env = append(env, k+"="+v)
						envBytes += len(k) + len(v) + 1
						accepted = true
					}
				}
			case "pty-req":
				if !started && terminal == nil && s.execution.AllowShell {
					terminal, accepted = terminalPayload(r.Payload)
				}
			case "window-change":
				if started && handle != nil && terminal != nil {
					t, ok := dimensions(r.Payload)
					accepted = ok && handle.Resize(t) == nil
				}
			case "signal":
				if started && handle != nil {
					sig, ok := commandPayload(r.Payload)
					accepted = ok && handle.Signal(sig) == nil
				}
			case "exec", "shell", "subsystem":
				if !started {
					started = true // one shot, including a malformed/denied start
					q := process.Request{Terminal: terminal, Env: env, ConnectionID: connectionID, ChannelID: channelID}
					valid := false
					if r.Type == "subsystem" && s.execution.AllowSFTP && terminal == nil {
						name, ok := commandPayload(r.Payload)
						accepted = ok && name == "sftp" && s.admission.Check() == nil
					}
					if r.Type == "exec" && s.execution.AllowExec {
						q.Command, valid = commandPayload(r.Payload)
					}
					if r.Type == "shell" && s.execution.AllowShell && len(r.Payload) == 0 {
						q.Shell = true
						valid = true
					}
					if valid && s.admission.Check() == nil {
						var e error
						handle, e = s.execution.Runner.Start(ctx, q)
						accepted = e == nil
					}
				}
			}
			if r.WantReply {
				if e := r.Reply(accepted, nil); e != nil {
					return
				}
			}
			if accepted && r.Type == "subsystem" {
				running = true
				go func() {
					defer close(runDone)
					err := transfer.Serve(ctx, ch, transfer.Options{Budget: s.execution.Transfers, Sink: s.execution.Sink, ConnectionID: connectionID, ChannelID: channelID, Directory: s.execution.Directory})
					status := uint32(0)
					if err != nil && err != io.EOF {
						status = 1
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
					_ = ch.CloseWrite()
					close(completed)
					_ = ch.Close()
				}()
			}
			if accepted && (r.Type == "exec" || r.Type == "shell") {
				running = true
				go func() {
					defer close(runDone)
					result := handle.RunStreams(ch, ch, ch.Stderr(), func() { abort(); _ = ch.Close() }, func(result process.Result) {
						reported := false
						if result.HasExit && !result.Cancelled {
							_, err := ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{result.Exit}))
							reported = err == nil
						} else if result.Signal != "" && !result.Cancelled {
							_, err := ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
								Signal            string
								Core              bool
								Message, Language string
							}{result.Signal, false, "", ""}))
							reported = err == nil
						}
						if err := ch.CloseWrite(); reported && err == nil {
							close(completed)
						}
						_ = ch.Close()
					})
					s.execution.Runner.Diagnostics().Observe(result)
				}()
			}
		}
	}
}
