package protocol

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/coder/websocket"
)

var (
	// ErrResource means bounded transport admission was refused.
	ErrResource = errors.New("relay resource limit")
	// ErrUnknown marks lost streams; their bytes must never be replayed.
	ErrUnknown = pe.New(pe.OperationUnknown)
)

// Pool is shared by all muxes and controller connections in one process.
// Reservations happen before buffer allocation and release exactly once.
type Pool struct {
	mu             sync.Mutex
	capacity, used uint64
	streams        int
}

func NewPool(bytes uint64) *Pool { return &Pool{capacity: bytes} }
func (p *Pool) take(n uint64, stream bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n > p.capacity-p.used || stream && p.streams >= MaxStreams {
		return false
	}
	p.used += n
	if stream {
		p.streams++
	}
	return true
}
func (p *Pool) give(n uint64, stream bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used -= n
	if stream {
		p.streams--
	}
}

// Usage returns aggregate reservations, without routing metadata.
func (p *Pool) Usage() (uint64, int) { p.mu.Lock(); defer p.mu.Unlock(); return p.used, p.streams }

// Reserve admits a bounded non-stream transport allocation.
func (p *Pool) Reserve(n uint64) (func(), error) {
	if !p.take(n, false) {
		return nil, ErrResource
	}
	var once sync.Once
	return func() { once.Do(func() { p.give(n, false) }) }, nil
}

// muxReserve covers the control queue, four transient codec buffers and the one
// retained outbound HELPERKEYS payload (a newer list replaces an unsent one).
const muxReserve = ControlQueue*(MaxControl+16) + 4*MaxMessage + MaxMessage

// MuxOptions specifies local resource/transport policy, never session lifetime.
type MuxOptions struct {
	Initiator          bool
	MaxStreams         int
	Heartbeat, Failure time.Duration
	Pool               *Pool
	Clock              lifecycle.Clock
	// ReceiveReport runs outside the mux lock, only for relay-side target reports.
	ReceiveReport func(Frame) error
	// ObserveData counts completed DATA payloads at this WSS mux boundary.
	ObserveData func(received bool, bytes uint64) error
	// ReceiveHelperKeys runs outside the mux lock on the target side for every
	// validated HELPERKEYS list. When nil, lists are still validated and dropped.
	ReceiveHelperKeys func(HelperKeys) error
}

// Mux owns one authenticated target WSS epoch. State is serialized under mu;
// only writer writes websocket frames. No user callback runs under the lock.
type Mux struct {
	observation  muxObservation
	canceled     map[uint64]struct{}
	mu           sync.Mutex
	c            *websocket.Conn
	ctx          context.Context
	parent       context.Context
	localClose   bool
	cancel       context.CancelFunc
	opt          MuxOptions
	streams      map[uint64]*Stream
	high, cursor uint64
	pending      int
	controls     []Frame
	changed      chan struct{}
	accept       chan *Stream
	done         chan struct{}
	wg           sync.WaitGroup
	closed       bool
	terminal     error
	liveStreams  atomic.Int64
	ping         []byte
	pingAt       time.Time
	release      func()
	// helperKeys is the single pending outbound HELPERKEYS payload (relay side).
	helperKeys []byte
	// helperRevision is the last list sent (relay) or received (target).
	helperRevision uint64
}

// NewMux must only be called after authentication. Run starts its owned workers.
func NewMux(ctx context.Context, c *websocket.Conn, o MuxOptions) (*Mux, error) {
	if ctx == nil || o.Pool == nil || o.MaxStreams < 1 || o.MaxStreams > MaxStreams || o.Heartbeat <= 0 || o.Failure <= o.Heartbeat {
		return nil, ErrProtocol
	}
	if o.Clock == nil {
		o.Clock = lifecycle.RealClock{}
	}
	release, e := o.Pool.Reserve(muxReserve)
	if e != nil {
		return nil, e
	}
	// The shutdown owner publishes before cancelling I/O. Inheriting parent
	// cancellation here lets socket-return workers race that publication. Parent
	// cancellation (including its deadline) is still watched by Run; values stay
	// available to the owned I/O scope.
	child, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m := &Mux{c: c, ctx: child, parent: ctx, cancel: cancel, opt: o, streams: make(map[uint64]*Stream), canceled: make(map[uint64]struct{}), changed: make(chan struct{}), accept: make(chan *Stream, MaxPendingOpen), done: make(chan struct{}), release: release}
	c.SetReadLimit(MaxMessage)
	return m, nil
}
func (m *Mux) signal() { close(m.changed); m.changed = make(chan struct{}) }
func (m *Mux) queue(f Frame) bool {
	if len(m.controls) == ControlQueue {
		if m.terminal == nil {
			m.terminal = pe.New(pe.ResourceLimit)
		}
		return false
	}
	m.observeControlLocked(f.Type, false, m.opt.Clock.Now())
	m.controls = append(m.controls, f)
	m.signal()
	return true
}
func (m *Mux) retire(s *Stream, err error) {
	if s.closed {
		return
	}
	s.closed = true
	s.err = err
	if !s.ready || !m.opt.Initiator && !s.accepted {
		m.pending--
	}
	delete(m.streams, s.id)
	m.liveStreams.Add(-1)
	s.in = nil
	s.out = nil
	s.inN = 0
	s.outN = 0
	s.window = 0
	m.opt.Pool.give(2*Credit, true)
	m.signal()
}
func (m *Mux) drain(s *Stream) {
	if s.remoteFIN && s.sentFIN && s.inN == 0 && s.outN == 0 {
		m.retire(s, io.EOF)
	}
}
func (m *Mux) shutdown(cause error) { m.shutdownFrom(cause, OriginUnknown) }
func (m *Mux) shutdownFrom(cause error, origin ShutdownOrigin) {
	now := m.opt.Clock.Now()
	m.mu.Lock()
	if !m.closed {
		m.observation.origin = origin
		m.closed = true
		if m.terminal == nil {
			m.terminal = TerminalError(cause)
		}
		m.observation.terminal = m.snapshotLocked(now)
		m.cancel()
		for _, s := range m.streams {
			m.retire(s, ErrUnknown)
		}
		m.controls = nil
		m.signal()
	}
	m.mu.Unlock()
	_ = m.c.CloseNow()
}

// Run blocks until transport loss/cancellation and joins every transport worker.
func (m *Mux) Run() {
	defer close(m.done)
	defer m.release()
	m.wg.Add(2)
	go func() { defer m.wg.Done(); m.shutdownFrom(m.writer(), OriginWriter) }()
	go func() { defer m.wg.Done(); m.shutdownFrom(m.heartbeat(), OriginHeartbeat) }()
	watchDone := make(chan struct{})
	stop := context.AfterFunc(m.parent, func() {
		defer close(watchDone)
		origin := OriginUnknown
		if m.parent != nil && m.parent.Err() != nil {
			origin = OriginParent
		}
		m.shutdownFrom(context.Canceled, origin)
	})
	defer func() {
		if !stop() {
			<-watchDone
		}
	}()
	readerCause := m.reader()
	m.shutdownFrom(readerCause, OriginReader)
	m.reconcileReader(readerCause)
	m.wg.Wait()
}

// Close cancels and joins Run. Run must have been started.
func (m *Mux) Close() {
	m.mu.Lock()
	m.localClose = true
	m.mu.Unlock()
	m.shutdownFrom(context.Canceled, OriginLocalClose)
	<-m.done
}
func (m *Mux) Done() <-chan struct{} { return m.done }

// StreamCount is the current number of relay transports, never SSH channels.
func (m *Mux) StreamCount() int { return int(m.liveStreams.Load()) }

func (m *Mux) allocate(id uint64) (*Stream, error) {
	if len(m.streams) >= m.opt.MaxStreams || m.pending+len(m.canceled) >= MaxPendingOpen || !m.opt.Pool.take(2*Credit, true) {
		return nil, ErrResource
	}
	s := &Stream{mux: m, id: id, in: make([]byte, Credit), out: make([]byte, Credit), sendCredit: Credit, recvCredit: Credit}
	m.streams[id] = s
	m.liveStreams.Add(1)
	m.pending++
	return s, nil
}

// Open reserves a stream and waits for OPEN_OK. Cancellation retires it locally.
func (m *Mux) Open(ctx context.Context) (*Stream, error) {
	m.mu.Lock()
	if !m.opt.Initiator || m.closed || ctx.Err() != nil {
		m.mu.Unlock()
		return nil, ErrUnknown
	}
	if m.high == ^uint64(0) {
		m.mu.Unlock()
		return nil, ErrResource
	}
	id := m.high + 1
	s, e := m.allocate(id)
	if e != nil {
		m.mu.Unlock()
		return nil, e
	}
	m.high = id
	if !m.queue(Frame{Type: OPEN, Stream: id, Payload: binary.BigEndian.AppendUint64(nil, id)}) {
		m.retire(s, ErrResource)
		m.mu.Unlock()
		m.shutdown(ErrResource)
		return nil, ErrResource
	}
	for !s.ready && !s.closed {
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			_ = s.Close()
			return nil, ctx.Err()
		case <-changed:
		}
		m.mu.Lock()
	}
	e = s.err
	m.mu.Unlock()
	if e != nil {
		return nil, e
	}
	return s, nil
}

// Accept delivers a transport already acknowledged by the mux owner.
func (m *Mux) Accept(ctx context.Context) (*Stream, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-m.ctx.Done():
			return nil, ErrUnknown
		case s := <-m.accept:
			m.mu.Lock()
			if s.closed {
				m.mu.Unlock()
				continue
			}
			s.accepted = true
			m.pending--
			m.mu.Unlock()
			return s, nil
		}
	}
}
func (m *Mux) reader() error {
	for {
		kind, b, e := m.c.Read(m.ctx)
		if e != nil {
			return e
		}
		if kind != websocket.MessageBinary {
			return m.violation(websocket.StatusProtocolError)
		}
		f, e := decode(b, false)
		if e != nil {
			if errors.Is(e, ErrTooLarge) {
				return m.violation(websocket.StatusMessageTooBig)
			}
			return m.violation(websocket.StatusProtocolError)
		}
		if f.Type == METADATA || f.Type == STATUS {
			if !m.opt.Initiator || m.opt.ReceiveReport == nil || m.opt.ReceiveReport(f) != nil {
				return m.violation(websocket.StatusProtocolError)
			}
			continue
		}
		if f.Type == HELPERKEYS {
			if m.opt.Initiator || m.receiveHelperKeys(f.Payload) != nil {
				return m.violation(websocket.StatusProtocolError)
			}
			continue
		}
		m.mu.Lock()
		counted := f.Type == DATA && m.streams[f.Stream] != nil
		valid := m.handle(f)
		cause := m.terminal
		m.mu.Unlock()
		if valid && counted && m.opt.ObserveData != nil {
			if e := m.opt.ObserveData(true, uint64(len(f.Payload))); e != nil {
				return e
			}
		}
		if !valid {
			if errors.Is(cause, pe.New(pe.ResourceLimit)) {
				return m.violation(websocket.StatusInternalError)
			}
			return m.violation(websocket.StatusProtocolError)
		}
	}
}
func (m *Mux) violation(code websocket.StatusCode) error {
	// Publish before the websocket close handshake cancels concurrent workers.
	m.mu.Lock()
	if m.terminal == nil {
		m.terminal = pe.New(pe.ProtocolVersion)
	}
	m.mu.Unlock()
	_ = m.c.Close(code, "")
	return pe.New(pe.ProtocolVersion)
}

func (m *Mux) handle(f Frame) bool {
	if m.closed {
		return true
	}
	if f.Type == PING {
		m.observeReceivedLocked(PING)
		return m.queue(Frame{Type: PONG, Payload: append([]byte(nil), f.Payload...)})
	}
	if f.Type == PONG {
		if m.ping == nil || string(m.ping) != string(f.Payload) {
			return false
		}
		m.observeReceivedLocked(PONG)
		m.ping = nil
		return true
	}
	if f.Type == OPEN {
		if m.opt.Initiator || f.Stream <= m.high {
			return false
		}
		m.high = f.Stream
		s, e := m.allocate(f.Stream)
		if e != nil {
			return m.queue(Frame{Type: RESET, Stream: f.Stream, Payload: []byte{0, 2}})
		}
		if !m.queue(Frame{Type: OPENOK, Stream: s.id}) {
			m.retire(s, ErrResource)
			return false
		}
		s.ready = true
		select {
		case m.accept <- s:
			return true
		default:
			m.retire(s, ErrResource)
			return m.queue(Frame{Type: RESET, Stream: f.Stream, Payload: []byte{0, 2}})
		}
	}
	if f.Stream == 0 {
		return false
	}
	s := m.streams[f.Stream]
	if s == nil {
		if _, ok := m.canceled[f.Stream]; ok && (f.Type == OPENOK || f.Type == RESET) {
			delete(m.canceled, f.Stream)
			m.signal()
			return true
		}
		return f.Stream <= m.high && (f.Type == DATA || f.Type == WINDOW || f.Type == FIN || f.Type == RESET)
	}
	switch f.Type {
	case OPENOK:
		if !m.opt.Initiator || s.ready {
			return false
		}
		s.ready = true
		s.wireReady = true
		m.pending--
	case RESET:
		m.observeReceivedLocked(RESET)
		m.retire(s, ErrUnknown)
	case DATA:
		if !s.ready || !s.wireReady || s.remoteFIN || len(f.Payload) > s.recvCredit {
			return false
		}
		ringWrite(s.in, s.inHead, s.inN, f.Payload)
		s.inN += len(f.Payload)
		s.recvCredit -= len(f.Payload)
		m.observation.received = saturatingAdd(m.observation.received, uint64(len(f.Payload)))
	case WINDOW:
		if !s.ready || !s.wireReady {
			return false
		}
		delta := uint64(binary.BigEndian.Uint32(f.Payload))
		if delta > uint64(Credit-s.sendCredit) {
			return false
		}
		s.sendCredit += int(delta)
		m.observeReceivedLocked(WINDOW)
	case FIN:
		if !s.ready || !s.wireReady || s.remoteFIN {
			return false
		}
		m.observeReceivedLocked(FIN)
		s.remoteFIN = true
		m.drain(s)
	default:
		return false
	}
	m.signal()
	return true
}
func ringWrite(b []byte, head, n int, p []byte) {
	at := (head + n) % len(b)
	k := copy(b[at:], p)
	copy(b, p[k:])
}
func ringRead(b []byte, head, n int, p []byte) int {
	if len(p) > n {
		p = p[:n]
	}
	k := copy(p, b[head:])
	copy(p[k:], b[:len(p)-k])
	return len(p)
}

// next uses round-robin stream IDs, prioritizing control but allowing DATA after
// eight queued controls. Each stream's WINDOW/FIN precedes its next DATA frame.
func (m *Mux) next(burst *int) (Frame, bool) {
	if len(m.controls) == 0 && m.helperKeys != nil && *burst < 8 {
		f := Frame{Type: HELPERKEYS, Payload: m.helperKeys}
		m.helperKeys = nil
		*burst++
		return f, true
	}
	if len(m.controls) > 0 && *burst < 8 {
		f := m.controls[0]
		m.controls[0] = Frame{}
		m.controls = m.controls[1:]
		if f.Type == OPENOK {
			if s := m.streams[f.Stream]; s != nil {
				s.wireReady = true
			}
		}
		*burst++
		return f, true
	}
	var chosen *Stream
	for _, s := range m.streams {
		if !s.ready || !s.wireReady || !(s.window > 0 || s.outN > 0 || s.localFIN && !s.sentFIN) {
			continue
		}
		if chosen == nil || (s.id > m.cursor && (chosen.id <= m.cursor || s.id < chosen.id)) || (s.id <= m.cursor && chosen.id <= m.cursor && s.id < chosen.id) {
			chosen = s
		}
	}
	if chosen != nil {
		s := chosen
		m.cursor = s.id
		*burst = 0
		f := Frame{Stream: s.id}
		if s.window > 0 {
			f.Type = WINDOW
			f.Payload = binary.BigEndian.AppendUint32(nil, uint32(s.window))
			s.recvCredit += s.window
			s.window = 0
		} else if s.outN > 0 {
			n := s.outN
			if n > 65536 {
				n = 65536
			}
			f.Type = DATA
			f.Payload = make([]byte, n)
			ringRead(s.out, s.outHead, s.outN, f.Payload)
			s.outHead = (s.outHead + n) % Credit
			s.outN -= n
		} else {
			f.Type = FIN
			m.observeControlLocked(FIN, false, m.opt.Clock.Now())
			s.sentFIN = true
			m.drain(s)
		}
		m.signal()
		return f, true
	}
	if len(m.controls) > 0 || m.helperKeys != nil {
		*burst = 0
		return m.next(burst)
	}
	return Frame{}, false
}

// SendHelperKeys schedules a complete helper list for the target. Only the
// relay side sends; revisions must increase on this transport. A newer list
// replaces a still-unsent older one, so at most one payload is retained.
func (m *Mux) SendHelperKeys(h HelperKeys) error {
	if !m.opt.Initiator {
		return ErrProtocol
	}
	b, e := EncodeHelperKeys(h)
	if e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrUnknown
	}
	if h.Revision <= m.helperRevision {
		return ErrProtocol
	}
	m.helperRevision = h.Revision
	m.helperKeys = b
	m.signal()
	return nil
}

// receiveHelperKeys validates one target-side list. A non-increasing revision
// is a protocol violation; the callback runs without the mux lock.
func (m *Mux) receiveHelperKeys(payload []byte) error {
	h, e := ParseHelperKeys(payload)
	if e != nil {
		return e
	}
	m.mu.Lock()
	if h.Revision <= m.helperRevision {
		m.mu.Unlock()
		return ErrProtocol
	}
	m.helperRevision = h.Revision
	m.mu.Unlock()
	if m.opt.ReceiveHelperKeys != nil {
		return m.opt.ReceiveHelperKeys(h)
	}
	return nil
}
func (m *Mux) writer() error {
	burst := 0
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return context.Canceled
		}
		f, ok := m.next(&burst)
		changed := m.changed
		m.mu.Unlock()
		if !ok {
			select {
			case <-m.ctx.Done():
				return context.Canceled
			case <-changed:
				continue
			}
		}
		b, e := Encode(f)
		if e != nil {
			return e
		}
		ctx, cancel := lifecycle.WithTimeout(m.ctx, m.opt.Clock, m.opt.Failure)
		e = m.c.Write(ctx, websocket.MessageBinary, b)
		cancel()
		if e != nil {
			if m.ctx.Err() == nil && errors.Is(e, context.Canceled) {
				return pe.Transport(pe.TransientTransport)
			}
			return e
		}
		now := m.opt.Clock.Now()
		m.mu.Lock()
		if !m.closed {
			if f.Type == DATA {
				m.observation.written = saturatingAdd(m.observation.written, uint64(len(f.Payload)))
			}
			m.observeControlLocked(f.Type, true, now)
		}
		m.mu.Unlock()
		if f.Type == DATA && m.opt.ObserveData != nil {
			if e := m.opt.ObserveData(false, uint64(len(f.Payload))); e != nil {
				return e
			}
		}
	}
}
func (m *Mux) heartbeat() error {
	tick := m.opt.Clock.NewTimer(m.opt.Heartbeat)
	defer func() { tick.Stop() }()
	var deadline lifecycle.Timer
	var expiry <-chan time.Time
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	for {
		select {
		case <-m.ctx.Done():
			return context.Canceled
		case <-expiry:
			m.mu.Lock()
			expired := m.ping != nil && m.opt.Clock.Now().Sub(m.pingAt) >= m.opt.Failure
			m.mu.Unlock()
			if expired {
				return pe.Transport(pe.TransientTransport)
			}
			expiry = nil
		case <-tick.C():
			tick.Stop()
			tick = m.opt.Clock.NewTimer(m.opt.Heartbeat)
			m.mu.Lock()
			if m.ping != nil {
				m.mu.Unlock()
				continue
			}
			nonce := make([]byte, 8)
			if _, e := rand.Read(nonce); e != nil {
				m.mu.Unlock()
				return pe.New(pe.Internal)
			}
			m.ping = nonce
			m.pingAt = m.opt.Clock.Now()
			// Arm before publishing PING to the writer. A completed write owns a
			// separate failure timer; it must not precede this probe's deadline.
			if deadline != nil {
				deadline.Stop()
			}
			deadline = m.opt.Clock.NewTimer(m.opt.Failure)
			expiry = deadline.C()
			ok := m.queue(Frame{Type: PING, Payload: nonce})
			m.mu.Unlock()
			if !ok {
				return ErrResource
			}
		}
	}
}

// Stream implements net.Conn and CloseWrite over a bounded mux stream.
// Close is RESET; CloseWrite drains accepted writes before FIN.
type Stream struct {
	wireReady, accepted                         bool
	mux                                         *Mux
	id                                          uint64
	in, out                                     []byte
	inHead, inN, outHead, outN                  int
	sendCredit, recvCredit, window              int
	ready, closed, localFIN, sentFIN, remoteFIN bool
	err                                         error
	readDeadline, writeDeadline                 time.Time
}

func (s *Stream) wait(deadline time.Time, changed <-chan struct{}) error {
	var timer *time.Timer
	var expiry <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		expiry = timer.C
		defer timer.Stop()
	}
	select {
	case <-changed:
		return nil
	case <-expiry:
		return os.ErrDeadlineExceeded
	case <-s.mux.ctx.Done():
		return ErrUnknown
	}
}
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if s.inN > 0 {
			n := ringRead(s.in, s.inHead, s.inN, p)
			s.inHead = (s.inHead + n) % Credit
			s.inN -= n
			if s.window == 0 {
				m.observeControlLocked(WINDOW, false, m.opt.Clock.Now())
			}
			s.window += n
			m.drain(s)
			m.signal()
			return n, nil
		}
		if s.closed {
			return 0, s.err
		}
		if s.remoteFIN {
			return 0, io.EOF
		}
		changed, deadline := m.changed, s.readDeadline
		m.mu.Unlock()
		e := s.wait(deadline, changed)
		m.mu.Lock()
		if e != nil {
			return 0, e
		}
	}
}
func (s *Stream) Write(p []byte) (int, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for len(p) > 0 {
		if s.closed {
			return total, s.err
		}
		if s.localFIN {
			return total, net.ErrClosed
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			return total, os.ErrDeadlineExceeded
		}
		n := len(p)
		if n > s.sendCredit {
			n = s.sendCredit
		}
		if n > Credit-s.outN {
			n = Credit - s.outN
		}
		if n > 0 && s.ready {
			ringWrite(s.out, s.outHead, s.outN, p[:n])
			s.outN += n
			s.sendCredit -= n
			total += n
			p = p[n:]
			m.signal()
			continue
		}
		changed, deadline := m.changed, s.writeDeadline
		m.mu.Unlock()
		e := s.wait(deadline, changed)
		m.mu.Lock()
		if e != nil {
			return total, e
		}
	}
	return total, nil
}
func (s *Stream) Close() error {
	m := s.mux
	m.mu.Lock()
	ok := true
	if !s.closed {
		if m.opt.Initiator && !s.ready {
			m.canceled[s.id] = struct{}{}
		}
		ok = m.queue(Frame{Type: RESET, Stream: s.id, Payload: []byte{0, 1}})
		m.retire(s, net.ErrClosed)
	}
	m.mu.Unlock()
	if !ok {
		m.shutdown(ErrResource)
	}
	return nil
}
func (s *Stream) CloseWrite() error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.closed {
		return s.err
	}
	s.localFIN = true
	m.signal()
	return nil
}

type muxAddr struct{}

func (muxAddr) Network() string      { return "syt-mux" }
func (muxAddr) String() string       { return "syt-mux" }
func (*Stream) LocalAddr() net.Addr  { return muxAddr{} }
func (*Stream) RemoteAddr() net.Addr { return muxAddr{} }
func (s *Stream) SetDeadline(t time.Time) error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	s.readDeadline = t
	s.writeDeadline = t
	m.signal()
	return nil
}
func (s *Stream) SetReadDeadline(t time.Time) error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	s.readDeadline = t
	m.signal()
	return nil
}
func (s *Stream) SetWriteDeadline(t time.Time) error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	s.writeDeadline = t
	m.signal()
	return nil
}
