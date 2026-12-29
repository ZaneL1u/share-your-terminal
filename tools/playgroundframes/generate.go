package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
)

// Terminal size and pacing of every frame. 132 columns put the activity page
// in its two-column btop-style grid; 40 rows leave room for Domo in the
// session panel.
const (
	cols, rows = 132, 40
	// tick is the spacing of terminal-view frames, the spinner's own step.
	tick = 120 * time.Millisecond
	// waitingFrames covers the connecting and waiting pages (9 s).
	waitingFrames = 75
	// loopFrames is the short animation loop shown at each activity step;
	// it stays inside one second so the session clock does not run back.
	loopFrames = 8
	// connectAt is when the platform assigns the session; helperAt is when
	// the helper connects; each activity step follows stepGap later.
	connectAt = 1200 * time.Millisecond
	helperAt  = 10 * time.Second
	stepGap   = 3 * time.Second
	// consentRes samples the consent animation finely enough to hit every
	// typing, walking, cursor and blink boundary exactly.
	consentRes = 5 * time.Millisecond
	// consentIdle is the idle animation looped once the mascot's line is
	// typed out: sixteen strides.
	consentIdle = 16 * 380 * time.Millisecond
	// historySamples is the default metrics.history_samples.
	historySamples = 60
)

// Synthetic identities only: a reserved example domain, an invented session
// ID, account and helpers whose fingerprints are visibly not real keys.
const (
	relayHost = "relay.example.com"
	sessionID = "share-your-terminal-k7m2p9x4qa"
	account   = "demo"
)

var (
	languages = []string{"zh-CN", "en"}
	// clockBase is the fixed wall clock of the first frame.
	clockBase = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	share     = tui.Share{
		Command: "ssh -J " + relayHost + " " + sessionID,
		Helpers: []tui.Helper{
			{Name: "alice", Fingerprint: "SHA256:DEMO-ONLY-alice-not-a-real-key-000000000000"},
			{Name: "bob", Fingerprint: "SHA256:DEMO-ONLY-bob-not-a-real-key-0000000000000"},
		},
	}
	// noticeFormat mirrors the default operator sentence share-your-terminal host shows when
	// the launch script passes no notice (cmd/syt).
	noticeFormat = map[string]string{"zh-CN": "本次仅授权 %s 进行远程协助", "en": "This session only authorizes %s to assist remotely"}
)

// step is one batch of synthetic helper activity and the extra traffic it
// causes in the following metrics period.
type step struct {
	events []activity.Event
	rx, tx uint64
}

func steps() []step {
	started := func(id, cmd string) activity.Event {
		return activity.Event{Kind: activity.Started, ExecutionID: id, Command: cmd}
	}
	out := func(id, stream, data string) activity.Event {
		return activity.Event{Kind: activity.Chunk, ExecutionID: id, Stream: stream, Data: data}
	}
	exited := func(id, cmd string, code uint32) activity.Event {
		return activity.Event{Kind: activity.Exited, ExecutionID: id, Command: cmd, HasExit: true, Exit: code}
	}
	file := func(kind activity.Kind, id, dir, path, result string, n uint64) activity.Event {
		return activity.Event{Kind: kind, OperationID: id, Operation: "open", Direction: dir, Path: path, Result: result, Bytes: n}
	}
	const (
		uname, test1, test2, status = "3f9a2c71", "7c21d0e4", "b45e9f03", "e8d1a6c2"
		pkg                         = "/home/demo/project/package.json"
		app                         = "/home/demo/project/src/app.ts"
		log                         = "/home/demo/project/logs/server.log"
	)
	return []step{
		{}, // the helper has just connected
		{events: []activity.Event{started(uname, "uname -a"), out(uname, "stdout", "Linux demo-host 6.8.0-45-generic x86_64 GNU/Linux\n"), exited(uname, "uname -a", 0)}, rx: 700, tx: 1300},
		{events: []activity.Event{file(activity.FileOperation, "c1/s2/1", "download", pkg, "pending", 0)}, rx: 300, tx: 1900},
		{events: []activity.Event{file(activity.FileResult, "c1/s2/1", "download", pkg, "completed", 1342), started(test1, "npm test"), out(test1, "stdout", "> demo-app@1.0.0 test\n> vitest run\n")}, rx: 900, tx: 2100},
		{events: []activity.Event{out(test1, "stderr", " FAIL  src/app.test.ts > parses an empty request\nAssertionError: expected undefined to be null\n Tests  1 failed | 23 passed (24)\n"), exited(test1, "npm test", 1)}, rx: 300, tx: 3800},
		{events: []activity.Event{file(activity.FileOperation, "c1/s3/1", "upload", app, "pending", 0)}, rx: 5100, tx: 400},
		{events: []activity.Event{file(activity.FileResult, "c1/s3/1", "upload", app, "completed", 4321), started(test2, "npm test"), out(test2, "stdout", "> demo-app@1.0.0 test\n> vitest run\n")}, rx: 900, tx: 2400},
		{events: []activity.Event{out(test2, "stdout", " ✓ src/app.test.ts (24 tests) 41ms\n Tests  24 passed (24)\n"), exited(test2, "npm test", 0)}, rx: 300, tx: 2900},
		{events: []activity.Event{started(status, "git status --short"), out(status, "stdout", " M src/app.ts\n"), exited(status, "git status --short", 0)}, rx: 700, tx: 1500},
		{events: []activity.Event{file(activity.FileOperation, "c1/s4/1", "download", log, "pending", 0)}, rx: 300, tx: 940000},
		{events: []activity.Event{file(activity.FileResult, "c1/s4/1", "download", log, "completed", 1887436)}, rx: 200, tx: 948000},
	}
}

func stepAt(s int) time.Duration { return helperAt + time.Duration(s)*stepGap }

// meter replays the metrics sampler exactly as the runtime does: one
// snapshot per metrics.Period, rates from the production Sampler, and the
// live connection state between samples.
type meter struct {
	snaps   []metrics.Snapshot
	rates   []metrics.Rate
	samples [][]metrics.Rate
}

func newMeter(plan []step) meter {
	var m meter
	sampler := metrics.NewSampler(historySamples)
	var rx, tx uint64
	last := stepAt(len(plan)) + metrics.Period
	for at := time.Duration(0); at <= last; at += metrics.Period {
		from := at - metrics.Period
		switch {
		case at == 0:
		case from < connectAt && connectAt <= at:
			rx, tx = rx+3100, tx+2400 // registration
		case at <= helperAt:
			rx, tx = rx+40, tx+52 // keepalives while waiting
		case from < helperAt+metrics.Period && at <= helperAt+metrics.Period:
			rx, tx = rx+4200, tx+3900 // the helper's SSH handshake
		default:
			rx, tx = rx+180, tx+260
		}
		for s, st := range plan {
			if from > 0 && stepAt(s) >= from && stepAt(s) < at && st.events != nil {
				rx, tx = rx+st.rx, tx+st.tx
			}
		}
		snap := metrics.Snapshot{Generation: 1, Received: rx, Sent: tx, Connected: at >= connectAt, Observed: clockBase.Add(at),
			RelayPostWrite: metrics.Latency{Valid: true, Duration: 38 * time.Millisecond}}
		if at >= helperAt {
			snap.Channels = 1
		}
		m.rates = append(m.rates, sampler.Sample(snap.Observed, snap))
		m.snaps = append(m.snaps, snap)
		m.samples = append(m.samples, sampler.Samples())
	}
	return m
}

func (m meter) apply(model *tui.Model, t time.Duration) {
	k := min(int(t/metrics.Period), len(m.snaps)-1)
	snap, rate := m.snaps[k], m.rates[k]
	snap.Connected, snap.Channels, snap.Observed = t >= connectAt, 0, clockBase.Add(t)
	if t >= helperAt {
		snap.Channels = 1
	}
	if !snap.Connected || snap.Observed.Sub(rate.Observed) > 2*metrics.Period {
		rate.Valid = false
	}
	model.SetMetrics(snap, rate, m.samples[k])
}

// scene is one sequence of frames. Each frame is a patch over the previous
// frame of the same scene: its row count, then pairs of row index and line
// index for the rows that changed.
type scene struct {
	Frames [][]int `json:"frames"`
	// MS holds per-frame durations; scenes without it advance every tickMs.
	MS []int `json:"ms,omitempty"`
	// Loop is the frame the scene repeats from after its last frame; -1
	// holds the last frame.
	Loop int `json:"loop"`
	// CommandAt is the first frame showing the connection command.
	CommandAt int `json:"commandAt,omitempty"`
}

// rawScene is a scene before its rows are interned.
type rawScene struct {
	frames    [][]string
	ms        []int
	loop      int
	commandAt int
}

// intern turns a raw scene into patches over the shared tables.
func (t *table) intern(r rawScene) (scene, error) {
	s := scene{MS: r.ms, Loop: r.loop, CommandAt: r.commandAt}
	var prev []int
	for _, frame := range r.frames {
		ids := make([]int, len(frame))
		patch := []int{len(frame)}
		for i, row := range frame {
			ix, err := t.line(row)
			if err != nil {
				return scene{}, err
			}
			ids[i] = ix
			if i >= len(prev) || prev[i] != ix {
				patch = append(patch, i, ix)
			}
		}
		s.Frames = append(s.Frames, patch)
		prev = ids
	}
	return s, nil
}

// table interns SGR styles and rows. A row is stored as a list of style
// indices and text runs; concatenating styles[i] and the text reproduces
// the production bytes exactly.
type table struct {
	styles  []string
	styleIx map[string]int
	lines   [][]any
	lineIx  map[string]int
}

func newTable() *table {
	return &table{styleIx: map[string]int{}, lineIx: map[string]int{}}
}

func (t *table) line(row string) (int, error) {
	if i, ok := t.lineIx[row]; ok {
		return i, nil
	}
	var enc []any
	rest := row
	for rest != "" {
		i := strings.Index(rest, "\x1b")
		if i < 0 {
			enc = append(enc, rest)
			break
		}
		if i > 0 {
			enc = append(enc, rest[:i])
		}
		end := strings.IndexByte(rest[i:], 'm')
		if end < 0 || !strings.HasPrefix(rest[i:], "\x1b[") || strings.Trim(rest[i+2:i+end], "0123456789;") != "" {
			return 0, fmt.Errorf("row holds a control sequence other than SGR: %q", rest[i:])
		}
		sgr := rest[i : i+end+1]
		ix, ok := t.styleIx[sgr]
		if !ok {
			ix = len(t.styles)
			t.styles = append(t.styles, sgr)
			t.styleIx[sgr] = ix
		}
		enc = append(enc, ix)
		rest = rest[i+end+1:]
	}
	if enc == nil {
		enc = []any{}
	}
	ix := len(t.lines)
	t.lines = append(t.lines, enc)
	t.lineIx[row] = ix
	return ix, nil
}

func consentScene(lang string, selected consent.Decision) (rawScene, error) {
	card := consentCard(lang)
	if !card.Fits() {
		return rawScene{}, errors.New("the consent card does not fit the playground terminal")
	}
	typed := time.Duration(0)
	for !slices.Equal(card.Frame(selected, 0, typed), card.Frame(selected, 0, time.Hour)) {
		if typed += consentRes; typed > time.Minute {
			return rawScene{}, errors.New("the mascot's line never finishes typing")
		}
	}
	end := typed + consentIdle
	s := rawScene{loop: -1}
	var shown []string
	since := time.Duration(0)
	for at := time.Duration(0); at < end; at += consentRes {
		frame := card.Frame(selected, at, at)
		if shown != nil && slices.Equal(frame, shown) {
			continue
		}
		if shown != nil {
			s.ms = append(s.ms, int((at-since)/time.Millisecond))
		}
		s.frames = append(s.frames, frame)
		if s.loop < 0 && at >= typed {
			s.loop = len(s.frames) - 1
		}
		shown, since = frame, at
	}
	s.ms = append(s.ms, int((end-since)/time.Millisecond))
	return s, nil
}

func consentCard(lang string) consent.Card {
	return consent.Card{Locale: lang, Notice: fmt.Sprintf(noticeFormat[lang], relayHost), Account: account, Width: cols, Height: rows}
}

// resultScene is the line the card collapses to, followed for a refusal by
// the diagnostic syt writes to stderr before exiting with status 3.
func resultScene(lang string, allowed bool) (rawScene, error) {
	frame := []string{consentCard(lang).Result(allowed)}
	if !allowed {
		var diagnostic bytes.Buffer
		if code := cli.Report(cli.Client, cli.ErrRefused, &diagnostic); code != 3 {
			return rawScene{}, fmt.Errorf("refusal exit status %d", code)
		}
		frame = append(frame, strings.TrimSuffix(diagnostic.String(), "\n"))
	}
	return rawScene{frames: [][]string{frame}, loop: -1}, nil
}

// frameAt renders the model at t the way the runtime does on every refresh:
// share, metrics, tick, then the styled rows it writes.
func frameAt(m *tui.Model, mt meter, t time.Duration, copied bool) []string {
	if t >= connectAt {
		m.SetShare(share)
	} else {
		m.SetShare(tui.Share{})
	}
	mt.apply(m, t)
	m.Tick(clockBase.Add(t))
	if copied && m.Share.Command != "" {
		m.SetCopyResult(tui.Copied)
	}
	return m.Lines()
}

func newModel(store *activity.Store, lang string) *tui.Model {
	m := tui.NewModel(store)
	m.Language, m.Account = lang, account
	m.Resize(cols, rows)
	m.Tick(clockBase)
	return m
}

func waitingScene(lang string, mt meter, copied bool) (rawScene, error) {
	m := newModel(activity.NewStore(), lang)
	s := rawScene{loop: -1}
	for i := 0; i < waitingFrames; i++ {
		at := time.Duration(i) * tick
		if at >= connectAt && s.commandAt == 0 {
			s.commandAt = i
		}
		s.frames = append(s.frames, frameAt(m, mt, at, copied))
	}
	return s, nil
}

// activityKey names one view variant: the focused pane (c commands, f
// files), expand-all for commands and files, and copy feedback.
func activityKey(files, expandCommands, expandFiles, copied bool) string {
	b := func(v bool) byte {
		if v {
			return '1'
		}
		return '0'
	}
	focus := byte('c')
	if files {
		focus = 'f'
	}
	return "activity-" + string([]byte{focus, b(expandCommands), b(expandFiles), b(copied)})
}

func activityScene(lang string, mt meter, plan []step, files, expandCommands, expandFiles, copied bool) (rawScene, error) {
	store := activity.NewStore()
	m := newModel(store, lang)
	// The same keys a visitor presses: E on the commands pane, Tab, E on
	// the files pane, and Tab back when commands keep the focus.
	if expandCommands {
		m.Apply(tui.Input{Text: "E"})
	}
	m.Apply(tui.Input{Key: "tab"})
	if expandFiles {
		m.Apply(tui.Input{Text: "E"})
	}
	if !files {
		m.Apply(tui.Input{Key: "tab"})
	}
	s := rawScene{loop: -1}
	for n, st := range plan {
		for _, e := range st.events {
			if !store.TryPublish(e) {
				return rawScene{}, errors.New("synthetic activity was rejected by the store")
			}
		}
		for m.Refresh() {
		}
		for i := 0; i < loopFrames; i++ {
			s.frames = append(s.frames, frameAt(m, mt, stepAt(n)+time.Duration(i)*tick, copied))
		}
	}
	return s, nil
}

// asset is the generated JSON document.
type asset struct {
	Note       string
	Cols       int
	Rows       int
	TickMS     int
	Steps      int
	LoopFrames int
	Styles     []string
	Lines      [][]any
	Scenes     map[string]map[string]scene
}

// job renders one scene; jobs run in parallel and are interned in order.
type job struct {
	lang, name string
	build      func() (rawScene, error)
	raw        rawScene
	err        error
}

// Generate builds the asset. The output depends only on the code and the
// fixed inputs above: scenes render concurrently, each with its own model,
// and are interned in a fixed order.
func Generate() ([]byte, error) {
	plan := steps()
	mt := newMeter(plan)
	var jobs []*job
	for _, lang := range languages {
		add := func(name string, build func() (rawScene, error)) {
			jobs = append(jobs, &job{lang: lang, name: name, build: build})
		}
		add("consentYes", func() (rawScene, error) { return consentScene(lang, consent.Yes) })
		add("consentNo", func() (rawScene, error) { return consentScene(lang, consent.No) })
		add("allowed", func() (rawScene, error) { return resultScene(lang, true) })
		add("refused", func() (rawScene, error) { return resultScene(lang, false) })
		add("waiting", func() (rawScene, error) { return waitingScene(lang, mt, false) })
		add("waitingCopied", func() (rawScene, error) { return waitingScene(lang, mt, true) })
		for _, files := range []bool{false, true} {
			for _, ec := range []bool{false, true} {
				for _, ef := range []bool{false, true} {
					for _, copied := range []bool{false, true} {
						add(activityKey(files, ec, ef, copied), func() (rawScene, error) {
							return activityScene(lang, mt, plan, files, ec, ef, copied)
						})
					}
				}
			}
		}
	}
	work := make(chan *job)
	var wg sync.WaitGroup
	for range max(1, min(runtime.GOMAXPROCS(0), len(jobs))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				j.raw, j.err = j.build()
			}
		}()
	}
	for _, j := range jobs {
		work <- j
	}
	close(work)
	wg.Wait()

	t := newTable()
	a := asset{
		Note: "Code generated by go run ./tools/playgroundframes; DO NOT EDIT. Regenerate with make playground. Synthetic data only.",
		Cols: cols, Rows: rows, TickMS: int(tick / time.Millisecond), Steps: len(plan), LoopFrames: loopFrames,
		Scenes: map[string]map[string]scene{},
	}
	for _, j := range jobs {
		if j.err != nil {
			return nil, fmt.Errorf("%s %s: %w", j.lang, j.name, j.err)
		}
		s, err := t.intern(j.raw)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", j.lang, j.name, err)
		}
		if a.Scenes[j.lang] == nil {
			a.Scenes[j.lang] = map[string]scene{}
		}
		a.Scenes[j.lang][j.name] = s
	}
	a.Styles, a.Lines = t.styles, t.lines
	return encode(a)
}

// encode writes one style or line per row so regenerated assets diff well.
func encode(a asset) ([]byte, error) {
	marshal := func(v any) ([]byte, error) {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			return nil, err
		}
		return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
	}
	var b bytes.Buffer
	head, err := marshal(struct {
		Note       string `json:"note"`
		Cols       int    `json:"cols"`
		Rows       int    `json:"rows"`
		TickMS     int    `json:"tickMs"`
		Steps      int    `json:"steps"`
		LoopFrames int    `json:"loopFrames"`
		Command    string `json:"command"`
	}{a.Note, a.Cols, a.Rows, a.TickMS, a.Steps, a.LoopFrames, share.Command})
	if err != nil {
		return nil, err
	}
	b.Write(head[:len(head)-1])
	list := func(name string, n int, item func(int) any) error {
		fmt.Fprintf(&b, ",\n%q:[", name)
		for i := 0; i < n; i++ {
			v, err := marshal(item(i))
			if err != nil {
				return err
			}
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
			b.Write(v)
		}
		b.WriteString("\n]")
		return nil
	}
	if err := list("styles", len(a.Styles), func(i int) any { return a.Styles[i] }); err != nil {
		return nil, err
	}
	if err := list("lines", len(a.Lines), func(i int) any { return a.Lines[i] }); err != nil {
		return nil, err
	}
	b.WriteString(",\n\"scenes\":{")
	for i, lang := range languages {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "\n%q:{", lang)
		names := make([]string, 0, len(a.Scenes[lang]))
		for name := range a.Scenes[lang] {
			names = append(names, name)
		}
		slices.Sort(names)
		for j, name := range names {
			v, err := marshal(a.Scenes[lang][name])
			if err != nil {
				return nil, err
			}
			if j > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "\n%q:", name)
			b.Write(v)
		}
		b.WriteString("\n}")
	}
	b.WriteString("\n}}\n")
	return b.Bytes(), nil
}
