package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

func digest(t *testing.T) [32]byte {
	t.Helper()
	var d [32]byte
	if _, e := rand.Read(d[:]); e != nil {
		t.Fatal(e)
	}
	return d
}

func TestP09HelperKeysCodec(t *testing.T) {
	a, b := digest(t), digest(t)
	for _, h := range []HelperKeys{
		{Revision: 1, Keys: []HelperKey{}},
		{Revision: 2, Keys: []HelperKey{{Fingerprint: a}, {Fingerprint: b}}},
		{Revision: ^uint64(0), Keys: []HelperKey{{Fingerprint: a, Name: "张三 laptop"}, {Fingerprint: b, Name: strings.Repeat("n", config.MaxHelperNameBytes)}}},
	} {
		wire, e := EncodeHelperKeys(h)
		if e != nil {
			t.Fatal(e)
		}
		got, e := ParseHelperKeys(wire)
		if e != nil || !reflect.DeepEqual(got, h) {
			t.Fatalf("roundtrip %+v -> %+v %v", h, got, e)
		}
		frame, e := Encode(Frame{Type: HELPERKEYS, Payload: wire})
		if e != nil {
			t.Fatal(e)
		}
		if f, e := Decode(frame); e != nil || f.Type != HELPERKEYS || !bytes.Equal(f.Payload, wire) {
			t.Fatal("HELPERKEYS frame roundtrip")
		}
	}
	// The unnamed form carries no name bytes at all.
	wire, _ := EncodeHelperKeys(HelperKeys{Revision: 1, Keys: []HelperKey{{Fingerprint: a}}})
	if len(wire) != helperKeysHeader+32 || wire[0] != 0 {
		t.Fatal("unnamed list carries name fields")
	}
}

func TestP09HelperKeysWorstCaseFitsOneFrame(t *testing.T) {
	keys := make([]HelperKey, config.MaxHelpers)
	for i := range keys {
		keys[i] = HelperKey{Fingerprint: digest(t), Name: strings.Repeat("x", config.MaxHelperNameBytes)}
	}
	wire, e := EncodeHelperKeys(HelperKeys{Revision: 1, Keys: keys})
	if e != nil || len(wire) != MaxHelperKeysPayload || MaxHelperKeysPayload > 65536 {
		t.Fatalf("worst case %d bytes (max %d): %v", len(wire), MaxHelperKeysPayload, e)
	}
	if _, e := Encode(Frame{Type: HELPERKEYS, Payload: wire}); e != nil {
		t.Fatal("worst-case list does not fit one frame")
	}
	if _, e := ParseHelperKeys(wire); e != nil {
		t.Fatal(e)
	}
	if _, e := EncodeHelperKeys(HelperKeys{Revision: 1, Keys: append(keys, HelperKey{Fingerprint: digest(t), Name: "x"})}); e == nil {
		t.Fatal("more than MaxHelpers encoded")
	}
	// Other control frames keep their 16 KiB bound.
	if _, e := Encode(Frame{Type: METADATA, Payload: make([]byte, MaxControl+1)}); e == nil {
		t.Fatal("control bound widened beyond HELPERKEYS")
	}
	if _, e := Encode(Frame{Type: HELPERKEYS, Stream: 1, Payload: wire}); e == nil {
		t.Fatal("HELPERKEYS on a stream")
	}
}

func TestP09HelperKeysEncodeRefusesInvalid(t *testing.T) {
	a, b := digest(t), digest(t)
	for name, h := range map[string]HelperKeys{
		"zero revision":   {Revision: 0, Keys: []HelperKey{{Fingerprint: a}}},
		"zero digest":     {Revision: 1, Keys: []HelperKey{{}}},
		"duplicate":       {Revision: 1, Keys: []HelperKey{{Fingerprint: a}, {Fingerprint: a}}},
		"mixed names":     {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "a"}, {Fingerprint: b}}},
		"mixed names 2":   {Revision: 1, Keys: []HelperKey{{Fingerprint: a}, {Fingerprint: b, Name: "b"}}},
		"escape":          {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "esc\x1b[31m"}}},
		"bidi":            {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "rtl‮evil"}}},
		"zero width":      {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "zw‍j"}}},
		"c1":              {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "c1\u0085"}}},
		"newline":         {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "a\nb"}}},
		"padded":          {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: " a"}}},
		"invalid utf8":    {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "\xff"}}},
		"replacement":     {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "�"}}},
		"too long":        {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: strings.Repeat("n", config.MaxHelperNameBytes+1)}}},
		"too long utf8":   {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: strings.Repeat("张", config.MaxHelperNameBytes/3+1)}}},
		"bell":            {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "bell\a"}}},
		"tab":             {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: "tab\tname"}}},
		"empty first key": {Revision: 1, Keys: []HelperKey{{Fingerprint: a, Name: ""}, {Fingerprint: b, Name: "b"}}},
	} {
		if _, e := EncodeHelperKeys(h); e == nil {
			t.Fatalf("%s encoded", name)
		}
	}
}

func TestP09HelperKeysStrictDecode(t *testing.T) {
	a, b := digest(t), digest(t)
	named, _ := EncodeHelperKeys(HelperKeys{Revision: 7, Keys: []HelperKey{{Fingerprint: a, Name: "alice"}, {Fingerprint: b, Name: "bob"}}})
	plain, _ := EncodeHelperKeys(HelperKeys{Revision: 7, Keys: []HelperKey{{Fingerprint: a}, {Fingerprint: b}}})
	header := func(flags byte, revision uint64, count uint16) []byte {
		w := []byte{flags}
		w = binary.BigEndian.AppendUint64(w, revision)
		return binary.BigEndian.AppendUint16(w, count)
	}
	cases := map[string][]byte{
		"empty":              nil,
		"short header":       plain[:helperKeysHeader-1],
		"reserved flag":      append([]byte{2}, plain[1:]...),
		"high flag":          append([]byte{0x80}, plain[1:]...),
		"zero revision":      append(header(0, 0, 2), plain[helperKeysHeader:]...),
		"count too large":    header(0, 1, config.MaxHelpers+1),
		"count overstates":   append(header(0, 7, 3), plain[helperKeysHeader:]...),
		"count understates":  append(header(0, 7, 1), plain[helperKeysHeader:]...),
		"trailing byte":      append(bytes.Clone(plain), 0),
		"named trailing":     append(bytes.Clone(named), 0),
		"truncated digest":   plain[:len(plain)-1],
		"truncated name":     named[:len(named)-1],
		"name length past":   append(header(1, 7, 1), append(a[:], 9, 'a')...),
		"empty name":         append(header(1, 7, 1), append(a[:], 0)...),
		"names on empty":     header(1, 7, 0),
		"zero digest":        append(header(0, 7, 1), make([]byte, 32)...),
		"duplicate digest":   append(header(0, 7, 2), append(a[:], a[:]...)...),
		"escape name":        append(header(1, 7, 1), append(a[:], append([]byte{4}, "a\x1b[m"...)...)...),
		"names flag unnamed": append([]byte{1}, plain[1:]...),
		"unnamed flag named": append([]byte{0}, named[1:]...),
		"oversized":          append(header(0, 1, 0), make([]byte, MaxHelperKeysPayload)...),
	}
	for name, wire := range cases {
		if h, e := ParseHelperKeys(wire); e == nil {
			t.Fatalf("%s accepted: %+v", name, h)
		}
	}
	// Any single-byte truncation of a valid list is refused.
	for n := range len(named) {
		if _, e := ParseHelperKeys(named[:n]); e == nil {
			t.Fatalf("truncation to %d accepted", n)
		}
	}
}

func TestP09HelperFingerprintMatchesOpenSSH(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	d := HelperKeyDigest(key.Marshal())
	if got := (HelperKey{Fingerprint: d}).FingerprintString(); got != ssh.FingerprintSHA256(key) {
		t.Fatalf("fingerprint %q != %q", got, ssh.FingerprintSHA256(key))
	}
	parsed, e := ParseHelperFingerprint(ssh.FingerprintSHA256(key))
	if e != nil || parsed != d {
		t.Fatal("fingerprint parse")
	}
	text := ssh.FingerprintSHA256(key)
	for _, bad := range []string{"", text[7:], "sha256:" + text[7:], "MD5:" + text[7:], text + "=", text[:len(text)-1], text + "A", " " + text, "SHA256:" + strings.Repeat("!", 43)} {
		if _, e := ParseHelperFingerprint(bad); e == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func targetMux(t *testing.T, ctx context.Context, url string, client *http.Client, o MuxOptions) *Mux {
	t.Helper()
	c, _, e := websocket.Dial(ctx, "wss"+url[5:], &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	o.MaxStreams, o.Heartbeat, o.Failure, o.Pool = 8, time.Second, 3*time.Second, NewPool(16<<20)
	m, e := NewMux(ctx, c, o)
	if e != nil {
		t.Fatal(e)
	}
	go m.Run()
	t.Cleanup(m.Close)
	return m
}

func waitMux(t *testing.T, m *Mux) error {
	t.Helper()
	select {
	case <-m.Done():
		return m.Err()
	case <-time.After(5 * time.Second):
		t.Fatal("mux did not close")
	}
	return nil
}

func TestP09HelperKeysRelayToTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay := make(chan *Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return
		}
		m, e := NewMux(ctx, c, MuxOptions{Initiator: true, MaxStreams: 8, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: NewPool(16 << 20)})
		if e != nil {
			t.Error(e)
			return
		}
		relay <- m
		m.Run()
	}))
	defer server.Close()
	got := make(chan HelperKeys, 4)
	target := targetMux(t, ctx, server.URL, server.Client(), MuxOptions{ReceiveHelperKeys: func(h HelperKeys) error { got <- h; return nil }})
	r := <-relay
	defer r.Close()
	if e := target.SendHelperKeys(HelperKeys{Revision: 1}); !errors.Is(e, ErrProtocol) {
		t.Fatal("target may not send HELPERKEYS", e)
	}
	a, b := digest(t), digest(t)
	lists := []HelperKeys{
		{Revision: 3, Keys: []HelperKey{{Fingerprint: a, Name: "alice"}, {Fingerprint: b, Name: "bob"}}},
		{Revision: 4, Keys: []HelperKey{{Fingerprint: b}}},
		{Revision: 9, Keys: []HelperKey{}},
	}
	for _, h := range lists {
		if e := r.SendHelperKeys(h); e != nil {
			t.Fatal(e)
		}
		select {
		case g := <-got:
			if !reflect.DeepEqual(g, h) {
				t.Fatalf("delivered %+v want %+v", g, h)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("helper keys not delivered")
		}
	}
	for _, rev := range []uint64{9, 8, 0} {
		if e := r.SendHelperKeys(HelperKeys{Revision: rev}); e == nil {
			t.Fatalf("non-increasing revision %d sent", rev)
		}
	}
	if e := r.SendHelperKeys(HelperKeys{Revision: 10, Keys: []HelperKey{{Fingerprint: a}, {Fingerprint: a}}}); e == nil {
		t.Fatal("invalid list sent")
	}
	r.Close()
	if e := r.SendHelperKeys(HelperKeys{Revision: 11}); e == nil {
		t.Fatal("closed mux accepted helper keys")
	}
}

// rawRelay serves one websocket that writes the given frames and then waits.
func rawRelay(t *testing.T, frames ...[]byte) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(MaxMessage)
		for _, f := range frames {
			if c.Write(r.Context(), websocket.MessageBinary, f) != nil {
				return
			}
		}
		for {
			if _, _, e := c.Read(r.Context()); e != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func helperFrame(t *testing.T, payload []byte) []byte {
	t.Helper()
	b, e := Encode(Frame{Type: HELPERKEYS, Payload: payload})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestP09TargetRejectsInvalidHelperKeys(t *testing.T) {
	a := digest(t)
	valid, _ := EncodeHelperKeys(HelperKeys{Revision: 5, Keys: []HelperKey{{Fingerprint: a}}})
	older, _ := EncodeHelperKeys(HelperKeys{Revision: 4, Keys: []HelperKey{{Fingerprint: a}}})
	for name, frames := range map[string][][]byte{
		"trailing byte":   {helperFrame(t, append(bytes.Clone(valid), 0))},
		"reserved flag":   {helperFrame(t, append([]byte{4}, valid[1:]...))},
		"replayed":        {helperFrame(t, valid), helperFrame(t, valid)},
		"older revision":  {helperFrame(t, valid), helperFrame(t, older)},
		"truncated":       {helperFrame(t, valid[:len(valid)-1])},
		"oversized frame": {func() []byte { b, _ := Encode(Frame{Type: HELPERKEYS, Payload: make([]byte, 65536)}); return b }()},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := rawRelay(t, frames...)
			delivered := 0
			m := targetMux(t, ctx, server.URL, server.Client(), MuxOptions{ReceiveHelperKeys: func(HelperKeys) error { delivered++; return nil }})
			if e := waitMux(t, m); !errors.Is(e, pe.New(pe.ProtocolVersion)) {
				t.Fatalf("closed with %v", e)
			}
			if delivered > 1 || name != "replayed" && name != "older revision" && delivered != 0 {
				t.Fatalf("invalid list delivered (%d)", delivered)
			}
		})
	}
	t.Run("receiver refusal", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := rawRelay(t, helperFrame(t, valid))
		m := targetMux(t, ctx, server.URL, server.Client(), MuxOptions{ReceiveHelperKeys: func(HelperKeys) error { return ErrProtocol }})
		if e := waitMux(t, m); !errors.Is(e, pe.New(pe.ProtocolVersion)) {
			t.Fatalf("closed with %v", e)
		}
	})
	t.Run("no receiver validates and drops", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := rawRelay(t, helperFrame(t, valid))
		m := targetMux(t, ctx, server.URL, server.Client(), MuxOptions{})
		select {
		case <-m.Done():
			t.Fatal("valid list without receiver closed the transport", m.Err())
		case <-time.After(200 * time.Millisecond):
		}
	})
}

func TestP09RelayRejectsHelperKeysFromTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay := make(chan *Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return
		}
		m, e := NewMux(ctx, c, MuxOptions{Initiator: true, MaxStreams: 8, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: NewPool(16 << 20)})
		if e != nil {
			t.Error(e)
			return
		}
		relay <- m
		m.Run()
	}))
	defer server.Close()
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client(), Subprotocols: []string{Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	r := <-relay
	defer r.Close()
	valid, _ := EncodeHelperKeys(HelperKeys{Revision: 1, Keys: []HelperKey{{Fingerprint: digest(t)}}})
	// Read concurrently so the relay's close handshake can complete.
	status := make(chan websocket.StatusCode, 1)
	go func() {
		for {
			if _, _, e := c.Read(ctx); e != nil {
				status <- websocket.CloseStatus(e)
				return
			}
		}
	}()
	if e := c.Write(ctx, websocket.MessageBinary, helperFrame(t, valid)); e != nil {
		t.Fatal(e)
	}
	if e := waitMux(t, r); !errors.Is(e, pe.New(pe.ProtocolVersion)) {
		t.Fatalf("relay accepted reverse HELPERKEYS: %v", e)
	}
	if got := <-status; got != websocket.StatusProtocolError {
		t.Fatalf("close status %v", got)
	}
}
