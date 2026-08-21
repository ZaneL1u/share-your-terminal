package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestP02AuthCodec(t *testing.T) {
	for action := byte(1); action <= 2; action++ {
		b, e := Hello(action)
		if e != nil {
			t.Fatal(e)
		}
		got, e := ParseHello(b)
		if e != nil || got != action {
			t.Fatal("hello")
		}
	}
	var c Challenge
	rand.Read(c.Epoch[:])
	rand.Read(c.Nonce[:])
	rand.Read(c.ConnectionNonce[:])
	rand.Read(c.DeploymentID[:])
	got, e := ParseChallenge(EncodeChallenge(c))
	if e != nil || got != c {
		t.Fatal("challenge")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var tuple Tuple
	rand.Read(tuple.RouteID[:])
	rand.Read(tuple.ProcessNonce[:])
	copy(tuple.RoutePublic[:], pub)
	rand.Read(tuple.HostPublic[:])
	a := RegisterAuth{Tuple: tuple}
	rand.Read(a.Invitation[:])
	copy(a.Signature[:], ed25519.Sign(key, RegisterTranscript(c, tuple)))
	parsed, e := ParseRegister(EncodeRegister(a))
	if e != nil || parsed != a {
		t.Fatal("register roundtrip")
	}
	// Independently assemble transcript lengths and prescribed register ordering.
	fields := [][]byte{[]byte("syt-route-register-v3"), c.Epoch[:], c.Nonce[:], c.ConnectionNonce[:], tuple.RouteID[:], tuple.RoutePublic[:], tuple.ProcessNonce[:], tuple.HostPublic[:]}
	var expected []byte
	for _, f := range fields {
		expected = binary.BigEndian.AppendUint32(expected, uint32(len(f)))
		expected = append(expected, f...)
	}
	if !bytes.Equal(expected, RegisterTranscript(c, tuple)) {
		t.Fatal("transcript ordering")
	}
	ticket := SignTicket(Ticket{DeploymentID: c.DeploymentID, Tuple: tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: IdentityID("test", pub)}, key)
	raw := EncodeTicket(ticket)
	if len(raw) != TicketSize {
		t.Fatal("ticket length")
	}
	pt, e := ParseTicket(raw)
	if e != nil || pt != ticket || !VerifyTicket(pt, pub) {
		t.Fatal("ticket")
	}
	for name, change := range map[string]func(*Ticket){
		"route":      func(t *Ticket) { t.Tuple.RouteID[0] ^= 1 },
		"route key":  func(t *Ticket) { t.Tuple.RoutePublic[0] ^= 1 },
		"nonce":      func(t *Ticket) { t.Tuple.ProcessNonce[0] ^= 1 },
		"host key":   func(t *Ticket) { t.Tuple.HostPublic[0] ^= 1 },
		"session ID": func(t *Ticket) { t.SessionID = "syt-k7m2p9x4qb" },
		"deployment": func(t *Ticket) { t.DeploymentID[0] ^= 1 },
		"key ID":     func(t *Ticket) { t.SigningKeyID[0] ^= 1 },
	} {
		forged := pt
		change(&forged)
		if VerifyTicket(forged, pub) {
			t.Fatal("ticket substitution", name)
		}
	}
	// A non-canonical session ID never parses, even in a correctly sized ticket.
	for _, id := range []string{"SYT-K7M2P9X4QA", "syt-k7m2p9x4qi", "abc-k7m2p9x4qa", "syt-k7m2p9x4q\x00"} {
		bad := pt
		bad.SessionID = id
		if b := EncodeTicket(bad); len(b) == TicketSize {
			if _, e := ParseTicket(b); e == nil {
				t.Fatalf("ticket with session ID %q parsed", id)
			}
		}
	}
	// v1 (per-session gateway key) and v2 (no host key) tickets are refused,
	// whether at this size or at the old v2 size.
	for _, version := range []byte{1, 2} {
		old := bytes.Clone(raw)
		old[1] = version
		if _, e := ParseTicket(old); e == nil {
			t.Fatal("old ticket version parsed", version)
		}
		if _, e := ParseTicket(append([]byte{0, version}, raw[2:208]...)); e == nil {
			t.Fatal("old-size ticket parsed", version)
		}
	}
	// Every tuple field, including the host key, is required in register AUTH.
	noHost := a
	noHost.Tuple.HostPublic = [32]byte{}
	if _, e := ParseRegister(EncodeRegister(noHost)); e == nil {
		t.Fatal("register without host key parsed")
	}
	if b := EncodeRegister(a); len(b) != 225 {
		t.Fatal("register size", len(b))
	}
	accept := Accept{Generation: 1, Ticket: raw, MaxStreams: 8}
	b, e := EncodeAccept(accept)
	if e != nil {
		t.Fatal(e)
	}
	pa, e := ParseAccept(b)
	if e != nil || pa.Generation != 1 || !bytes.Equal(pa.Ticket, raw) {
		t.Fatal("accept")
	}
	for n := 0; n < len(raw); n++ {
		if _, e := ParseTicket(raw[:n]); e == nil {
			t.Fatal("truncated ticket accepted")
		}
	}
	for _, raw := range [][]byte{nil, {0, 1, 0, 2, 1}, {0, 1, 0, 1, 3}} {
		if _, e := ParseHello(raw); e == nil {
			t.Fatal("invalid hello")
		}
	}
}
func TestP02Framing(t *testing.T) {
	valid, _ := Encode(Frame{Type: HELLO, Payload: []byte{0, 1, 0, 1, 1}})
	for _, change := range []func([]byte){func(b []byte) { b[0] = 2 }, func(b []byte) { b[1] = 255 }, func(b []byte) { b[2] = 1 }, func(b []byte) { b[11] = 1 }, func(b []byte) { b[15]++ }} {
		b := bytes.Clone(valid)
		change(b)
		if _, e := Decode(b); e == nil {
			t.Fatal("bad framing accepted")
		}
	}
	if _, e := Encode(Frame{Type: AUTH, Payload: make([]byte, MaxControl+1)}); e == nil {
		t.Fatal("oversized auth")
	}
	if _, e := Encode(Frame{Type: DATA, Stream: 0}); e == nil {
		t.Fatal("zero stream data")
	}
}
func FuzzFrame(f *testing.F) {
	raw, _ := Encode(Frame{Type: HELLO, Payload: []byte{0, 1, 0, 1, 1}})
	f.Add(raw)
	f.Fuzz(func(t *testing.T, b []byte) {
		frame, e := Decode(b)
		if e == nil {
			encoded, e := Encode(frame)
			if e != nil || !bytes.Equal(b, encoded) {
				t.Fatal("roundtrip")
			}
		}
	})
}

func TestP02AcceptLimits(t *testing.T) {
	for _, n := range []uint32{0, 65537, ^uint32(0)} {
		if _, e := EncodeAccept(Accept{Generation: 1, MaxStreams: n}); e == nil {
			t.Fatal("out-of-range limit encoded")
		}
		wire := binary.BigEndian.AppendUint64(nil, 1)
		wire = binary.BigEndian.AppendUint32(wire, 0)
		wire = binary.BigEndian.AppendUint32(wire, n)
		wire = append(wire, 0, 0, 0)
		if _, e := ParseAccept(wire); e == nil {
			t.Fatal("out-of-range limit accepted")
		}
	}
	// The same layout with a valid limit is accepted, so the limit was the cause.
	wire := binary.BigEndian.AppendUint64(nil, 1)
	wire = binary.BigEndian.AppendUint32(wire, 0)
	wire = binary.BigEndian.AppendUint32(wire, 1)
	if _, e := ParseAccept(append(wire, 0, 0, 0)); e != nil {
		t.Fatal(e)
	}
}

func TestP09AcceptSessionIDAndCertificate(t *testing.T) {
	ticket := bytes.Repeat([]byte{7}, TicketSize)
	cert := bytes.Repeat([]byte{9}, 300)
	for _, a := range []Accept{
		{Generation: 1, Ticket: ticket, MaxStreams: 8},
		{Generation: 2, Ticket: ticket, MaxStreams: 8, SessionID: "syt-k7m2p9x4qa"},
		{Generation: 3, Ticket: ticket, MaxStreams: 8, SessionID: "syt-0000000000", HostCertificate: cert},
		{Generation: 4, MaxStreams: 1, SessionID: "syt-zzzzzzzzzz", HostCertificate: bytes.Repeat([]byte{1}, MaxHostCertificate)},
	} {
		b, e := EncodeAccept(a)
		if e != nil {
			t.Fatal(e)
		}
		got, e := ParseAccept(b)
		if e != nil || got.Generation != a.Generation || got.MaxStreams != a.MaxStreams || !bytes.Equal(got.Ticket, a.Ticket) || got.SessionID != a.SessionID || !bytes.Equal(got.HostCertificate, a.HostCertificate) {
			t.Fatalf("accept roundtrip %+v -> %+v %v", a, got, e)
		}
		for n := range len(b) {
			if _, e := ParseAccept(b[:n]); e == nil {
				t.Fatalf("truncated accept (%d of %d) parsed", n, len(b))
			}
		}
		if _, e := ParseAccept(append(bytes.Clone(b), 0)); e == nil {
			t.Fatal("trailing byte accepted")
		}
	}
	for name, a := range map[string]Accept{
		"uppercase id":    {Generation: 1, MaxStreams: 1, SessionID: "SYT-K7M2P9X4QA"},
		"excluded symbol": {Generation: 1, MaxStreams: 1, SessionID: "syt-k7m2p9x4qi"},
		"short id":        {Generation: 1, MaxStreams: 1, SessionID: "syt-k7m2"},
		"cert without id": {Generation: 1, MaxStreams: 1, HostCertificate: cert},
		"cert too large":  {Generation: 1, MaxStreams: 1, SessionID: "syt-k7m2p9x4qa", HostCertificate: make([]byte, MaxHostCertificate+1)},
	} {
		if _, e := EncodeAccept(a); e == nil {
			t.Fatalf("%s encoded", name)
		}
	}
	// Hand-built wires that bypass the encoder.
	valid, _ := EncodeAccept(Accept{Generation: 1, MaxStreams: 1, SessionID: "syt-k7m2p9x4qa", HostCertificate: cert})
	sidAt := 16
	tamper := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(valid)) }
	for name, b := range map[string][]byte{
		"uppercase id":   tamper(func(b []byte) []byte { copy(b[sidAt+1:], "SYT-K7M2P9X4QA"); return b }),
		"excluded char":  tamper(func(b []byte) []byte { b[sidAt+1+13] = 'u'; return b }),
		"id length 13":   tamper(func(b []byte) []byte { b[sidAt] = 13; return b }),
		"id length 15":   tamper(func(b []byte) []byte { b[sidAt] = 15; return b }),
		"cert length +1": tamper(func(b []byte) []byte { b[sidAt+1+SessionIDLength+1]++; return b }),
		"cert length -1": tamper(func(b []byte) []byte { b[sidAt+1+SessionIDLength+1]--; return b }),
		"cert without id": func() []byte {
			w := binary.BigEndian.AppendUint64(nil, 1)
			w = binary.BigEndian.AppendUint32(w, 0)
			w = binary.BigEndian.AppendUint32(w, 1)
			w = append(w, 0)
			w = binary.BigEndian.AppendUint16(w, 2)
			return append(w, 1, 2)
		}(),
		"cert over max": func() []byte {
			w := binary.BigEndian.AppendUint64(nil, 1)
			w = binary.BigEndian.AppendUint32(w, 0)
			w = binary.BigEndian.AppendUint32(w, 1)
			w = append(w, byte(SessionIDLength))
			w = append(w, "syt-k7m2p9x4qa"...)
			w = binary.BigEndian.AppendUint16(w, MaxHostCertificate+1)
			return append(w, make([]byte, MaxHostCertificate+1)...)
		}(),
	} {
		if a, e := ParseAccept(b); e == nil {
			t.Fatalf("%s accepted: %+v", name, a)
		}
	}
}
