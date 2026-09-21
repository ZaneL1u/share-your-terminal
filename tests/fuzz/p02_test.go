package fuzz

import (
	"bytes"
	"encoding/binary"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"testing"
)

func FuzzP02Frame(f *testing.F) {
	for kind := protocol.HELLO; kind <= protocol.STATUS; kind++ {
		payload := []byte{}
		var stream uint64
		switch kind {
		case protocol.HELLO:
			payload, _ = protocol.Hello(protocol.Register)
		case protocol.METADATA:
			payload, _ = protocol.EncodeMetadata(protocol.Metadata{OS: 1, Arch: 2, Version: "dev"})
		case protocol.STATUS:
			payload, _ = protocol.EncodeStatus(protocol.TargetStatus{Sequence: 1, Channels: 1})
		case protocol.AUTH:
			payload = protocol.EncodeRegister(protocol.RegisterAuth{Tuple: protocol.Tuple{RouteID: [32]byte{1}, RoutePublic: [32]byte{2}, ProcessNonce: [32]byte{4}, HostPublic: [32]byte{5}}})
		case protocol.ACCEPT:
			payload, _ = protocol.EncodeAccept(protocol.Accept{Generation: 1, MaxStreams: 1})
		case protocol.CHALLENGE:
			payload = protocol.EncodeChallenge(protocol.Challenge{})
		case protocol.OPEN:
			stream = 1
			payload = binary.BigEndian.AppendUint64(nil, 1)
		case protocol.OPENOK, protocol.FIN:
			stream = 1
		case protocol.DATA:
			stream = 1
			payload = []byte("synthetic encrypted boundary")
		case protocol.WINDOW:
			stream = 1
			payload = []byte{0, 0, 0, 1}
		case protocol.RESET:
			stream = 1
			payload = []byte{0, 1}
		case protocol.PING, protocol.PONG:
			payload = make([]byte, 8)
		}
		b, _ := protocol.Encode(protocol.Frame{Type: kind, Stream: stream, Payload: payload})
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 255})
	f.Add(bytes.Repeat([]byte{0xff}, protocol.MaxMessage+1))
	f.Fuzz(func(t *testing.T, b []byte) {
		frame, e := protocol.Decode(b)
		if e != nil {
			return
		}
		if len(frame.Payload) > 65536 {
			t.Fatal("allocation bound")
		}
		encoded, e := protocol.Encode(frame)
		if e != nil || !bytes.Equal(encoded, b) {
			t.Fatal("noncanonical frame")
		}
	})
}
func FuzzP02Auth(f *testing.F) {
	tuple := protocol.Tuple{RouteID: [32]byte{1}, RoutePublic: [32]byte{2}, ProcessNonce: [32]byte{4}, HostPublic: [32]byte{5}}
	// v3 ticket: the relay-assigned session ID and the target host key are
	// bound into the signed ticket.
	const sessionID = "syt-0123456789"
	ticket := protocol.EncodeTicket(protocol.Ticket{DeploymentID: [16]byte{1}, Tuple: tuple, SessionID: sessionID, SigningKeyID: [16]byte{2}})
	if len(ticket) != protocol.TicketSize {
		f.Fatal("seed ticket size")
	}
	register := protocol.EncodeRegister(protocol.RegisterAuth{Tuple: tuple})
	recover, _ := protocol.EncodeRecover(ticket, [64]byte{})
	accept, _ := protocol.EncodeAccept(protocol.Accept{Generation: 1, Ticket: ticket, MaxStreams: 1, SessionID: sessionID})
	// The host certificate slot is opaque and bounded by MaxHostCertificate.
	certified, _ := protocol.EncodeAccept(protocol.Accept{Generation: 1, Ticket: ticket, MaxStreams: 1, SessionID: sessionID, HostCertificate: bytes.Repeat([]byte{7}, 330)})
	// Legacy v1-sized (226 bytes, version 0,1) and v2-sized (208 bytes,
	// version 0,2, no host key) tickets must stay refused.
	legacy := append([]byte{0, 1}, make([]byte, 224)...)
	legacyV2 := append([]byte{0, 2}, ticket[2:208]...)
	for _, b := range [][]byte{{}, {1}, {2, 255, 255, 255, 255}, register, recover, ticket, accept, certified, legacy, legacyV2, protocol.EncodeChallenge(protocol.Challenge{})} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = protocol.ParseMetadata(b)
		_, _ = protocol.ParseStatus(b)
		_, _ = protocol.ParseHello(b)
		_, _ = protocol.ParseChallenge(b)
		if r, e := protocol.ParseRegister(b); e == nil && !bytes.Equal(protocol.EncodeRegister(r), b) {
			t.Fatal("noncanonical register")
		}
		if parsed, e := protocol.ParseTicket(b); e == nil && (!protocol.ValidSessionID(parsed.SessionID) || !bytes.Equal(protocol.EncodeTicket(parsed), b)) {
			t.Fatal("noncanonical ticket")
		}
		ticket, _, _ := protocol.ParseRecover(b)
		if len(ticket) > 1024 {
			t.Fatal("ticket bound")
		}
		accepted, _ := protocol.ParseAccept(b)
		if len(accepted.Ticket) > 1024 || len(accepted.HostCertificate) > protocol.MaxHostCertificate {
			t.Fatal("accept bound")
		}
		if r, e := protocol.ParseRegister(b); e == nil && (r.Tuple.HostPublic == [32]byte{} || !r.Tuple.Valid()) {
			t.Fatal("register without host key")
		}
	})
}
