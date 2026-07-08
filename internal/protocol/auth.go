// Package protocol implements the bounded, fixed relay v1 authentication wire contract.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// ErrProtocol never includes attacker-controlled bytes.
var ErrProtocol = errors.New("invalid relay protocol")

// ErrTooLarge maps bounded message violations to websocket close 1009.
var ErrTooLarge = errors.New("relay message too large")

// Wire constants identify the fixed v1 framing and authentication messages.
const (
	Version         = 1
	MaxMessage      = 65552
	MaxControl      = 16384
	TicketSize      = 240
	HELLO      byte = 1
	AUTH       byte = 2
	ACCEPT     byte = 3
	OPEN       byte = 4
	OPENOK     byte = 5
	DATA       byte = 6
	WINDOW     byte = 7
	FIN        byte = 8
	RESET      byte = 9
	PING       byte = 10
	PONG       byte = 11
	CHALLENGE  byte = 12
	METADATA   byte = 13
	STATUS     byte = 14
	// HELPERKEYS is the relay-to-target helper key list (see HelperKeys).
	HELPERKEYS  byte = 15
	Register    byte = 1
	Recover     byte = 2
	Subprotocol      = "syt.relay.v1"
)

// Frame owns a bounded payload. Decode copies after checking all lengths.
type Frame struct {
	Type    byte
	Stream  uint64
	Payload []byte
}

// largePayload reports frame types allowed beyond MaxControl: DATA, and the
// single bounded HELPERKEYS list, which fits every valid configuration in one frame.
func largePayload(kind byte) bool { return kind == DATA || kind == HELPERKEYS }

func validFrame(f Frame) bool {
	if f.Type < HELLO || f.Type > HELPERKEYS || len(f.Payload) > 65536 {
		return false
	}
	stream := f.Type >= OPEN && f.Type <= RESET
	return (stream == (f.Stream != 0)) && (largePayload(f.Type) || len(f.Payload) <= MaxControl)
}

// Encode marshals exactly one frame, without compression.
func Encode(f Frame) ([]byte, error) {
	if !validFrame(f) {
		return nil, ErrProtocol
	}
	b := make([]byte, 16+len(f.Payload))
	b[0] = Version
	b[1] = f.Type
	binary.BigEndian.PutUint64(b[4:12], f.Stream)
	binary.BigEndian.PutUint32(b[12:16], uint32(len(f.Payload)))
	copy(b[16:], f.Payload)
	return b, nil
}

// Decode rejects reserved flags, unknown types and inconsistent lengths.
func Decode(b []byte) (Frame, error) { return decode(b, true) }
func decode(b []byte, copyPayload bool) (Frame, error) {
	if len(b) > MaxMessage {
		return Frame{}, ErrTooLarge
	}
	if len(b) >= 16 && !largePayload(b[1]) && len(b)-16 > MaxControl {
		return Frame{}, ErrTooLarge
	}
	if len(b) < 16 || b[0] != Version || b[2] != 0 || b[3] != 0 || uint64(binary.BigEndian.Uint32(b[12:16])) != uint64(len(b)-16) {
		return Frame{}, ErrProtocol
	}
	f := Frame{Type: b[1], Stream: binary.BigEndian.Uint64(b[4:12]), Payload: b[16:]}
	if !validFrame(f) || !StreamPayloadValid(f) {
		return Frame{}, ErrProtocol
	}
	if copyPayload {
		f.Payload = append([]byte(nil), f.Payload...)
	}
	return f, nil
}

// Hello encodes the only supported version range and selected action.
func Hello(action byte) ([]byte, error) {
	if action != Register && action != Recover {
		return nil, ErrProtocol
	}
	return []byte{0, 1, 0, 1, action}, nil
}

// ParseHello refuses version negotiation outside v1.
func ParseHello(b []byte) (byte, error) {
	if len(b) != 5 || b[0] != 0 || b[1] != 1 || b[2] != 0 || b[3] != 1 || (b[4] != Register && b[4] != Recover) {
		return 0, ErrProtocol
	}
	return b[4], nil
}

// Challenge is connection-local and consumed on every AUTH attempt.
type Challenge struct {
	Epoch, Nonce, ConnectionNonce [32]byte
	DeploymentID                  [16]byte
}

// EncodeChallenge preserves the contract's fixed order.
func EncodeChallenge(c Challenge) []byte {
	b := make([]byte, 112)
	copy(b, c.Epoch[:])
	copy(b[32:], c.Nonce[:])
	copy(b[64:], c.ConnectionNonce[:])
	copy(b[96:], c.DeploymentID[:])
	return b
}

// ParseChallenge accepts only a complete fixed challenge.
func ParseChallenge(b []byte) (c Challenge, err error) {
	if len(b) != 112 {
		return c, ErrProtocol
	}
	copy(c.Epoch[:], b)
	copy(c.Nonce[:], b[32:])
	copy(c.ConnectionNonce[:], b[64:])
	copy(c.DeploymentID[:], b[96:])
	return
}

// Tuple is public relay route authorization. It contains no private key and
// no per-session gateway credential: helpers authenticate to the gateway with
// their registered long-term keys, never with material derived from a session.
// HostPublic is the target's fresh per-launch Ed25519 SSH host public key; the
// platform certifies it for the session ID so helpers verify the inner host
// against the platform host CA instead of a per-session fingerprint.
type Tuple struct{ RouteID, RoutePublic, ProcessNonce, HostPublic [32]byte }

const tupleSize = 128

func tupleBytes(t Tuple) []byte {
	b := make([]byte, tupleSize)
	copy(b, t.RouteID[:])
	copy(b[32:], t.RoutePublic[:])
	copy(b[64:], t.ProcessNonce[:])
	copy(b[96:], t.HostPublic[:])
	return b
}
func parseTuple(b []byte) (t Tuple) {
	copy(t.RouteID[:], b)
	copy(t.RoutePublic[:], b[32:])
	copy(t.ProcessNonce[:], b[64:])
	copy(t.HostPublic[:], b[96:])
	return
}

// Valid rejects empty identity fields.
func (t Tuple) Valid() bool {
	return t.RouteID != [32]byte{} && t.ProcessNonce != [32]byte{} && t.RoutePublic != [32]byte{} && t.HostPublic != [32]byte{}
}

// NoInvitation is the all-zero invitation field of a registration made without
// an invitation. The wire layout is unchanged: an open-registration platform
// admits it, and an invitation-required platform refuses it with
// InvitationRequiredStatus. A real invitation is random and never all zero.
var NoInvitation [32]byte

// InvitationRequiredStatus is the private WebSocket close status a relay sends,
// only after a valid registration proof carrying NoInvitation, when its policy
// requires an invitation. It reveals only that policy, never whether any
// invitation, route or session exists.
const InvitationRequiredStatus = 4401

// RegisterAuth carries an invitation (or NoInvitation) and proof of the complete tuple.
type RegisterAuth struct {
	Invitation [32]byte
	Tuple      Tuple
	Signature  [64]byte
}

// registerSize is the fixed register AUTH payload: action, invitation, tuple, signature.
const registerSize = 1 + 32 + tupleSize + 64

// EncodeRegister creates a fixed 225-byte AUTH payload.
func EncodeRegister(a RegisterAuth) []byte {
	b := []byte{Register}
	b = append(b, a.Invitation[:]...)
	b = append(b, tupleBytes(a.Tuple)...)
	return append(b, a.Signature[:]...)
}

// ParseRegister refuses trailing or short fields.
func ParseRegister(b []byte) (a RegisterAuth, err error) {
	if len(b) != registerSize || b[0] != Register {
		return a, ErrProtocol
	}
	copy(a.Invitation[:], b[1:33])
	a.Tuple = parseTuple(b[33 : 33+tupleSize])
	copy(a.Signature[:], b[33+tupleSize:])
	if !a.Tuple.Valid() {
		return a, ErrProtocol
	}
	return
}
func transcript(domain string, fields ...[]byte) []byte {
	b := []byte{}
	for _, v := range append([][]byte{[]byte(domain)}, fields...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return b
}

// RegisterTranscript binds epoch, fresh challenges and every tuple field,
// including the host public key the platform will certify.
func RegisterTranscript(c Challenge, t Tuple) []byte {
	return transcript("syt-route-register-v3", c.Epoch[:], c.Nonce[:], c.ConnectionNonce[:], t.RouteID[:], t.RoutePublic[:], t.ProcessNonce[:], t.HostPublic[:])
}

// RecoverTranscript binds the deployment, action and ticket digest to this connection.
func RecoverTranscript(c Challenge, ticket []byte) []byte {
	h := sha256.Sum256(ticket)
	return transcript("syt-route-recover-v1", c.DeploymentID[:], []byte{Recover}, c.Epoch[:], c.Nonce[:], c.ConnectionNonce[:], h[:])
}

// EncodeRecover accepts a bounded ticket and fixed signature.
func EncodeRecover(ticket []byte, sig [64]byte) ([]byte, error) {
	if len(ticket) > 1024 {
		return nil, ErrProtocol
	}
	b := []byte{Recover}
	b = binary.BigEndian.AppendUint32(b, uint32(len(ticket)))
	b = append(b, ticket...)
	return append(b, sig[:]...), nil
}

// ParseRecover validates bounds before copying.
func ParseRecover(b []byte) (ticket []byte, sig [64]byte, err error) {
	if len(b) < 69 || b[0] != Recover {
		return nil, sig, ErrProtocol
	}
	n := binary.BigEndian.Uint32(b[1:5])
	if n > 1024 || int(n)+69 != len(b) {
		return nil, sig, ErrProtocol
	}
	ticket = append([]byte(nil), b[5:5+n]...)
	copy(sig[:], b[5+n:])
	return
}

// Ticket contains only public routing authorization plus an infrastructure
// signature. SessionID binds the relay-assigned session ID, so a target that
// recovers after a network loss or a platform restart keeps the ID its user
// already handed to a helper. The tuple's host public key is bound too, so a
// recovery re-issues the host certificate for exactly the same session ID and
// host key. The ticket is target-local and never logged.
type Ticket struct {
	DeploymentID [16]byte
	Tuple        Tuple
	SessionID    string
	SigningKeyID [16]byte
	Signature    [64]byte
}

// ticketVersion is 3: v1 tickets carried a per-session gateway public key and
// v2 tickets carried no host public key.
var ticketVersion = []byte{0, 3}

func ticketFields(t Ticket) []byte {
	b := append([]byte(nil), ticketVersion...)
	b = append(b, t.DeploymentID[:]...)
	b = append(b, tupleBytes(t.Tuple)...)
	b = append(b, t.SessionID...)
	return append(b, t.SigningKeyID[:]...)
}

// EncodeTicket preserves version/deployment/tuple/session-ID/key-ID/signature
// ordering. The session ID must be canonical; ParseTicket refuses anything else.
func EncodeTicket(t Ticket) []byte { return append(ticketFields(t), t.Signature[:]...) }

// ParseTicket rejects unknown versions, incomplete identities and
// non-canonical session IDs.
func ParseTicket(b []byte) (t Ticket, err error) {
	if len(b) != TicketSize || b[0] != ticketVersion[0] || b[1] != ticketVersion[1] {
		return t, ErrProtocol
	}
	b = b[2:]
	copy(t.DeploymentID[:], b[:16])
	b = b[16:]
	t.Tuple = parseTuple(b[:tupleSize])
	b = b[tupleSize:]
	t.SessionID = string(b[:SessionIDLength])
	b = b[SessionIDLength:]
	copy(t.SigningKeyID[:], b[:16])
	copy(t.Signature[:], b[16:])
	if !t.Tuple.Valid() || t.DeploymentID == [16]byte{} || t.SigningKeyID == [16]byte{} || !ValidSessionID(t.SessionID) {
		return Ticket{}, ErrProtocol
	}
	return
}

func ticketTranscript(t Ticket) []byte {
	return transcript("syt-route-ticket-v3", ticketVersion, t.DeploymentID[:], t.Tuple.RouteID[:], t.Tuple.RoutePublic[:], t.Tuple.ProcessNonce[:], t.Tuple.HostPublic[:], []byte(t.SessionID), t.SigningKeyID[:])
}

// SignTicket uses the standard Ed25519 signature implementation.
func SignTicket(t Ticket, key ed25519.PrivateKey) Ticket {
	copy(t.Signature[:], ed25519.Sign(key, ticketTranscript(t)))
	return t
}

// VerifyTicket authenticates the exact fixed encoding.
func VerifyTicket(t Ticket, key ed25519.PublicKey) bool {
	return ed25519.Verify(key, ticketTranscript(t), t.Signature[:])
}

// MaxHostCertificate bounds the OpenSSH host certificate slot in ACCEPT.
const MaxHostCertificate = 4096

// Accept commits a new online generation and a recovery credential. SessionID
// is the relay-assigned routable name; it is target-local display material and
// must never be logged. HostCertificate is the OpenSSH host certificate slot
// (principal = SessionID) for the tuple's host key; it is opaque here and is
// empty only when the platform has no host CA configured.
type Accept struct {
	Generation      uint64
	Ticket          []byte
	MaxStreams      uint32
	SessionID       string
	HostCertificate []byte
}

func (a Accept) valid() bool {
	if a.Generation == 0 || a.MaxStreams == 0 || a.MaxStreams > 65536 || len(a.Ticket) > 1024 || len(a.HostCertificate) > MaxHostCertificate {
		return false
	}
	if a.SessionID == "" {
		// A certificate always names its session; it cannot arrive alone.
		return len(a.HostCertificate) == 0
	}
	return ValidSessionID(a.SessionID)
}

// EncodeAccept bounds resource limits, ticket, session ID and certificate.
// Layout: generation u64, ticket length u32, ticket, max streams u32, session
// ID length u8 (0 or SessionIDLength), session ID, certificate length u16, certificate.
func EncodeAccept(a Accept) ([]byte, error) {
	if !a.valid() {
		return nil, ErrProtocol
	}
	b := binary.BigEndian.AppendUint64(nil, a.Generation)
	b = binary.BigEndian.AppendUint32(b, uint32(len(a.Ticket)))
	b = append(b, a.Ticket...)
	b = binary.BigEndian.AppendUint32(b, a.MaxStreams)
	b = append(b, byte(len(a.SessionID)))
	b = append(b, a.SessionID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(a.HostCertificate)))
	return append(b, a.HostCertificate...), nil
}

// ParseAccept rejects truncated fields, zero generations, non-canonical
// session IDs, oversized certificates and trailing bytes.
func ParseAccept(b []byte) (a Accept, err error) {
	if len(b) < 19 {
		return Accept{}, ErrProtocol
	}
	n := binary.BigEndian.Uint32(b[8:12])
	if n > 1024 || uint64(n)+19 > uint64(len(b)) {
		return Accept{}, ErrProtocol
	}
	rest := b[16+n:]
	sid := int(rest[0])
	if sid != 0 && sid != SessionIDLength || len(rest) < 1+sid+2 {
		return Accept{}, ErrProtocol
	}
	certLen := int(binary.BigEndian.Uint16(rest[1+sid:]))
	if certLen > MaxHostCertificate || 1+sid+2+certLen != len(rest) {
		return Accept{}, ErrProtocol
	}
	a.Generation = binary.BigEndian.Uint64(b)
	a.MaxStreams = binary.BigEndian.Uint32(b[12+n:])
	a.SessionID = string(rest[1 : 1+sid])
	a.Ticket = append([]byte(nil), b[12:12+n]...)
	if certLen != 0 {
		a.HostCertificate = append([]byte(nil), rest[3+sid:]...)
	}
	if !a.valid() {
		return Accept{}, ErrProtocol
	}
	return a, nil
}

// IdentityID domain-separates stable infrastructure identifiers.
func IdentityID(domain string, fields ...[]byte) (id [16]byte) {
	h := sha256.Sum256(transcript(domain, fields...))
	copy(id[:], h[:16])
	return
}
