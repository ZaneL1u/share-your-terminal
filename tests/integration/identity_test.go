package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/coder/websocket"
)

func TestP02InvitationEpoch(t *testing.T) {
	f := newFixture(t)
	i, _ := target(t)
	invite := f.invite()
	c, ch := f.connect(protocol.Register)
	proof, e := i.RegisterProof(ch, invite)
	if e != nil {
		t.Fatal(e)
	}
	sendFrame(t, c, protocol.AUTH, protocol.EncodeRegister(proof))
	frame, e := readFrame(c)
	if e != nil || frame.Type != protocol.ACCEPT {
		t.Fatal("registration failed", e)
	}
	accepted, e := protocol.ParseAccept(frame.Payload)
	if e != nil {
		t.Fatal(e)
	}
	// Deliberately discard first ACCEPT at target; same signed tuple may re-fetch.
	c.CloseNow()
	waitOffline(t, f.service.Authority())
	c2, ch2 := f.connect(protocol.Register)
	proof, _ = i.RegisterProof(ch2, invite)
	sendFrame(t, c2, protocol.AUTH, protocol.EncodeRegister(proof))
	frame, e = readFrame(c2)
	if e != nil {
		t.Fatal("lost ACK retry failed", e)
	}
	retry, _ := protocol.ParseAccept(frame.Payload)
	if string(retry.Ticket) != string(accepted.Ticket) || retry.Generation <= accepted.Generation {
		t.Fatal("retry allocated different authorization")
	}
	issued, routes, _, _ := f.service.Authority().Counts()
	if issued != 0 || routes != 1 {
		t.Fatal("non-atomic invitation", issued, routes)
	}
	c2.CloseNow()
	waitOffline(t, f.service.Authority())
	other, _ := target(t)
	c3, ch3 := f.connect(protocol.Register)
	wrong, _ := other.RegisterProof(ch3, invite)
	sendFrame(t, c3, protocol.AUTH, protocol.EncodeRegister(wrong))
	if _, e = readFrame(c3); e == nil {
		t.Fatal("consumed invite accepted another tuple")
	}
	c3.CloseNow()
	f.restart()
	if ch.Epoch == func() [32]byte { c, ch := f.connect(protocol.Register); c.CloseNow(); return ch.Epoch }() {
		t.Fatal("epoch retained")
	}
	if conn, e := i.Dial(context.Background(), f.server.URL, invite, f.server.Client()); e != session.ErrRegistrationIncomplete {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("lost first ACCEPT was not registration-incomplete", e)
	}
	fresh := f.invite()
	conn, e := i.Dial(context.Background(), f.server.URL, fresh, f.server.Client())
	if e != nil {
		t.Fatal("new invite same live consent", e)
	}
	conn.Close()
}
func TestP02RecoveryPossession(t *testing.T) {
	f := newFixture(t)
	i, s := target(t)
	invite := f.invite()
	c, ch := f.connect(protocol.Register)
	proof, _ := i.RegisterProof(ch, invite)
	sendFrame(t, c, protocol.AUTH, protocol.EncodeRegister(proof))
	frame, e := readFrame(c)
	if e != nil {
		t.Fatal(e)
	}
	accepted, _ := protocol.ParseAccept(frame.Payload)
	if i.Accept(ch, accepted) != nil {
		t.Fatal("target accept")
	}
	c.CloseNow()
	waitOffline(t, f.service.Authority())
	oldDeployment := ch.DeploymentID
	f.restart()
	c, ch = f.connect(protocol.Recover)
	if ch.DeploymentID != oldDeployment {
		t.Fatal("persisted identity changed")
	}
	_, attacker, _ := ed25519.GenerateKey(rand.Reader)
	var forged [64]byte
	copy(forged[:], ed25519.Sign(attacker, protocol.RecoverTranscript(ch, accepted.Ticket)))
	raw, _ := protocol.EncodeRecover(accepted.Ticket, forged)
	sendFrame(t, c, protocol.AUTH, raw)
	if _, e = readFrame(c); e == nil {
		t.Fatal("copied ticket authenticated")
	}
	c.CloseNow()
	c, ch = f.connect(protocol.Recover)
	raw, _ = i.RecoveryProof(ch)
	sendFrame(t, c, protocol.AUTH, raw)
	frame, e = readFrame(c)
	if e != nil || frame.Type != protocol.ACCEPT {
		t.Fatal("possession recovery", e)
	}
	conflict, chConflict := f.connect(protocol.Recover)
	proofConflict, _ := i.RecoveryProof(chConflict)
	sendFrame(t, conflict, protocol.AUTH, proofConflict)
	if _, e = readFrame(conflict); e == nil {
		t.Fatal("active owner displaced")
	}
	var busy websocket.CloseError
	if !errors.As(e, &busy) || busy.Code != websocket.StatusTryAgainLater || busy.Reason != "" {
		t.Fatal("authenticated owner conflict must be empty 1013")
	}
	conflict.CloseNow()
	c.CloseNow()
	waitOffline(t, f.service.Authority())
	replay, _ := f.connect(protocol.Recover)
	sendFrame(t, replay, protocol.AUTH, raw)
	if _, e = readFrame(replay); e == nil {
		t.Fatal("connection challenge replay")
	}
	replay.CloseNow()
	swapped, chSwap := f.connect(protocol.Recover)
	ticket, _ := protocol.ParseTicket(accepted.Ticket)
	// The signed ticket binds the certified host key (the per-session gateway
	// key no longer exists); any mutation of the bound tuple is refused.
	ticket.Tuple.HostPublic[0] ^= 1
	raw, _ = protocol.EncodeRecover(protocol.EncodeTicket(ticket), forged)
	sendFrame(t, swapped, protocol.AUTH, raw)
	if _, e = readFrame(swapped); e == nil {
		t.Fatal("host key mutation accepted")
	}
	swapped.CloseNow()
	_ = chSwap
	conn, e := i.Dial(context.Background(), f.server.URL, [32]byte{}, f.server.Client())
	if e != nil {
		t.Fatal(e)
	}
	s.Stop()
	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("stop did not join")
	}
	if _, e = i.Dial(context.Background(), f.server.URL, invite, f.server.Client()); e == nil {
		t.Fatal("stopped late admission")
	}
}
func TestP02UpgradeAndBounds(t *testing.T) {
	f := newFixture(t)
	for _, request := range []struct{ path, origin, protocol string }{{"/v1/target?secret=x", "", protocol.Subprotocol}, {"/v1/target", "https://browser.example", protocol.Subprotocol}, {"/v1/target", "", "wrong"}} {
		header := http.Header{}
		if request.origin != "" {
			header.Set("Origin", request.origin)
		}
		c, resp, e := websocket.Dial(context.Background(), "wss"+f.server.URL[5:]+request.path, &websocket.DialOptions{HTTPClient: f.server.Client(), HTTPHeader: header, Subprotocols: []string{request.protocol}})
		if c != nil {
			c.CloseNow()
		}
		if e == nil {
			t.Fatal("invalid upgrade accepted")
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	for _, kind := range []byte{protocol.HELLO, protocol.PING, protocol.ACCEPT} {
		c, _ := f.connect(protocol.Register)
		sendFrame(t, c, kind, nil)
		if _, e := readFrame(c); e == nil {
			t.Fatal("invalid auth sequence")
		}
		c.CloseNow()
	}
	c, _ := f.connect(protocol.Register)
	if e := c.Write(context.Background(), websocket.MessageText, []byte("secret")); e != nil {
		t.Fatal(e)
	}
	if _, e := readFrame(c); e == nil {
		t.Fatal("text accepted")
	}
	c.CloseNow()
	response, e := f.server.Client().Get(f.server.URL + "/health")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(b) != "ok\n" {
		t.Fatal("health disclosed state")
	}
	issued, routes, _, _ := f.service.Authority().Counts()
	if issued != 0 || routes != 0 {
		t.Fatal("unauthenticated state leaked")
	}
}
func TestP02LocalIssuer(t *testing.T) {
	f := newFixture(t)
	endpoint := issuerEndpoint(t, f.dir)
	issuer, e := relay.StartIssuer(context.Background(), endpoint, f.service.Authority())
	if e != nil {
		t.Fatal(e)
	}
	defer issuer.Close()
	if duplicate, e := relay.StartIssuer(context.Background(), endpoint, f.service.Authority()); e == nil {
		duplicate.Close()
		t.Fatal("duplicate issuer replaced")
	}
	token, e := relay.RequestInvitation(context.Background(), endpoint)
	if e != nil {
		t.Fatal(e)
	}
	text := relay.InvitationText(token)
	parsed, e := relay.ParseInvitation(text)
	if e != nil || parsed != token {
		t.Fatal("invitation encoding")
	}
	path := filepath.Join(f.dir, "invitation")
	if e = controller.WritePrivate(path, text); e != nil {
		t.Fatal(e)
	}
	read, e := controller.ReadPrivate(path, 128)
	if e != nil || string(read) != string(text) {
		t.Fatal("protected invitation delivery")
	}
	if strings.Contains(endpoint, base64.RawURLEncoding.EncodeToString(token[:])) {
		t.Fatal("secret endpoint")
	}
	issuer.Close()
	if _, e = relay.RequestInvitation(context.Background(), endpoint); e == nil {
		t.Fatal("closed issuer served")
	}
	files, e := os.ReadDir(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range files {
		if strings.Contains(file.Name(), base64.RawURLEncoding.EncodeToString(token[:])) {
			t.Fatal("secret filename")
		}
	}
}
