package contract

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

type reportFixture struct {
	t       *testing.T
	s       *relay.Service
	server  *httptest.Server
	clock   *clocktest.Clock
	tuple   protocol.Tuple
	key     ed25519.PrivateKey
	invite  [32]byte
	secrets []string
}

func reportsFixture(t *testing.T) *reportFixture {
	t.Helper()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	d := config.Defaults()
	clock := clocktest.New()
	service, e := relay.NewServiceWithClock(d, relay.Infrastructure{Signing: s, Gateway: g, HostCA: ca}, clock)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	t.Cleanup(func() { service.Close(); server.Close() })
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var tuple protocol.Tuple
	rand.Read(tuple.RouteID[:])
	rand.Read(tuple.ProcessNonce[:])
	copy(tuple.RoutePublic[:], pub)
	host, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(tuple.HostPublic[:], host)
	invite, e := service.Authority().Issue()
	if e != nil {
		t.Fatal(e)
	}
	f := &reportFixture{t, service, server, clock, tuple, key, invite, nil}
	// The target host key and the host CA private key never reach any admin
	// projection; only the CA public key is published, at /ssh/known_hosts.
	for _, b := range [][]byte{s, g, ca, key, tuple.RouteID[:], tuple.RoutePublic[:], tuple.ProcessNonce[:], tuple.HostPublic[:], invite[:]} {
		f.secrets = append(f.secrets, hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
	}
	// The target host key in SSH wire and fingerprint forms.
	hostKey, _ := ssh.NewPublicKey(host)
	f.secrets = append(f.secrets, base64.StdEncoding.EncodeToString(hostKey.Marshal()), ssh.FingerprintSHA256(hostKey), strings.TrimPrefix(ssh.FingerprintSHA256(hostKey), "SHA256:"))
	return f
}
func (f *reportFixture) send(c *websocket.Conn, kind byte, b []byte) {
	f.t.Helper()
	raw, e := protocol.Encode(protocol.Frame{Type: kind, Payload: b})
	if e != nil {
		f.t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = c.Write(ctx, websocket.MessageBinary, raw); e != nil {
		f.t.Fatal("write failed")
	}
}
func (f *reportFixture) read(c *websocket.Conn) (protocol.Frame, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, b, e := c.Read(ctx)
	if e != nil {
		return protocol.Frame{}, e
	}
	return protocol.Decode(b)
}
func (f *reportFixture) connect() *websocket.Conn {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "wss"+f.server.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.server.Client(), Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		f.t.Fatal(e)
	}
	f.t.Cleanup(func() { c.CloseNow() })
	return c
}
func (f *reportFixture) auth() *websocket.Conn {
	c := f.connect()
	hello, _ := protocol.Hello(protocol.Register)
	f.send(c, protocol.HELLO, hello)
	frame, e := f.read(c)
	if e != nil || frame.Type != protocol.CHALLENGE {
		f.t.Fatal("challenge missing")
	}
	challenge, e := protocol.ParseChallenge(frame.Payload)
	if e != nil {
		f.t.Fatal(e)
	}
	auth := protocol.RegisterAuth{Invitation: f.invite, Tuple: f.tuple}
	copy(auth.Signature[:], ed25519.Sign(f.key, protocol.RegisterTranscript(challenge, f.tuple)))
	f.send(c, protocol.AUTH, protocol.EncodeRegister(auth))
	frame, e = f.read(c)
	if e != nil || frame.Type != protocol.ACCEPT {
		f.t.Fatal("accept missing")
	}
	f.secrets = append(f.secrets, base64.StdEncoding.EncodeToString(frame.Payload))
	// The session ID is routing identity: only the target displays it, so it
	// and its recovery ticket are secrets for every admin projection.
	accept, e := protocol.ParseAccept(frame.Payload)
	if e != nil || !protocol.ValidSessionID(accept.SessionID) {
		f.t.Fatal("session ID missing")
	}
	sid := accept.SessionID
	f.secrets = append(f.secrets, protocol.HelperName(sid), sid, strings.ToUpper(sid), sid[len(protocol.SessionIDPrefix):], hex.EncodeToString([]byte(sid)), base64.StdEncoding.EncodeToString([]byte(sid)), base64.RawURLEncoding.EncodeToString([]byte(sid)))
	if len(accept.HostCertificate) == 0 {
		f.t.Fatal("host certificate missing")
	}
	for _, b := range [][]byte{accept.Ticket, accept.HostCertificate} {
		f.secrets = append(f.secrets, hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
	}
	// The relay pushes the enabled helper list before any other frame. The
	// default configuration enables no helper key, so the list is empty.
	frame, e = f.read(c)
	if e != nil || frame.Type != protocol.HELPERKEYS {
		f.t.Fatal("helper list missing")
	}
	if helpers, e := protocol.ParseHelperKeys(frame.Payload); e != nil || helpers.Revision == 0 || len(helpers.Keys) != 0 {
		f.t.Fatal("helper list mismatch")
	}
	return c
}
func (f *reportFixture) barrier(c *websocket.Conn) {
	f.send(c, protocol.PING, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	frame, e := f.read(c)
	if e != nil || frame.Type != protocol.PONG {
		f.t.Fatal("report processing barrier failed")
	}
}
func (f *reportFixture) metadata(c *websocket.Conn) {
	b, _ := protocol.EncodeMetadata(protocol.Metadata{OS: 1, Arch: 2, Version: "dev+synthetic-1"})
	f.send(c, protocol.METADATA, b)
}
func (f *reportFixture) status(c *websocket.Conn, seq uint64, count uint32) {
	b, e := protocol.EncodeStatus(protocol.TargetStatus{Sequence: seq, Channels: count})
	if e != nil {
		f.t.Fatal(e)
	}
	f.send(c, protocol.STATUS, b)
}
func (f *reportFixture) view() platform.AdminSessionDTO {
	f.t.Helper()
	views := platform.Sessions(f.s.Authority())
	if len(views) != 1 {
		f.t.Fatal("route missing")
	}
	return views[0]
}
func TestP02AdminDTO(t *testing.T) {
	t.Run("exact-whitelist-no-sensitive-values", func(t *testing.T) {
		f := reportsFixture(t)
		c := f.auth()
		f.metadata(c)
		f.status(c, 1, 7)
		f.barrier(c)
		v := f.view()
		if v.OS != "darwin" || v.Arch != "arm64" || v.Version != "dev+synthetic-1" || v.StatusStale || v.TargetChannels == nil || *v.TargetChannels != 7 || v.RelayStreams != 0 || v.RXBytes != 0 || v.TXBytes != 0 {
			t.Fatal("projection mismatch")
		}
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		var decoded any
		if json.Unmarshal(raw, &decoded) != nil {
			t.Fatal("JSON")
		}
		allowed := map[string]bool{}
		for _, k := range []string{"display_id", "version", "os", "arch", "state", "target_channels", "relay_streams", "status_stale", "rx_bytes", "tx_bytes"} {
			allowed[k] = true
		}
		var inspect func(any)
		inspect = func(value any) {
			switch x := value.(type) {
			case map[string]any:
				if len(x) != len(allowed) {
					t.Fatal("DTO key count")
				}
				for k, v := range x {
					if !allowed[k] {
						t.Fatal("forbidden DTO field")
					}
					inspect(v)
				}
			case []any:
				for _, v := range x {
					inspect(v)
				}
			case string:
				for _, secret := range f.secrets {
					if strings.Contains(x, secret) {
						t.Fatal("sensitive value embedded or stringified")
					}
				}
			}
		}
		inspect(decoded)
		for _, secret := range f.secrets {
			if strings.Contains(string(raw), secret) {
				t.Fatal("sensitive value leaked")
			}
		}
	})
	t.Run("sequence-staleness-and-disconnect", func(t *testing.T) {
		f := reportsFixture(t)
		c := f.auth()
		f.metadata(c)
		f.status(c, 2, 7)
		f.status(c, 1, 9)
		f.barrier(c)
		if *f.view().TargetChannels != 7 {
			t.Fatal("stale sequence applied")
		}
		f.clock.Advance(4 * time.Second)
		v := f.view()
		if !v.StatusStale || v.TargetChannels != nil {
			t.Fatal("stale value retained")
		}
		f.status(c, 3, 4)
		f.barrier(c)
		if *f.view().TargetChannels != 4 {
			t.Fatal("fresh status missing")
		}
		c.CloseNow()
		f.s.Close()
		if len(platform.Sessions(f.s.Authority())) != 0 {
			t.Fatal("closed routes retained")
		}
	})
	for _, kind := range []string{"before-auth", "before-metadata", "duplicate", "invalid-os", "invalid-arch", "version-length", "version-path", "status-cap", "rate"} {
		t.Run(kind, func(t *testing.T) {
			f := reportsFixture(t)
			var c *websocket.Conn
			if kind == "before-auth" {
				c = f.connect()
			} else {
				c = f.auth()
			}
			valid, _ := protocol.EncodeMetadata(protocol.Metadata{OS: 1, Arch: 2, Version: "dev"})
			switch kind {
			case "before-auth":
				f.send(c, protocol.METADATA, valid)
			case "before-metadata":
				f.status(c, 1, 0)
			case "duplicate":
				f.metadata(c)
				f.metadata(c)
			case "invalid-os":
				valid[0] = 99
				f.send(c, protocol.METADATA, valid)
			case "invalid-arch":
				valid[1] = 99
				f.send(c, protocol.METADATA, valid)
			case "version-length":
				valid = append(valid, make([]byte, 33)...)
				f.send(c, protocol.METADATA, valid)
			case "version-path":
				valid[len(valid)-1] = '/'
				f.send(c, protocol.METADATA, valid)
			case "status-cap":
				f.metadata(c)
				f.status(c, 1, 65536)
			case "rate":
				f.metadata(c)
				f.status(c, 1, 0)
				f.status(c, 1, 0)
				f.status(c, 1, 0)
			}
			if _, e := f.read(c); e == nil {
				t.Fatal("forbidden report accepted")
			}
		})
	}
}
