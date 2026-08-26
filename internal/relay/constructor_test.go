package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
)

func TestLegacyDirectConstructorDoesNotTrustProxyHeaders(t *testing.T) {
	d := config.Defaults()
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	i := Infrastructure{Signing: signing, Gateway: gateway}
	if s, e := NewConfiguredService(d, i); e != ErrSettings {
		if s != nil {
			s.Close()
		}
		t.Fatal("configured proxy accepted empty trust")
	}
	s, e := NewService(d, i)
	if e != nil {
		t.Fatal("legacy direct", e)
	}
	tlsServer := httptest.NewTLSServer(s)
	plainServer := httptest.NewServer(s)
	defer func() { s.Close(); tlsServer.Close(); plainServer.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, test := range []struct {
		url     string
		client  *http.Client
		headers http.Header
	}{{"wss" + tlsServer.URL[5:] + "/v1/target", tlsServer.Client(), http.Header{"X-Forwarded-Proto": []string{"https"}, "X-Forwarded-Host": []string{"relay.example"}, "X-Forwarded-For": []string{"127.0.0.1"}}}, {"ws" + plainServer.URL[4:] + "/v1/target", plainServer.Client(), nil}} {
		c, response, e := websocket.Dial(ctx, test.url, &websocket.DialOptions{HTTPClient: test.client, Subprotocols: []string{protocol.Subprotocol}, HTTPHeader: test.headers})
		if e == nil {
			c.CloseNow()
			t.Fatal("legacy direct transport bypass")
		}
		if response == nil || response.StatusCode != 403 {
			t.Fatal("closed transport rejection")
		}
		response.Body.Close()
	}
}
