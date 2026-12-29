package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
	"golang.org/x/crypto/ssh"
)

// TestP09AdminHelpersDTO: the helper management projection (GET /api/helpers
// and every mutation response) is a closed whitelist. It carries helper names,
// fingerprints, enabled state, added time, bounded change records and the two
// switches; never a session ID, connection command, helper public key text,
// target host key or infrastructure key.
func TestP09AdminHelpersDTO(t *testing.T) {
	f := reportsFixture(t)
	f.auth() // a live registered session: its ID, ticket and host keys are canaries
	d := config.Defaults()
	d.Revision = 7
	d.Registration.RequireInvitation = true
	d.Target.ShowHelpers = true
	ca, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d.Infrastructure.HostCAPrivateKey = ca
	caKey, _ := d.Infrastructure.HostCA()
	caPublic, _ := ssh.NewPublicKey(caKey.Public())
	secrets := append([]string{}, f.secrets...)
	secrets = append(secrets, ca, base64.StdEncoding.EncodeToString(caPublic.Marshal()), "ssh -J", "@cert-authority", "relay.example:2222")
	at := time.Date(2026, 11, 5, 8, 0, 0, 0, time.UTC)
	var fingerprints []string
	for i, name := range []string{"alice", "bob"} {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		public, _ := ssh.NewPublicKey(key.Public())
		line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(public)), "\n")
		parsed, e := config.ParseHelperKey(line + " " + name + "@laptop")
		if e != nil {
			t.Fatal(e)
		}
		d.Helpers = append(d.Helpers, config.Helper{Name: name, PublicKey: parsed.Canonical, Enabled: i == 0, AddedAt: at})
		d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: at.Add(time.Duration(i) * time.Minute), Action: config.KeyChangeAdd, Fingerprint: parsed.Fingerprint})
		fingerprints = append(fingerprints, parsed.Fingerprint)
		blob := base64.StdEncoding.EncodeToString(public.Marshal())
		secrets = append(secrets, blob, blob[20:60], line, name+"@laptop")
	}
	d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: at.Add(time.Hour), Action: config.KeyChangeDisable, Fingerprint: fingerprints[1]})
	if e = d.Validate(); e != nil {
		t.Fatal(e)
	}
	dto := platform.Helpers(d, false)
	if dto.Revision != 7 || len(dto.Helpers) != 2 || dto.Helpers[0].Fingerprint != fingerprints[0] || !dto.Helpers[0].Enabled || dto.Helpers[1].Enabled || dto.Helpers[0].AddedAt != "2026-11-05T08:00:00Z" {
		t.Fatalf("helper projection %+v", dto.Helpers)
	}
	if len(dto.KeyChanges) != 3 || dto.KeyChanges[0].Action != "disable" || dto.LastKeyChange == nil || *dto.LastKeyChange != "2026-11-05T09:00:00Z" || !dto.RequireInvitation || !dto.ShowHelpers {
		t.Fatalf("records/switches projection %+v", dto)
	}
	raw, e := json.Marshal(dto)
	if e != nil {
		t.Fatal(e)
	}
	var decoded map[string]any
	if json.Unmarshal(raw, &decoded) != nil {
		t.Fatal("JSON")
	}
	top := []string{"revision", "helpers", "key_changes", "last_key_change", "require_invitation", "show_helpers", "degraded"}
	helper := []string{"name", "fingerprint", "enabled", "added_at"}
	record := []string{"time", "action", "fingerprint"}
	exact := func(m map[string]any, keys []string) {
		t.Helper()
		if len(m) != len(keys) {
			t.Fatalf("DTO key count %v", m)
		}
		for _, k := range keys {
			if _, ok := m[k]; !ok {
				t.Fatalf("DTO key %q missing", k)
			}
		}
	}
	exact(decoded, top)
	for _, h := range decoded["helpers"].([]any) {
		exact(h.(map[string]any), helper)
	}
	for _, c := range decoded["key_changes"].([]any) {
		exact(c.(map[string]any), record)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("helper DTO leaked %q", secret)
		}
	}
	if strings.Contains(string(raw), "syt-") || strings.Contains(string(raw), "share-your-terminal-") {
		t.Fatal("helper DTO contains a session ID")
	}
	// An empty configuration projects empty arrays and a null last change.
	empty, _ := json.Marshal(platform.Helpers(config.Defaults(), true))
	if string(empty) != `{"revision":0,"helpers":[],"key_changes":[],"last_key_change":null,"require_invitation":false,"show_helpers":false,"degraded":true}` {
		t.Fatalf("empty projection %s", empty)
	}
}
