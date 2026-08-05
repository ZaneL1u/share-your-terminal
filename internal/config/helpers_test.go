package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var rsaKeys sync.Map

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	if k, ok := rsaKeys.Load(bits); ok {
		return k.(*rsa.PrivateKey)
	}
	k, e := rsa.GenerateKey(rand.Reader, bits)
	if e != nil {
		t.Fatal(e)
	}
	rsaKeys.Store(bits, k)
	return k
}

func authorized(t *testing.T, public any) string {
	t.Helper()
	k, e := ssh.NewPublicKey(public)
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

func ed25519Authorized(t *testing.T) string {
	t.Helper()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return authorized(t, pub)
}

var testTime = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)

func TestHelperKeyAcceptRejectMatrix(t *testing.T) {
	ed := ed25519Authorized(t)
	rsa3072 := authorized(t, &rsaKey(t, 3072).PublicKey)
	rsa4096 := authorized(t, &rsaKey(t, 4096).PublicKey)
	for name, text := range map[string]string{"ed25519": ed, "rsa-3072": rsa3072, "rsa-4096": rsa4096, "comment": ed + " helper@laptop", "surrounding-space": "  " + ed + "\n"} {
		t.Run("accept/"+name, func(t *testing.T) {
			k, e := ParseHelperKey(text)
			if e != nil {
				t.Fatal(e)
			}
			if strings.Contains(k.Canonical, "helper@laptop") || strings.ContainsAny(k.Canonical, "\r\n") || strings.Count(k.Canonical, " ") != 1 {
				t.Fatalf("not canonical %q", k.Canonical)
			}
			parsed, _, _, _, e := ssh.ParseAuthorizedKey([]byte(text))
			if e != nil || k.Fingerprint != ssh.FingerprintSHA256(parsed) {
				t.Fatal("fingerprint differs from OpenSSH")
			}
		})
	}
	ecdsaKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(edPub)
	signer, _ := ssh.NewSignerFromKey(edPriv)
	cert := &ssh.Certificate{Key: sshPub, CertType: ssh.UserCert, ValidPrincipals: []string{"x"}, ValidBefore: ssh.CertTimeInfinity}
	if e = cert.SignCert(rand.Reader, signer); e != nil {
		t.Fatal(e)
	}
	certText := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(cert)), "\n")
	reject := map[string]string{
		"empty":          "",
		"garbage":        "not a key",
		"rsa-2048":       authorized(t, &rsaKey(t, 2048).PublicKey),
		"rsa-1024":       authorized(t, &rsaKey(t, 1024).PublicKey),
		"ecdsa-p256":     authorized(t, &ecdsaKey.PublicKey),
		"certificate":    certText,
		"options":        `from="10.0.0.1" ` + ed,
		"command-option": `command="/bin/true" ` + ed,
		"two-keys":       ed + "\n" + rsa3072,
		"carriage":       ed + "\r" + "x",
		"nul":            ed + "\x00",
		"bad-base64":     "ssh-ed25519 AAAA!!!!",
		"type-mismatch":  "ssh-rsa " + strings.Fields(ed)[1],
		"oversize":       "ssh-ed25519 " + strings.Repeat("A", maxPublicKeyText),
	}
	for name, text := range reject {
		t.Run("reject/"+name, func(t *testing.T) {
			if _, e := ParseHelperKey(text); e == nil {
				t.Fatal("accepted")
			}
			d := Defaults()
			d.Helpers = []Helper{{Name: "x", PublicKey: text, Enabled: true, AddedAt: testTime}}
			if d.Validate() == nil {
				t.Fatal("document accepted")
			}
		})
	}
}

func TestHelperStoredKeyMustBeCanonical(t *testing.T) {
	ed := ed25519Authorized(t)
	d := Defaults()
	d.Helpers = []Helper{{Name: "a", PublicKey: ed, Enabled: true, AddedAt: testTime}}
	if e := d.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{ed + " comment", " " + ed, ed + "\n"} {
		d.Helpers[0].PublicKey = v
		if d.Validate() == nil {
			t.Fatalf("non-canonical %q accepted", v)
		}
	}
}

func TestHelperDuplicateRejected(t *testing.T) {
	ed := ed25519Authorized(t)
	other := ed25519Authorized(t)
	d := Defaults()
	d.Helpers = []Helper{{Name: "a", PublicKey: ed, Enabled: true, AddedAt: testTime}, {Name: "b", PublicKey: other, AddedAt: testTime}}
	if e := d.Validate(); e != nil {
		t.Fatal(e)
	}
	// Same key under another name or enabled state is still a duplicate.
	d.Helpers[1] = Helper{Name: "b", PublicKey: ed, Enabled: false, AddedAt: testTime.Add(time.Hour)}
	if d.Validate() == nil {
		t.Fatal("duplicate key accepted")
	}
	doc := fmt.Sprintf("schema_version=1\n[[helpers]]\nname='a'\npublic_key='%s'\nenabled=true\nadded_at=2026-11-05T10:00:00Z\n[[helpers]]\nname='b'\npublic_key='%s'\nenabled=true\nadded_at=2026-11-05T10:00:00Z\n", ed, ed)
	if _, e := Load([]byte(doc), Overrides{}); e == nil {
		t.Fatal("duplicate key loaded")
	}
	// Duplicate names are allowed; only keys are identities.
	d.Helpers[1] = Helper{Name: "a", PublicKey: other, AddedAt: testTime}
	if e := d.Validate(); e != nil {
		t.Fatal(e)
	}
	d.Helpers = nil
	for i := 0; i <= MaxHelpers; i++ {
		d.Helpers = append(d.Helpers, Helper{Name: "h", PublicKey: ed25519Authorized(t), AddedAt: testTime})
	}
	if d.Validate() == nil {
		t.Fatal("unbounded helpers accepted")
	}
}

func TestHelperFingerprintStable(t *testing.T) {
	ed := ed25519Authorized(t)
	h := Helper{Name: "a", PublicKey: ed, AddedAt: testTime}
	a, _ := ParseHelperKey(ed + " one")
	b, _ := ParseHelperKey(ed + " two")
	if h.Fingerprint() == "" || h.Fingerprint() != a.Fingerprint || a.Fingerprint != b.Fingerprint || !fingerprint(h.Fingerprint()) {
		t.Fatal("unstable fingerprint")
	}
	if (Helper{PublicKey: "invalid"}).Fingerprint() != "" {
		t.Fatal("invalid key fingerprint")
	}
}

func TestHelperNameAndTime(t *testing.T) {
	ed := ed25519Authorized(t)
	for _, name := range []string{"", " lead", "trail ", "esc\x1b[31m", "bell\a", "tab\tname", "rtl‮evil", "zw​j", "c1\u0085", strings.Repeat("a", MaxHelperNameBytes+1)} {
		d := Defaults()
		d.Helpers = []Helper{{Name: name, PublicKey: ed, AddedAt: testTime}}
		if d.Validate() == nil {
			t.Fatalf("name %q accepted", name)
		}
	}
	for _, name := range []string{"张三 laptop", strings.Repeat("a", MaxHelperNameBytes)} {
		d := Defaults()
		d.Helpers = []Helper{{Name: name, PublicKey: ed, AddedAt: testTime}}
		if e := d.Validate(); e != nil {
			t.Fatalf("name %q rejected", name)
		}
	}
	for _, at := range []time.Time{{}, testTime.Add(time.Millisecond), testTime.In(time.FixedZone("x", 3600)), time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC)} {
		d := Defaults()
		d.Helpers = []Helper{{Name: "a", PublicKey: ed, AddedAt: at}}
		if d.Validate() == nil {
			t.Fatalf("time %v accepted", at)
		}
	}
	base := "schema_version=1\n[[helpers]]\nname='a'\npublic_key='" + ed + "'\nenabled=true\nadded_at="
	s, e := Load([]byte(base+"2026-11-05T18:00:00+08:00\n"), Overrides{})
	if e != nil || !s.Values().Helpers[0].AddedAt.Equal(testTime) || s.Values().Helpers[0].AddedAt.Location() != time.UTC {
		t.Fatal("offset datetime not normalized", e)
	}
	// An RFC 3339 string carries its zone and decodes like a TOML datetime.
	if s, e = Load([]byte(base+"'2026-11-05T11:00:00+01:00'\n"), Overrides{}); e != nil || !s.Values().Helpers[0].AddedAt.Equal(testTime) {
		t.Fatal("zoned string time", e)
	}
	for _, v := range []string{"2026-11-05T10:00:00", "2026-11-05", "'2026-11-05'", "'yesterday'", "2026-11-05T10:00:00.5Z", "0001-01-01T00:00:00Z"} {
		if _, e := Load([]byte(base+v+"\n"), Overrides{}); e == nil {
			t.Fatalf("zoneless, fractional or invalid time %s accepted", v)
		}
	}
	if _, e := Load([]byte(base+"2026-11-05T10:00:00Z\nsecret='x'\n"), Overrides{}); e == nil {
		t.Fatal("unknown helper field accepted")
	}
}

func TestKeyChangesBounded(t *testing.T) {
	fp := func(i int) string {
		b := make([]byte, 32)
		b[0] = byte(i)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(b)
	}
	var changes []KeyChange
	actions := []string{KeyChangeAdd, KeyChangeDisable, KeyChangeEnable, KeyChangeDelete}
	for i := 0; i < MaxKeyChanges+10; i++ {
		prev := append([]KeyChange{}, changes...)
		next := AppendKeyChange(changes, KeyChange{Time: testTime.Add(time.Duration(i)*time.Second + time.Millisecond).In(time.FixedZone("x", 7200)), Action: actions[i%4], Fingerprint: fp(i)})
		if len(changes) != len(prev) || (len(prev) > 0 && changes[0] != prev[0]) {
			t.Fatal("input aliased")
		}
		changes = next
		d := Defaults()
		d.KeyChanges = changes
		if e := d.Validate(); e != nil {
			t.Fatal(i, e)
		}
	}
	if len(changes) != MaxKeyChanges || changes[0].Fingerprint != fp(10) || changes[MaxKeyChanges-1].Fingerprint != fp(MaxKeyChanges+9) {
		t.Fatal("oldest not dropped")
	}
	if changes[0].Time.Location() != time.UTC || changes[0].Time.Nanosecond() != 0 {
		t.Fatal("time not normalized")
	}
	d := Defaults()
	d.KeyChanges = append(append([]KeyChange{}, changes...), changes[0])
	if d.Validate() == nil {
		t.Fatal("51 records accepted")
	}
	if raw, e := Encode(d); e == nil || raw != nil {
		t.Fatal("51 records encoded")
	}
	d.KeyChanges = changes
	raw, e := Encode(d)
	if e != nil || !strings.Contains(string(raw), "[[admin.key_changes]]") {
		t.Fatal("records not under admin", e)
	}
	over := string(raw) + "\n[[admin.key_changes]]\ntime=2026-11-05T10:00:00Z\naction='add'\nfingerprint='" + fp(1) + "'\n"
	if _, e = Load([]byte(over), Overrides{}); e == nil {
		t.Fatal("51 records loaded")
	}
	for _, c := range []KeyChange{
		{Time: testTime, Action: "rename", Fingerprint: fp(1)},
		{Time: testTime, Action: "", Fingerprint: fp(1)},
		{Time: testTime, Action: KeyChangeAdd, Fingerprint: "SHA256:short"},
		{Time: testTime, Action: KeyChangeAdd, Fingerprint: "MD5:" + strings.Repeat("a", 43)},
		{Time: testTime, Action: KeyChangeAdd, Fingerprint: strings.Fields(ed25519Authorized(t))[1]},
		{Action: KeyChangeAdd, Fingerprint: fp(1)},
	} {
		d := Defaults()
		d.KeyChanges = []KeyChange{c}
		if d.Validate() == nil {
			t.Fatalf("record %+v accepted", c)
		}
	}
	// Records hold time, action and fingerprint only.
	for _, extra := range []string{"address='192.0.2.1'", "session='syt-abc'", "name='x'", "public_key='x'"} {
		doc := "schema_version=1\n[[admin.key_changes]]\ntime=2026-11-05T10:00:00Z\naction='add'\nfingerprint='" + fp(1) + "'\n" + extra + "\n"
		if _, e := Load([]byte(doc), Overrides{}); e == nil {
			t.Fatalf("record field %s accepted", extra)
		}
	}
}

func TestP09Defaults(t *testing.T) {
	for _, d := range []Document{Defaults(), func() Document { s, _ := Load([]byte("schema_version=1\n"), Overrides{}); return s.Values() }()} {
		if d.Registration.RequireInvitation || d.Target.ShowHelpers || d.Admin.TOTPSecret != "" || len(d.Helpers) != 0 || len(d.KeyChanges) != 0 || d.Infrastructure.HostCAPrivateKey != "" {
			t.Fatal("unexpected default")
		}
		if e := d.Validate(); e != nil {
			t.Fatal(e)
		}
	}
	s, e := Load([]byte("schema_version=1\n[registration]\nrequire_invitation=true\n[target]\nshow_helpers=true\n"), Overrides{})
	if e != nil || !s.Values().Registration.RequireInvitation || !s.Values().Target.ShowHelpers || s.Source("registration.require_invitation") != "file" {
		t.Fatal("switches", e)
	}
	for _, doc := range []string{"schema_version=1\n[registration]\nrequire_invitation='yes'\n", "schema_version=1\n[target]\nshow_helpers=1\n", "schema_version=1\n[target]\nshow_commands=true\n", "schema_version=1\n[infrastructure]\nhelper_private_key='x'\n"} {
		if _, e := Load([]byte(doc), Overrides{}); e == nil {
			t.Fatalf("accepted %q", doc)
		}
	}
	for _, o := range []Overrides{{CLI: map[string]string{"show-helpers": "true"}}, {CLI: map[string]string{"host-ca-private-key": "x"}}, {Switches: map[string]bool{"require-invitation": true}}} {
		if _, e := Load(nil, o); e == nil {
			t.Fatal("override accepted for new field")
		}
	}
}

func TestTOTPSecret(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	valid := enc.EncodeToString(make([]byte, 20))
	for _, s := range []string{"", valid, enc.EncodeToString(make([]byte, 64))} {
		d := Defaults()
		d.Admin.TOTPSecret = s
		if e := d.Validate(); e != nil {
			t.Fatalf("%q rejected", s)
		}
	}
	for _, s := range []string{strings.ToLower(valid), base32.StdEncoding.EncodeToString(make([]byte, 21)), enc.EncodeToString(make([]byte, 10)), enc.EncodeToString(make([]byte, 65)), valid[:31] + "1", valid + "\n", "synthetic-totp-secret"} {
		d := Defaults()
		d.Admin.TOTPSecret = s
		if d.Validate() == nil {
			t.Fatalf("%q accepted", s)
		}
		raw := []byte("schema_version=1\n[admin]\ntotp_secret='" + strings.TrimSuffix(s, "\n") + "'\n")
		if _, e := Load(raw, Overrides{}); e != nil && strings.Contains(e.Error(), "synthetic-totp-secret") {
			t.Fatal("secret in diagnostic")
		}
	}
}

func TestHostCAKey(t *testing.T) {
	key, e := NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	other, _ := NewHostCAPrivateKey(rand.Reader)
	if key == other {
		t.Fatal("not random")
	}
	d := Defaults()
	d.Infrastructure.HostCAPrivateKey = key
	if e = d.Validate(); e != nil {
		t.Fatal(e)
	}
	k, e := d.Infrastructure.HostCA()
	if e != nil || base64.StdEncoding.EncodeToString(k) != key {
		t.Fatal("decode", e)
	}
	clear(k)
	if again, _ := d.Infrastructure.HostCA(); base64.StdEncoding.EncodeToString(again) != key {
		t.Fatal("returned key aliases configuration")
	}
	// Encoding variants use a fixed synthetic key whose canonical base64 holds
	// both '+' and '/', so the URL-alphabet form always differs from it. A
	// random key without either character would make that case vacuous.
	raw := []byte(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize)))
	fixed := base64.StdEncoding.EncodeToString(raw)
	if !strings.Contains(fixed, "+") || !strings.Contains(fixed, "/") || base64.URLEncoding.EncodeToString(raw) == fixed {
		t.Fatal("fixed key does not exercise the URL alphabet")
	}
	valid := Defaults()
	valid.Infrastructure.HostCAPrivateKey = fixed
	if valid.Validate() != nil {
		t.Fatal("fixed key rejected")
	}
	mismatch := append([]byte{}, raw...)
	mismatch[40] ^= 1
	for name, v := range map[string]string{
		"seed-only":       base64.StdEncoding.EncodeToString(raw[:32]),
		"public-mismatch": base64.StdEncoding.EncodeToString(mismatch),
		"unpadded":        base64.RawStdEncoding.EncodeToString(raw),
		"url-alphabet":    base64.URLEncoding.EncodeToString(raw),
		"spaces":          " " + fixed,
		"garbage":         "synthetic-host-ca",
	} {
		d := Defaults()
		d.Infrastructure.HostCAPrivateKey = v
		if d.Validate() == nil {
			t.Fatalf("%s accepted", name)
		}
		if _, e := d.Infrastructure.HostCA(); e == nil {
			t.Fatalf("%s decoded", name)
		}
	}
	d.Server.GatewayHostPrivateKey = key
	if d.Validate() == nil {
		t.Fatal("host CA shared with gateway key")
	}
	d.Server.GatewayHostPrivateKey = ""
	d.Server.RoutingTicketSigningKey = key
	if d.Validate() == nil {
		t.Fatal("host CA shared with routing key")
	}
	if _, e := (Infrastructure{}).HostCA(); e == nil {
		t.Fatal("absent CA decoded")
	}
	if _, e := NewHostCAPrivateKey(strings.NewReader("short")); e == nil {
		t.Fatal("short entropy accepted")
	}
}

func TestP09RoundTripAndImmutability(t *testing.T) {
	ed := ed25519Authorized(t)
	rsa3072 := authorized(t, &rsaKey(t, 3072).PublicKey)
	key, _ := NewHostCAPrivateKey(rand.Reader)
	d := Defaults()
	d.Helpers = []Helper{{Name: "a", PublicKey: ed, Enabled: true, AddedAt: testTime}, {Name: "b", PublicKey: rsa3072, AddedAt: testTime.Add(time.Second)}}
	d.KeyChanges = AppendKeyChange(nil, KeyChange{Time: testTime, Action: KeyChangeAdd, Fingerprint: d.Helpers[0].Fingerprint()})
	d.Registration.RequireInvitation = true
	d.Target.ShowHelpers = true
	d.Admin.TOTPSecret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(make([]byte, 20))
	d.Infrastructure.HostCAPrivateKey = key
	raw, e := Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	s, e := Load(raw, Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	got := s.Values()
	if len(got.Helpers) != 2 || got.Helpers[1] != d.Helpers[1] || len(got.KeyChanges) != 1 || got.KeyChanges[0] != d.KeyChanges[0] || got.Registration != d.Registration || got.Target != d.Target || got.Admin != d.Admin || got.Infrastructure != d.Infrastructure {
		t.Fatal("round trip lost fields")
	}
	again, e := Encode(got)
	if e != nil || string(again) != string(raw) {
		t.Fatal("encoding not stable")
	}
	got.Helpers[0].Enabled = false
	got.KeyChanges[0].Action = KeyChangeDelete
	if !s.Values().Helpers[0].Enabled || s.Values().KeyChanges[0].Action != KeyChangeAdd || !s.DiskValues().Helpers[0].Enabled {
		t.Fatal("snapshot mutated through Values")
	}
	effective, restart := RuntimeView(Defaults(), s.Values())
	if len(effective.Helpers) != 2 || !effective.Registration.RequireInvitation || !effective.Target.ShowHelpers || len(effective.KeyChanges) != 1 || effective.Infrastructure.HostCAPrivateKey != "" {
		t.Fatal("hot helper fields")
	}
	if len(restart) != 1 || restart[0] != "infrastructure" {
		t.Fatal("infrastructure must require restart", restart)
	}
}

// TestP09LegacyLaunchRegistration: the retired pre-P09 launch.registration
// marker still loads, is never required, never maps to the invitation switch
// and is dropped from every snapshot and rewrite.
func TestP09LegacyLaunchRegistration(t *testing.T) {
	for _, doc := range []string{"schema_version=1\n[launch]\nregistration='invite'\n", "schema_version=1\n[launch]\nregistration=''\n", "schema_version=1\n"} {
		s, e := Load([]byte(doc), Overrides{})
		if e != nil {
			t.Fatalf("%q rejected: %v", doc, e)
		}
		for _, d := range []Document{s.Values(), s.DiskValues()} {
			if d.Launch.Registration != "" || d.Registration.RequireInvitation {
				t.Fatalf("%q kept legacy marker or mapped it: %+v", doc, d.Launch)
			}
		}
		b, e := Encode(s.DiskValues())
		if e != nil {
			t.Fatal("encode", e)
		}
		launch := strings.SplitN(string(b), "[launch]", 2)
		if len(launch) != 2 || strings.Contains(strings.SplitN(launch[1], "\n[", 2)[0], "registration") {
			t.Fatalf("legacy marker rewritten:\n%s", b)
		}
	}
	s, e := Load([]byte("schema_version=1\n[launch]\nregistration='invite'\n[registration]\nrequire_invitation=true\n"), Overrides{})
	if e != nil || !s.Values().Registration.RequireInvitation {
		t.Fatal("switch must stay independent of the legacy marker", e)
	}
	for _, bad := range []string{"open", "required", "INVITE", " invite"} {
		if _, e := Load([]byte("schema_version=1\n[launch]\nregistration='"+bad+"'\n"), Overrides{}); e == nil {
			t.Fatalf("legacy marker %q accepted", bad)
		}
	}
	d := Defaults()
	if d.Launch.Registration != "" || d.Validate() != nil {
		t.Fatal("defaults must not force the legacy marker")
	}
}
