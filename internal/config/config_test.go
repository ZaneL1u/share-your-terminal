package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseAndPrecedence(t *testing.T) {
	s, err := Load([]byte("schema_version=1\n[launch]\nlanguage='zh-CN'\nshow_tui=false\n"), Overrides{Environment: map[string]string{"SYT_LANG": "en"}, CLI: map[string]string{"lang": "auto"}})
	if err != nil {
		t.Fatal(err)
	}
	d := s.Values()
	if d.Launch.Language != "auto" || d.Launch.ShowTUI || d.Metrics.SampleInterval.Duration() != 2*time.Second {
		t.Fatal("precedence or explicit false lost")
	}
	d.TLS.TrustedProxyCIDRs = append(d.TLS.TrustedProxyCIDRs, "unsafe")
	if len(s.Values().TLS.TrustedProxyCIDRs) != 0 {
		t.Fatal("mutable snapshot")
	}
	if s.Source("launch.language") != "cli" || s.Source("launch.show_tui") != "file" {
		t.Fatal("incorrect source")
	}
}

func TestReject(t *testing.T) {
	for _, doc := range []string{"", "schema_version=2", "schema_version=1\nsecret='synthetic-secret'", "schema_version=1\n[admin]\npassword_plaintext='synthetic-secret'", "schema_version=1\n[privacy]\ncontent_logs=true", "schema_version=1\n[session]\nmax_duration='1h'", "schema_version=1\n[metrics]\nsample_interval='1s'", "schema_version=1\n[limits]\nmax_sessions=0", "schema_version=1\n[limits]\nrelay_buffer_bytes='18446744073709551615GiB'", "schema_version=1\n[launch]\nlanguage=''", "schema_version=1\nrevision=18446744073709551616", strings.Repeat(" ", MaxDocumentBytes+1)} {
		_, err := Load([]byte(doc), Overrides{})
		if err == nil {
			t.Fatalf("accepted invalid input %.80q", doc)
		}
		if strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("secret in diagnostic")
		}
	}
	for _, o := range []Overrides{{Environment: map[string]string{"SYT_LANG": ""}}, {CLI: map[string]string{"lang": "invalid"}}, {CLI: map[string]string{"session-key": "synthetic-secret"}}} {
		if _, err := Load(nil, o); err == nil {
			t.Fatal("accepted invalid override")
		}
	}
	if _, err := Load([]byte("schema_version=1\n[launch]\nlanguage=''"), Overrides{CLI: map[string]string{"lang": "en"}}); err == nil {
		t.Fatal("override hid invalid file")
	}
}

func FuzzP01Config(f *testing.F) {
	for _, s := range []string{"schema_version=1", "schema_version=1\n[metrics]\nsample_interval='2s'", "schema_version=1\n[admin]\npassword_plaintext='synthetic'", "schema_version=1\nrevision=-1", "schema_version=1\nrevision=18446744073709551615", "[[server]]", "schema_version=1\n[limits]\nrelay_buffer_bytes='256MiB'", "schema_version=1\n[registration]\nrequire_invitation=true\n[target]\nshow_helpers=true", "schema_version=1\n[[admin.key_changes]]\ntime=2026-11-05T10:00:00Z\naction='add'\nfingerprint='SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'", "schema_version=1\n[[helpers]]\nname='a'\npublic_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\nenabled=true\nadded_at=2026-11-05T10:00:00+08:00"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Load(b, Overrides{})
		if err == nil {
			if err = s.Values().Validate(); err != nil {
				t.Fatal("published invalid snapshot")
			}
			encoded, err := Encode(s.Values())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = Load(encoded, Overrides{}); err != nil {
				t.Fatal("roundtrip", err)
			}
		}
	})
}

func TestExampleMatchesSchema(t *testing.T) {
	b, e := os.ReadFile("../../deploy/config.example.toml")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Load(b, Overrides{}); e != nil {
		t.Fatal(e)
	}
}

func TestPublicURLPorts(t *testing.T) {
	for _, authority := range []struct{ name, host string }{{"hostname", "relay.example"}, {"ipv6", "[::1]"}} {
		for _, tc := range []struct {
			name, suffix string
			valid        bool
		}{
			{"omitted", "", true}, {"minimum", ":1", true}, {"https", ":443", true}, {"maximum", ":65535", true},
			{"empty", ":", false}, {"zero", ":0", false}, {"above-maximum", ":65536", false}, {"five-digits", ":99999", false},
			{"overflow", ":184467440737095516160", false}, {"nonnumeric", ":https", false}, {"positive-sign", ":+443", false}, {"negative-sign", ":-443", false}, {"non-ascii", ":４４３", false},
		} {
			for _, source := range []string{"file", "environment", "cli"} {
				t.Run("public-url/"+authority.name+"/"+tc.name+"/"+source, func(t *testing.T) {
					value := "https://" + authority.host + tc.suffix
					data := []byte("schema_version=1\n[server]\npublic_url='https://disk.example:1'\n")
					original := "https://disk.example:1"
					o := Overrides{}
					switch source {
					case "file":
						data = []byte("schema_version=1\n[server]\npublic_url='" + value + "'\n")
						original = value
					case "environment":
						o.Environment = map[string]string{"SYT_PUBLIC_URL": value}
					case "cli":
						o.CLI = map[string]string{"public-url": value}
					}
					snapshot, err := Load(data, o)
					if tc.valid {
						if err != nil {
							t.Fatal(err)
						}
						if snapshot.Values().Server.PublicURL != value || snapshot.DiskValues().Server.PublicURL != original || snapshot.Source("server.public_url") != source {
							t.Fatal("incorrect value, source or persisted override")
						}
					} else {
						if err == nil {
							t.Fatal("invalid port accepted")
						}
						// Every invalid lower layer must remain an error even with a valid CLI.
						if source != "cli" {
							o.CLI = map[string]string{"public-url": "https://override.example:443"}
							if _, err = Load(data, o); err == nil {
								t.Fatal("CLI hid invalid lower layer")
							}
							if source == "file" {
								o.Environment = map[string]string{"SYT_PUBLIC_URL": "https://environment.example:443"}
								if _, err = Load(data, o); err == nil {
									t.Fatal("environment and CLI hid invalid file")
								}
							}
						}
					}
				})
			}
		}
	}
	t.Run("public-url/valid-precedence-memory-only", func(t *testing.T) {
		data := []byte("schema_version=1\n[server]\npublic_url='https://disk.example:1'\n")
		o := Overrides{Environment: map[string]string{"SYT_PUBLIC_URL": "https://env.example:443"}, CLI: map[string]string{"public-url": "https://[::1]:65535"}}
		s, err := Load(data, o)
		if err != nil || s.Values().Server.PublicURL != "https://[::1]:65535" || s.DiskValues().Server.PublicURL != "https://disk.example:1" || s.Source("server.public_url") != "cli" {
			t.Fatal("precedence or disk separation", err)
		}
	})
}

func TestPublicURLOriginRestrictions(t *testing.T) {
	for _, value := range []string{"http://relay.example", "https://user:password@relay.example", "https://relay.example?query", "https://relay.example#fragment", "https://relay.example/path", "https://[::1]:443/path"} {
		t.Run(value, func(t *testing.T) {
			if _, err := Load(nil, Overrides{CLI: map[string]string{"public-url": value}}); err == nil {
				t.Fatal("non-origin accepted")
			}
		})
	}
}

func TestCommandEnvironmentAliases(t *testing.T) {
	env := map[string]string{"SYT_CONFIG": "legacy.toml", "SYT_LANG": "en"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	check := func(path, language string) {
		t.Helper()
		if got, ok := ConfigPath(lookup); !ok || got != path {
			t.Fatalf("config lookup %q", got)
		}
		c, e := Command(false, nil, nil, lookup)
		if e != nil || c.Values().Launch.Language != language {
			t.Fatalf("language mismatch: %v", e)
		}
		for _, o := range []Overrides{CommandOverrides(nil, lookup), {Environment: env}} {
			s, e := Load(nil, o)
			if e != nil || s.Values().Launch.Language != language {
				t.Fatalf("overrides mismatch: %v", e)
			}
		}
	}
	check("legacy.toml", "en")
	env["SHARE_YOUR_TERMINAL_CONFIG"] = "current.toml"
	env["SHARE_YOUR_TERMINAL_LANG"] = "zh-CN"
	check("current.toml", "zh-CN")
	env["SHARE_YOUR_TERMINAL_LANG"] = ""
	if _, e := Command(false, nil, nil, lookup); e == nil {
		t.Fatal("explicit empty value fell back to legacy override")
	}
}
