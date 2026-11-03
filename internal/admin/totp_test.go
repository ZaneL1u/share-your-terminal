package admin

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcKey is the RFC 4226 Appendix D / RFC 6238 Appendix B SHA1 seed.
var rfcKey = []byte("12345678901234567890")

func TestHOTPRFC4226Vectors(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for counter, code := range want {
		if got := formatCode(hotp(rfcKey, uint64(counter), 6), 6); got != code {
			t.Fatalf("HOTP counter %d = %s want %s", counter, got, code)
		}
	}
}

func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B, SHA1 mode, eight digits.
	vectors := []struct {
		unix int64
		code string
	}{{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"}, {1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"}}
	for _, v := range vectors {
		step, ok := totpStep(time.Unix(v.unix, 0))
		if !ok {
			t.Fatal("step", v.unix)
		}
		if got := formatCode(hotp(rfcKey, step, 8), 8); got != v.code {
			t.Fatalf("TOTP %d = %s want %s", v.unix, got, v.code)
		}
		// The product's six digits are the same truncation modulo 10^6.
		six := v.code[2:]
		if matched, ok := totpMatch(rfcKey, six, time.Unix(v.unix, 0)); !ok || matched != step {
			t.Fatalf("six-digit vector %d %s step %d %v", v.unix, six, matched, ok)
		}
	}
}

func codeFor(key []byte, step uint64) string {
	return formatCode(hotp(key, step, totpDigits), totpDigits)
}

func TestTOTPWindowEdges(t *testing.T) {
	const step = 40000000
	start := time.Unix(step*totpPeriod, 0)
	for _, now := range []time.Time{start, start.Add(29 * time.Second), start.Add(29*time.Second + 999*time.Millisecond)} {
		for delta, accept := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
			s := uint64(step + delta)
			matched, ok := totpMatch(rfcKey, codeFor(rfcKey, s), now)
			if ok != accept || (ok && matched != s) {
				t.Fatalf("now %v delta %d accepted=%v matched=%d", now, delta, ok, matched)
			}
		}
	}
	// The next 30 s boundary moves the window by one step.
	if _, ok := totpMatch(rfcKey, codeFor(rfcKey, step-1), start.Add(30*time.Second)); ok {
		t.Fatal("step-1 accepted after boundary")
	}
	if _, ok := totpMatch(rfcKey, codeFor(rfcKey, step+2), start.Add(30*time.Second)); !ok {
		t.Fatal("step+1 of next window refused")
	}
	// Step zero has no predecessor; pre-epoch time has no step at all.
	if m, ok := totpMatch(rfcKey, codeFor(rfcKey, 0), time.Unix(5, 0)); !ok || m != 0 {
		t.Fatal("step zero")
	}
	if _, ok := totpMatch(rfcKey, codeFor(rfcKey, 0), time.Unix(-1, 0)); ok {
		t.Fatal("pre-epoch accepted")
	}
}

func TestTOTPCodeFormat(t *testing.T) {
	now := time.Unix(1700000000, 0)
	step, _ := totpStep(now)
	good := codeFor(rfcKey, step)
	if _, ok := totpMatch(rfcKey, good, now); !ok {
		t.Fatal("valid code refused")
	}
	for _, bad := range []string{"", good[:5], good + "0", " " + good[1:], good[:5] + "a", "１２３４５６", good[:5] + "\n", "-12345"} {
		if _, ok := totpMatch(rfcKey, bad, now); ok {
			t.Fatalf("malformed code %q accepted", bad)
		}
	}
	if _, ok := totpMatch(nil, good, now); ok {
		t.Fatal("empty key accepted")
	}
}

func TestTOTPSecretAndOTPAuthText(t *testing.T) {
	key, e := newTOTPSecret()
	if e != nil || len(key) != 20 {
		t.Fatal("160-bit secret", len(key), e)
	}
	secret := totpEncoding.EncodeToString(key)
	if len(secret) != 32 || strings.Contains(secret, "=") {
		t.Fatal("unpadded base32", secret)
	}
	decoded, ok := decodeTOTPSecret(secret)
	if !ok || string(decoded) != string(key) {
		t.Fatal("round trip")
	}
	for _, bad := range []string{"", strings.ToLower(secret), secret + "=", secret[:31] + "1", totpEncoding.EncodeToString(key[:10])} {
		if _, ok := decodeTOTPSecret(bad); ok {
			t.Fatalf("noncanonical secret %q accepted", bad)
		}
	}
	text := otpauthText(secret, "ad min")
	u, e := url.Parse(text)
	if e != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/share-your-terminal:ad min" {
		t.Fatal("otpauth label", text, e)
	}
	q := u.Query()
	if q.Get("secret") != secret || q.Get("issuer") != totpIssuer || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" || len(q) != 5 {
		t.Fatal("otpauth parameters", text)
	}
	if !strings.Contains(otpauthText(secret, ""), "share-your-terminal:admin?") {
		t.Fatal("default account label")
	}
}

func FuzzTOTPMatch(f *testing.F) {
	for _, s := range []string{"000000", "123456", "", "12345a", "9999999"} {
		f.Add(s, int64(1700000000))
	}
	f.Fuzz(func(t *testing.T, code string, unix int64) {
		step, ok := totpMatch(rfcKey, code, time.Unix(unix, 0))
		if !ok {
			return
		}
		current, _ := totpStep(time.Unix(unix, 0))
		if !totpCodeFormat(code) || codeFor(rfcKey, step) != code || step+1 < current || step > current+1 {
			t.Fatalf("accepted %q at %d as step %d", code, unix, step)
		}
	})
}
