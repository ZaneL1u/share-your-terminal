package consent

import (
	"strings"
	"testing"
	"time"
)

func TestCardMatchesTheSelectorRendering(t *testing.T) {
	for _, locale := range []string{"zh-CN", "en"} {
		card := Card{Locale: locale, Notice: "relay.example.com", Account: "de\x1bmo", Width: 100, Height: 30}
		want := richCopyFor(locale, "relay.example.com", "demo")
		if !card.Fits() {
			t.Fatalf("%s: 100x30 must use the rich card", locale)
		}
		for _, sel := range []Decision{Yes, No} {
			got := card.Frame(sel, 1234*time.Millisecond, 300*time.Millisecond)
			exp := richFrame(want, colorTrue, sel, 100, 30, 1234*time.Millisecond, 300*time.Millisecond)
			if strings.Join(got, "\n") != strings.Join(exp, "\n") {
				t.Fatalf("%s %v: card frame differs from the selector frame", locale, sel)
			}
		}
		for _, allowed := range []bool{true, false} {
			if card.Result(allowed) != richResult(want, colorTrue, allowed, 100) {
				t.Fatalf("%s: result line differs", locale)
			}
		}
		if strings.Contains(strings.Join(card.Frame(Yes, 0, time.Hour), ""), "de\x1bmo") {
			t.Fatalf("%s: account must be cleaned", locale)
		}
	}
	if (Card{Locale: "en", Width: 40, Height: 30}).Fits() || (Card{Locale: "en", Width: 100, Height: 10}).Fits() {
		t.Fatal("terminals below the rich thresholds use the plain prompt")
	}
}
