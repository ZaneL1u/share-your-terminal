package main

import (
	"errors"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/notice"
)

func TestConsentNotice(t *testing.T) {
	relay := "https://syt.assist.example.com"
	opts := func(values map[string]string) cli.Options {
		v := map[string]string{"relay": relay}
		for k, x := range values {
			v[k] = x
		}
		return cli.Options{Values: v}
	}
	// Without an operator sentence the default names the platform host.
	if got, e := consentNotice(opts(nil), "zh-CN"); e != nil || got != "本次仅授权 syt.assist.example.com 进行远程协助" {
		t.Fatalf("zh default %q %v", got, e)
	}
	if got, e := consentNotice(opts(nil), "en"); e != nil || got != "This session only authorizes syt.assist.example.com to assist remotely" {
		t.Fatalf("en default %q %v", got, e)
	}
	zh := "本次仅授权 Example Assist（assist.example.com）进行远程协助"
	o := opts(map[string]string{"notice-zh": notice.Encode(zh), "notice-en": notice.Encode("Authorize Example Assist")})
	if got, e := consentNotice(o, "zh-CN"); e != nil || got != zh {
		t.Fatalf("zh operator %q %v", got, e)
	}
	if got, e := consentNotice(o, "en"); e != nil || got != "Authorize Example Assist" {
		t.Fatalf("en operator %q %v", got, e)
	}
	// A malformed or undisplayable value refuses the launch.
	for _, v := range []string{"!!!", notice.Encode("two\nlines")} {
		if _, e := consentNotice(opts(map[string]string{"notice-zh": v}), "zh-CN"); !errors.Is(e, cli.ErrArguments) {
			t.Fatalf("bad notice %q accepted: %v", v, e)
		}
	}
	// No relay and no operator sentence leaves the line out.
	if got, e := consentNotice(cli.Options{}, "zh-CN"); e != nil || got != "" {
		t.Fatalf("no relay %q %v", got, e)
	}
}
