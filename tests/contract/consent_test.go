package contract_test

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"io"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
)

func TestP01ConsentRequired(t *testing.T) {
	t.Run("missing-and-zero", func(t *testing.T) {
		if s, err := lifecycle.Admit(context.Background(), consent.Grant{}); err == nil || s != nil {
			t.Fatal("zero grant authorized admission")
		}
	})
	for _, tc := range []struct {
		name   string
		prompt consent.Prompt
	}{
		{"no-input", nil},
		{"default-no", func(context.Context) (consent.Decision, error) { return consent.No, nil }},
		{"EOF", func(context.Context) (consent.Decision, error) { return consent.Yes, io.EOF }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := consent.Request(context.Background(), false, tc.prompt)
			if err == nil {
				t.Fatal("denial issued grant")
			}
			if s, err := lifecycle.Admit(context.Background(), g); err == nil || s != nil {
				t.Fatal("denial admitted")
			}
		})
	}
	for _, launch := range []bool{false, true} {
		name := "explicit-local-yes"
		if launch {
			name = "explicit-launch-yes"
		}
		t.Run(name, func(t *testing.T) {
			g, err := consent.Request(context.Background(), launch, func(context.Context) (consent.Decision, error) { return consent.Yes, nil })
			if err != nil {
				t.Fatal(err)
			}
			s, err := lifecycle.Admit(context.Background(), g)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			ran := make(chan struct{})
			if err := s.Go(func(context.Context) { close(ran) }); err != nil {
				t.Fatal(err)
			}
			<-ran
			g.Revoke()
			if s.Go(func(context.Context) { t.Error("revoked callback ran") }) == nil {
				t.Fatal("revoked admission")
			}
			if _, err := lifecycle.Admit(context.Background(), g); err == nil {
				t.Fatal("revoked grant reused")
			}
		})
	}
	t.Run("cancelled-and-late-decision", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		g, err := consent.Request(ctx, false, func(context.Context) (consent.Decision, error) { cancel(); return consent.Yes, nil })
		if err == nil || g.Check() == nil {
			t.Fatal("late decision survived cancellation")
		}
		if _, err := consent.Request(ctx, true, nil); err == nil {
			t.Fatal("launch yes bypassed cancellation")
		}
	})
	t.Run("serialization-refused", func(t *testing.T) {
		g, err := consent.Request(context.Background(), true, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Revoke()
		for _, value := range []any{g, &g, consent.Grant{}} {
			if _, err := json.Marshal(value); err == nil {
				t.Fatal("JSON serialized")
			}
			var b bytes.Buffer
			if err := gob.NewEncoder(&b).Encode(value); err == nil {
				t.Fatal("gob serialized")
			}
		}
		if _, err := g.MarshalText(); err == nil {
			t.Fatal("text serialized")
		}
		var zero consent.Grant
		if json.Unmarshal([]byte(`{}`), &zero) == nil || zero.UnmarshalText([]byte("yes")) == nil || zero.GobDecode([]byte("yes")) == nil || zero.Check() == nil {
			t.Fatal("restoration accepted")
		}
	})
}
