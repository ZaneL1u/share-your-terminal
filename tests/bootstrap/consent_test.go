package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestP05Consent(t *testing.T) {
	if lang := os.Getenv("SYT_P05_CONSENT_ABSENT_CHILD"); lang != "" {
		if err := p05ConsentAbsentChild(lang); err != nil {
			_, _ = io.WriteString(os.Stderr, "ABSENT_TERMINAL_FIXTURE_FAILED\n")
			os.Exit(1)
		}
		_, _ = io.WriteString(os.Stdout, "ABSENT_TERMINAL_DENIED\n")
		os.Exit(3)
	}
	if os.Getenv("SYT_P05_CONSENT_LOCALE_CHILD") == "1" {
		args := []string{"host"}
		for i, v := range os.Args {
			if v == "--" {
				args = os.Args[i+1:]
				break
			}
		}
		o, e := cli.Parse(cli.Client, args)
		if e != nil {
			fmt.Print("PARSE_FAILED")
			os.Exit(1)
		}
		override := o.Values["lang"]
		if override == "" {
			override = "auto"
		}
		value, present := os.LookupEnv("LC_ALL")
		fmt.Printf("%s|%t|%s|%s|%s", consent.Locale(override), present, value, os.Getenv("LC_MESSAGES"), os.Getenv("LANG"))
		os.Exit(0)
	}
	t.Run("actual-shell-supervised-auto-locale", testShellLocale)

	for _, lang := range []string{"zh-CN", "en"} {
		t.Run(lang+"-no-tty", func(t *testing.T) {
			p05ConsentAbsent(t, lang)
		})
	}
	for _, yes := range []bool{false, true} {
		calls := 0
		g, e := consent.Request(context.Background(), yes, func(context.Context) (consent.Decision, error) { calls++; return consent.No, nil })
		if yes {
			if e != nil || calls != 0 || g.Check() != nil {
				t.Fatal("explicit Yes")
			}
			copy := g
			g.Revoke()
			if copy.Check() == nil {
				t.Fatal("revocation")
			}
		} else if e == nil || calls != 1 {
			t.Fatal("false skipped No")
		}
	}
	g, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Revoke()
	if _, e = json.Marshal(g); e == nil {
		t.Fatal("grant serialized")
	}
	for _, raw := range []string{"--yes=false", "--yes", "--yes=true"} {
		o, e := cli.ParseWithFlags(cli.Client, []string{"host", raw}, []cli.FlagSpec{{Command: cli.Host, Name: "yes", Boolean: true}})
		if e != nil || o.Switches["yes"] != (raw != "--yes=false") {
			t.Fatal("explicit yes parse", e)
		}
	}
	t.Setenv("SYT_LAUNCH_CONSENT", "skip")
	if g, e := consent.Request(context.Background(), false, nil); e == nil || g.Check() == nil {
		t.Fatal("environment authorized")
	}
}

// p05ConsentAbsentChild runs only in a new self-child. Redirection alone does
// not remove a controlling terminal, so the OS helper verifies real absence
// before invoking the product. Deadline expiry is never an absence witness.
func p05ConsentAbsentChild(lang string) error {
	if lang != "en" && lang != "zh-CN" {
		return errors.New("invalid fixture language")
	}
	if err := p05ConsentVerifyAbsent(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The selector itself reports the missing terminal so syt can suggest --yes.
	if decision, err := consent.PromptFor(lang)(ctx); decision != consent.No || !errors.Is(err, consent.ErrNoTerminal) || ctx.Err() != nil {
		return errors.New("absent terminal was not reported")
	}
	if !strings.Contains(consent.NoTerminalHint(lang), "--yes") {
		return errors.New("absent terminal hint omits --yes")
	}
	grant, err := consent.Request(ctx, false, consent.PromptFor(lang))
	if err == nil || grant.Check() == nil || ctx.Err() != nil {
		grant.Revoke()
		return errors.New("absence did not immediately refuse")
	}
	cancel()
	grant, err = consent.Request(ctx, false, consent.PromptFor(lang))
	if err == nil || grant.Check() == nil {
		grant.Revoke()
		return errors.New("cancelled request authorized")
	}
	// Read the inherited pipe only after both requests, proving that forged Yes
	// was not consumed by authorization. This pipe's writer is already closed.
	forged, err := io.ReadAll(io.LimitReader(os.Stdin, 5))
	if err != nil || string(forged) != "yes\n" {
		return errors.New("forged pipe changed")
	}
	return nil
}

func p05ConsentAbsent(t *testing.T, lang string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP05Consent$")
	cmd.WaitDelay = 2 * time.Second
	p05ConsentNoTerminal(cmd)
	cmd.Env = append(os.Environ(), "SYT_P05_CONSENT_ABSENT_CHILD="+lang)
	in, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("forged pipe setup failed")
	}
	defer in.Close()
	if _, err = io.WriteString(writer, "yes\n"); err != nil {
		writer.Close()
		t.Fatal("forged pipe write failed")
	}
	if err = writer.Close(); err != nil {
		t.Fatal("forged pipe close failed")
	}
	var stdout, stderr p05ConsentBoundedOutput
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, &stdout, &stderr
	// Run always waits for the owned child and output-copy goroutines. Context
	// cancellation kills only this child and WaitDelay bounds pipe cleanup.
	err = cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 3 ||
		stdout.String() != "ABSENT_TERMINAL_DENIED\n" || stderr.Len() != 0 {
		t.Fatal("isolated absent terminal refusal/stdstream/exit contract failed")
	}
	cancel()
}

type p05ConsentBoundedOutput struct{ bytes.Buffer }

func (b *p05ConsentBoundedOutput) Write(p []byte) (int, error) {
	if len(p) > 4096-b.Len() {
		return 0, errors.New("fixture output exceeds bound")
	}
	return b.Buffer.Write(p)
}
