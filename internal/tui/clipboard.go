package tui

import (
	"context"
	"encoding/base64"
	"errors"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// errNoClipboardTool means no system clipboard tool was found; the runtime
// then asks the terminal to copy with OSC 52.
var errNoClipboardTool = errors.New("no clipboard tool")

// copyTimeout bounds one clipboard tool run.
const copyTimeout = 2 * time.Second

// systemCopy puts text on the local clipboard with the platform's own tool.
// The view runs on the user's own machine, so this is the reliable path;
// only the connection command the user asked to copy is ever passed.
func systemCopy(ctx context.Context, text string) error {
	var tools [][]string
	switch runtime.GOOS {
	case "darwin":
		tools = [][]string{{"pbcopy"}}
	case "windows":
		tools = [][]string{{"clip"}}
	default:
		tools = [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}}
	}
	for _, t := range tools {
		path, err := exec.LookPath(t[0])
		if err != nil {
			continue
		}
		run, cancel := context.WithTimeout(ctx, copyTimeout)
		cmd := exec.CommandContext(run, path, t[1:]...)
		cmd.Stdin = strings.NewReader(text)
		err = cmd.Run()
		cancel()
		return err
	}
	return errNoClipboardTool
}

// osc52 asks the terminal to put text on the clipboard. It carries only the
// sanitized connection command and is written only after a local copy
// request, never as part of a frame.
func osc52(text string) string {
	return "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\x07"
}

// localAccount is the current account's short name with every control,
// format and non-printing rune removed, capped at 32 runes; empty if unknown.
func localAccount() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return cleanAccount(u.Username)
}

func cleanAccount(name string) string {
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	n := 0
	for _, r := range name {
		if n >= 32 {
			break
		}
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// openBrowser opens the fixed project page in the local default browser. It
// is only ever called with project.RepoURL after a local click.
func openBrowser(ctx context.Context, url string) error {
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		name, args = "open", []string{url}
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		name, args = "xdg-open", []string{url}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	run, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()
	return exec.CommandContext(run, path, args...).Run()
}
