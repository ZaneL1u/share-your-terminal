// Command playgroundframes generates the frames of the documentation
// playground: an in-browser demo of the target's consent card and terminal
// view. Every frame comes from the production renderers (consent.Card and
// tui.Model) fed with fixed synthetic data and a fixed clock, so regenerating
// produces identical bytes. Nothing here opens a terminal, reads the local
// account or connects anywhere.
//
// Usage:
//
//	go run ./tools/playgroundframes -out docs/.vitepress/theme/playground/frames.json
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
)

// DefaultOut is the committed asset the playground component imports.
const DefaultOut = "docs/.vitepress/theme/playground/frames.json"

func main() {
	out := flag.String("out", DefaultOut, "path of the generated JSON asset")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "playgroundframes:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	data, err := Generate()
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(out); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return os.WriteFile(out, data, 0o644)
}
