// Command p08soakrunner consumes a completed original real observation. It never
// starts or accelerates a soak and is safe for repeated SDK preparation waves.
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
	"os"
	"time"
)

func main() {
	fs := flag.NewFlagSet("consume", flag.ContinueOnError)
	input := fs.String("input", "", "protected original input")
	impact := fs.String("impact", "", "optional protected exact impact envelope")
	handoff := fs.String("handoff", "", "coordinator handoff slot")
	if len(os.Args) < 2 || os.Args[1] != "consume" || fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		os.Exit(2)
	}
	root, e := os.Getwd()
	if e != nil {
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	if e = p08soak.Prepare(ctx, *input, *handoff, root, os.Getenv("SA_VERIFY_WAVE_ID"), *impact); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
