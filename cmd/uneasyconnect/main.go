package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"uneasyconnect/internal/client"
	"uneasyconnect/internal/diagnostic"
)

// Set by tools/release.py.
var releaseVersion string

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx = diagnostic.WithVersion(ctx, releaseVersion)
	if err := client.Run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "uneasyconnect:", err)
		os.Exit(1)
	}
}
