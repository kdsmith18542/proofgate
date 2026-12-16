// Command proofgate verifies an incoming vulnerability report by running its
// reproducer in an isolated Docker container and emitting an evidence bundle.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"proofgate/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Deps{}))
}
