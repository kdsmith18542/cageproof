package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/kdsmith18542/cageproof/internal/cli"
)

var version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Options{Version: version}))
}
