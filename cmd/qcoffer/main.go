// Command qcoffer is the single q-coffer binary: the vault, the CLI and the
// agent helper.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
)

// version is the release version. Release builds override it with
// -ldflags "-X main.version=...".
var version = "0.0.0-dev"

func main() {
	// Ctrl-C stops a long check cleanly instead of leaving the vault mid-read.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}

// runContext is run with a context that ends the command early.
func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintf(stdout, "qcoffer %s\n", version)
		return 0
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "audit":
		return runAudit(ctx, args[1:], stdout, stderr)
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "qcoffer: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `q-coffer: quantum-safe secret storage for people and their AI agents

Usage:
  qcoffer <command>

Commands:
  audit     Check the audit log of a vault (audit verify)
  serve     Start the vault's server
  version   Print the version
  help      Show this help
`)
}
