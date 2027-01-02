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
	return runWith(ctx, args, os.Stdin, stdout, stderr)
}

// runWith is runContext with the input a command may ask the person for, which
// is the terminal's for the program and a test's own for the tests.
func runWith(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintf(stdout, "qcoffer %s\n", version)
		return 0
	case "init":
		return runInit(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "audit":
		return runAudit(ctx, args[1:], stdout, stderr)
	case "keys":
		return runKeys(ctx, args[1:], stdout, stderr)
	case "agent":
		return runAgent(ctx, args[1:], stdout, stderr)
	case "add":
		return runAdd(ctx, args[1:], stdin, stdout, stderr)
	case "import":
		return runImport(ctx, args[1:], stdin, stdout, stderr)
	case "export":
		return runExport(ctx, args[1:], stdout, stderr)
	case "ls", "list":
		return runList(ctx, args[1:], stdout, stderr)
	case "rm":
		return runRemove(ctx, args[1:], stdout, stderr)
	case "seen":
		return runSeen(args[1:], stdout, stderr)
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
  add       Add a secret to the vault (the value comes from the standard input)
  agent     Look after this computer's side of an agent (agent pair)
  audit     Check the audit log of a vault (audit verify)
  export    Write a copy of your secrets, still encrypted, as age files in a folder
  import    Add every NAME=value of a .env file as a secret, all or none
  init      Set a new vault up: the owner's keys and the recovery kit
  keys      Look after the owner's keys on this computer (keys check, keys protect)
  ls        List the secrets in the vault by name
  rm        Remove a secret by name (its older versions stay in the vault)
  seen      What this computer remembers of the vault (seen forget)
  serve     Start the vault's server
  version   Print the version
  help      Show this help
`)
}
