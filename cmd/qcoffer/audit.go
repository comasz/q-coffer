package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// maxKeyFile is the most bytes read from a file that should hold a verifying key
// (2606 characters), so that a path to something huge cannot fill the memory.
const maxKeyFile = 8 << 10

const auditUsage = `Usage:
  qcoffer audit verify --vault FILE (--server-key-file FILE | --server-key TEXT) [--head HEAD] [--config FILE]

Checks the audit log of a vault from its first entry: every signature, every
number and every link. It changes nothing in the vault.

  --vault FILE            the vault database to check
  --server-key-file FILE  a file with the server's verifying key (the public one)
  --server-key TEXT       the same, given on the command line
  --head HEAD             the line a previous check printed, to find out whether
                          newer entries were cut off or the log was rewritten
  --config FILE           a settings file (the defaults are used without one)

Take the server's key from where you saved it when the vault was set up, not
from the vault you are checking.
`

// runAudit runs "qcoffer audit ...". It returns the exit code: 0 when the log
// checks out, 1 when it does not or could not be read, 2 for a mistake in the
// command line.
func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		_, _ = fmt.Fprint(stderr, auditUsage)
		return 2
	}
	fs := flag.NewFlagSet("qcoffer audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, auditUsage) }
	vault := fs.String("vault", "", "")
	keyFile := fs.String("server-key-file", "", "")
	keyText := fs.String("server-key", "", "")
	headText := fs.String("head", "", "")
	configFile := fs.String("config", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *vault == "" || (*keyFile == "") == (*keyText == "") {
		_, _ = fmt.Fprintln(stderr, "qcoffer audit verify: give the vault and exactly one of the server's key file and key")
		fs.Usage()
		return 2
	}

	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer audit verify: "+format+"\n", a...)
		return 1
	}
	server, err := readServerKey(*keyFile, *keyText)
	if err != nil {
		return fail("%v", err)
	}
	var kept *audit.Head
	if *headText != "" {
		h, err := audit.ParseHead(strings.TrimSpace(*headText))
		if err != nil {
			return fail("--head: %v", err)
		}
		kept = &h
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	// Opening a vault that is not there would make an empty one, which checks out.
	if info, err := os.Stat(*vault); err != nil || !info.Mode().IsRegular() {
		return fail("there is no vault at %s", *vault)
	}
	st, err := store.Open(ctx, *vault, store.Options{BusyTimeout: cfg.Store.BusyTimeout.D()})
	if err != nil {
		return fail("%v", err)
	}
	defer st.Close() //nolint:errcheck // nothing was written

	rep, err := audit.Verify(ctx, st, server, audit.VerifyOptions{PageSize: cfg.Audit.PageSize, Kept: kept})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "qcoffer audit verify: the audit log does not check out: %v\n", err)
		_, _ = fmt.Fprintln(stderr, "Do not trust the history this vault shows. Keep a copy of the vault file as it is, and restore from a backup you trust.")
		return 1
	}
	printReport(stdout, rep, kept != nil, keys.ShortFingerprint(server.Fingerprint()))
	return 0
}

// readServerKey reads the server's verifying key from a file or from the command
// line, whichever was given.
func readServerKey(file, text string) (crypto.VerifyingKey, error) {
	if file != "" {
		f, err := os.Open(file) //nolint:gosec // the owner chose this path
		if err != nil {
			return crypto.VerifyingKey{}, errors.New("the server key file could not be opened")
		}
		defer f.Close() //nolint:errcheck // read only
		b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
		if err != nil || len(b) > maxKeyFile {
			return crypto.VerifyingKey{}, errors.New("the server key file could not be read, or is too large to hold a key")
		}
		text = string(b)
	}
	// The parser accepts exactly one spelling, so a line break the editor added
	// has to go first.
	key, err := crypto.ParseVerifyingKeyText(strings.TrimSpace(text))
	if err != nil {
		return crypto.VerifyingKey{}, fmt.Errorf("the server key: %w", err)
	}
	return key, nil
}

func printReport(w io.Writer, rep audit.Report, hadHead bool, fingerprint string) {
	if rep.Entries == 0 {
		_, _ = fmt.Fprintln(w, "The audit log is empty: nothing has been written to it yet.")
		return
	}
	noun := "entries"
	if rep.Entries == 1 {
		noun = "entry"
	}
	_, _ = fmt.Fprintf(w, "The audit log checks out: %d %s, each signed with the server key you gave and linked to the one before it.\n", rep.Entries, noun)
	if hadHead && rep.MatchedKept {
		_, _ = fmt.Fprintln(w, "It still contains the entry you kept, unchanged.")
	}
	_, _ = fmt.Fprintf(w, "Server key checked with: %s\n", fingerprint)
	_, _ = fmt.Fprintln(w, "Compare that with the audit-log key on your recovery kit. If they differ, the key you gave is not the one this vault was set up with, and this check proves nothing.")
	_, _ = fmt.Fprintf(w, "Newest entry: %s\n", audit.FormatHead(rep.Head))
	_, _ = fmt.Fprintln(w, "Keep that line. Next time pass it as --head: that is how you find out if newer entries were cut off, or the log was rewritten, which the log cannot show about itself.")
	if !hadHead {
		_, _ = fmt.Fprintln(w, "No earlier line was given, so this check could not tell whether newer entries were cut off.")
	}
}
