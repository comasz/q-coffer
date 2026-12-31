package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/comasz/q-coffer/internal/secrets"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/settings"
)

const exportUsage = `Usage:
  qcoffer export DIR --vault FILE [--keys-dir DIR] [--config FILE]

Writes a copy of your secrets to the folder DIR, all or none: if anything is
wrong, nothing is written. Everything in it stays encrypted. For each secret there
are two files, named by the secret's random id and never by its name: ID.age holds
the value, and ID.meta.age holds the name and the note. A README.txt says how to
open them with the standard age tool (version 1.3 or newer) and your recovery
key, without q-coffer. They are what the vault holds, sealed to your owner key and
your recovery key; nothing is sealed again and nothing is decrypted to write them.

Before anything is written, every secret is read as "qcoffer ls" reads it and
opened once with your owner key, so that a copy that could not be opened is not
made. A secret that does not check out, or a vault that shows less than this
computer has seen of it, stops the export: a copy that leaves a secret out would
look whole. The copy holds the newest version of each secret. A secret that you
removed is not in it, and neither are older versions of any secret.

DIR is made if it is not there, and otherwise it must be empty. Nothing is ever
written over a file. No name or value is printed, and the files hold none in the
clear. Anyone who holds your recovery kit can open them, so keep the folder and
the kit apart.

  DIR            the folder to write to (new, or empty)
  --vault FILE   the vault
  --keys-dir DIR the folder of your owner keys (default: "owner" next to the vault)
  --config FILE  a settings file (the defaults are used without one)
`

// runExport runs "qcoffer export". It returns 0 when the export was written, 1
// when it was not (or was, but the recovery key it is sealed to could not be
// checked), and 2 for a mistake in the command line.
func runExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, exportUsage) }
	vault := fs.String("vault", "", "")
	keysDir := fs.String("keys-dir", "", "")
	configFile := fs.String("config", "", "")
	words, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(words) != 1 || words[0] == "" || *vault == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer export: give the folder to write to and the vault")
		fs.Usage()
		return 2
	}
	dir := words[0]
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer export: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	sess, closeAll, err := ownerSession(ctx, *vault, *keysDir, cfg)
	if err != nil {
		return fail("%v", err)
	}
	defer closeAll()
	backup, err := sess.Backup(ctx)
	if err != nil {
		return failExport(stderr, err, backup, *vault)
	}
	if err := secrets.WriteBackup(dir, backup, time.Now()); err != nil {
		return fail("%v\nNothing was exported.", err)
	}
	noun := "secrets"
	if len(backup.Items) == 1 {
		noun = "secret"
	}
	_, _ = fmt.Fprintf(stdout, "Exported %d %s to %s: two files for each, and a README.txt.\n", len(backup.Items), noun, dir)
	code := 0
	// The recovery key is named so that it can be compared with the kit. A vault
	// where it is not the one the owner signed is an alarm; the copy is still
	// what the owner signed, and is still written.
	if to, err := sess.Recipients(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "qcoffer export: the recovery key of this vault could not be checked, so it is not said whom the files are sealed to: %v%s\n", err, vaultAdvice(err, *vault))
		code = 1
	} else {
		_, _ = fmt.Fprintf(stdout, "Sealed to:  %s\n", sealedTo(to.Recovery))
	}
	_, _ = fmt.Fprintln(stdout, "            No name or value was printed, and none is in the files in the clear.")
	_, _ = fmt.Fprintf(stdout, "To open one without q-coffer, with your recovery key in recovery.key:\n  age -d -i recovery.key %s/%s%s\n", dir, backup.Items[0].ID, secrets.BackupValueSuffix)
	_, _ = fmt.Fprintln(stdout, "The README.txt in the folder says the rest. Keep the folder apart from your recovery kit: together they open every secret.")
	if backup.FirstLook {
		_, _ = fmt.Fprintf(stdout, "\n%s", firstLookNote)
	}
	return code
}

// failExport words a refused backup for the owner.
func failExport(stderr io.Writer, err error, b secrets.Backup, vault string) int {
	_, _ = fmt.Fprintf(stderr, "qcoffer export: %v%s\n", err, vaultAdvice(err, vault))
	older := false
	for _, p := range b.Problems {
		_, _ = fmt.Fprintf(stderr, "  item %s: %v\n", p.ID, p.Err)
		older = older || errors.Is(p.Err, seen.ErrRolledBack) || errors.Is(p.Err, seen.ErrForked) || errors.Is(p.Err, secrets.ErrItemGone)
	}
	if len(b.Problems) > 0 {
		_, _ = fmt.Fprintf(stderr, "Run \"qcoffer ls --vault %s\" to see them. Nothing was exported.\n", vault)
	}
	if older {
		_, _ = fmt.Fprintf(stderr, "\n%s\n", seenAdvice(vault))
	}
	return 1
}
