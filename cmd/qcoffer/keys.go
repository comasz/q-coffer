package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/settings"
)

const keysUsage = `Usage:
  qcoffer keys check   (--keys-dir DIR | --vault FILE) [--config FILE]
  qcoffer keys protect (--keys-dir DIR | --vault FILE) [--config FILE]

Looks after your owner keys on this computer.

  check     Opens the keys and says how they are kept: wrapped with a key in this
            computer's keychain, or in plain files that only you can read. It
            prints the fingerprint of the owner key, which holds nothing secret.
            It changes nothing, except that a key file that other users could
            read is made private, as every use of the keys does.
  protect   Moves keys that are in plain files under the keychain: it wraps them,
            opens the wrapped keys again to see that they are the same, and only
            then overwrites and removes the plain files. If it is stopped half
            way, run it again.

  --keys-dir DIR   the folder of your owner keys
  --vault FILE     the vault whose keys they are, if --keys-dir is not given
                   (default folder: one called "owner" next to the vault)
  --config FILE    a settings file (the defaults are used without one)

The setting keys.storage says whether the keychain is used ("auto", "keychain" or
"file"); "keys protect" does nothing when it is "file".
`

// runKeys runs "qcoffer keys": check and protect. It returns 0 when the command
// did what it was asked, 1 when it could not, and 2 for a mistake in the command
// line.
func runKeys(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, keysUsage)
		return 2
	}
	sub := args[0]
	if sub == "help" || sub == "--help" || sub == "-h" {
		_, _ = fmt.Fprint(stdout, keysUsage)
		return 0
	}
	if sub != "check" && sub != "protect" {
		_, _ = fmt.Fprintf(stderr, "qcoffer keys: unknown command %q\n\n%s", sub, keysUsage)
		return 2
	}
	fs := flag.NewFlagSet("qcoffer keys "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, keysUsage) }
	keysDir := fs.String("keys-dir", "", "")
	vault := fs.String("vault", "", "")
	configFile := fs.String("config", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || (*keysDir == "" && *vault == "") {
		_, _ = fmt.Fprintf(stderr, "qcoffer keys %s: give the folder of the owner keys (--keys-dir) or the vault (--vault)\n", sub)
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer keys "+sub+": "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		var err error
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	path := keysDirFor(*keysDir, *vault)
	dir, err := openExistingKeysDir(path, cfg)
	if err != nil {
		return fail("%v", err)
	}
	if sub == "check" {
		return checkKeys(ctx, dir, path, stdout, fail)
	}
	return protectKeys(ctx, dir, path, stdout, fail)
}

// checkKeys opens the keys and says how they are kept.
func checkKeys(ctx context.Context, dir *keys.Dir, path string, stdout io.Writer, fail func(string, ...any) int) int {
	how, err := dir.Protection()
	if err != nil {
		return fail("%v", err)
	}
	if how == keys.NotKept {
		return fail("%s holds no owner keys", path)
	}
	owner, err := dir.LoadOwner(ctx)
	if err != nil {
		if a := keychainAdvice(err); a != "" {
			return fail("%v. %s", err, a)
		}
		return fail("the owner keys in %s do not open: %v", path, err)
	}
	defer owner.Destroy()
	_, _ = fmt.Fprintf(stdout, "The owner keys in %s open.\n", path)
	_, _ = fmt.Fprintf(stdout, "  Kept:         %s\n", how)
	_, _ = fmt.Fprintf(stdout, "  Fingerprint:  owner key %s\n", keys.ShortFingerprint(owner.VerifyingKey().Fingerprint()))
	return 0
}

// protectKeys moves plain keys under the keychain.
func protectKeys(ctx context.Context, dir *keys.Dir, path string, stdout io.Writer, fail func(string, ...any) int) int {
	moved, err := dir.Protect(ctx)
	switch {
	case err != nil:
		if a := keychainAdvice(err); a != "" {
			return fail("%v. %s", err, a)
		}
		return fail("%v", err)
	case !moved:
		_, _ = fmt.Fprintf(stdout, "The owner keys in %s are wrapped with a key in this computer's keychain already. Nothing was changed.\n", path)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "The owner keys in %s are now wrapped with a key in this computer's keychain.\n", path)
	_, _ = fmt.Fprintln(stdout, "The plain files were overwritten and removed. That does not erase them from everywhere: a backup made before still holds the plain keys, and a disk may keep the blocks. Delete or replace such backups.")
	_, _ = fmt.Fprintln(stdout, "A copy of this folder alone opens nothing now, and nothing opens without this computer's keychain: if you lose it, your recovery kit is the way back to your secrets.")
	return 0
}
