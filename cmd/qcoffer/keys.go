package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

const keysUsage = `Usage:
  qcoffer keys check   (--keys-dir DIR | --vault FILE) [--config FILE]
  qcoffer keys protect (--keys-dir DIR | --vault FILE) [--config FILE]

Looks after your owner keys on this computer.

  check     Opens the keys and says how they are kept: wrapped with a key in this
            computer's keychain, or in plain files that only you can read. It
            prints the fingerprint of the owner key, which holds nothing secret.
            If the vault (--vault) is there, it also checks that you signed the
            recovery key and the break-glass key that it holds, with the owner key
            from your own folder, and prints their fingerprints: the recovery
            key's is on your recovery kit, so compare the two. A vault that holds
            another key for either role, or none you signed, is an error, and no
            secret should be added to it. It changes nothing, except that a key
            file that other users could read is made private, as every use of the
            keys does, and that opening a vault made by an older q-coffer brings
            it up to date.
  protect   Moves keys that are in plain files under the keychain: it wraps them,
            opens the wrapped keys again to see that they are the same, and only
            then overwrites and removes the plain files. If it is stopped half
            way, run it again.

  --keys-dir DIR   the folder of your owner keys
  --vault FILE     the vault whose keys they are (the folder is the one called
                   "owner" next to it, if --keys-dir is not given); "check" also
                   checks the keys that this vault holds, when the file is there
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
		return checkKeys(ctx, dir, path, *vault, cfg, stdout, fail)
	}
	return protectKeys(ctx, dir, path, stdout, fail)
}

// checkKeys opens the keys and says how they are kept, and when a vault is named
// and there, checks the keys it holds for the recovery and break-glass roles.
func checkKeys(ctx context.Context, dir *keys.Dir, path, vault string, cfg settings.Settings, stdout io.Writer, fail func(string, ...any) int) int {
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
	if vault == "" {
		return 0
	}
	return checkVaultKeys(ctx, owner, vault, cfg, stdout, fail)
}

// checkVaultKeys checks what the vault holds against the owner's own keys: that
// the vault belongs to this owner, and that the owner signed the recovery key and
// the break-glass key it holds. The vault is not trusted for the owner's key: the
// one that checks the signatures is the one from the owner's folder.
func checkVaultKeys(ctx context.Context, owner *keys.Owner, vault string, cfg settings.Settings, stdout io.Writer, fail func(string, ...any) int) int {
	// Opening a vault that is not there would make an empty one.
	if info, err := os.Stat(vault); err != nil || !info.Mode().IsRegular() { //nolint:gosec // the vault the owner named on the command line
		_, _ = fmt.Fprintf(stdout, "There is no vault at %s, so the recovery key and the break-glass key were not checked.\n", vault)
		return 0
	}
	st, err := store.Open(ctx, vault, store.Options{BusyTimeout: cfg.Store.BusyTimeout.D()})
	if err != nil {
		return fail("%v", err)
	}
	defer st.Close() //nolint:errcheck // nothing was written
	const warning = "Do not add secrets to this vault until this is explained: anyone who can write the vault file may have put a key of their own in its place."

	mine, err := st.PublicKeys(ctx, store.KeyOwner)
	if err != nil {
		return fail("%v", err)
	}
	if len(mine) != 1 || mine[0].Signing != owner.VerifyingKey() || mine[0].Recipient != owner.Recipient() {
		return fail("the owner key in %s is not the one in your keys folder, so this is not the vault these keys belong to", vault)
	}
	_, _ = fmt.Fprintf(stdout, "The vault %s holds these keys, each signed by your owner key:\n", vault)
	for _, row := range []struct {
		role  crypto.RecipientRole
		label string
		note  string
	}{
		{crypto.RoleRecovery, "Recovery key:", "(the same as on your recovery kit)"},
		{crypto.RoleBreakGlass, "Break-glass key:", ""},
	} {
		got, err := st.TrustedRecipient(ctx, owner.VerifyingKey(), row.role)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return fail("%s holds no %s key", vault, row.role)
		case errors.Is(err, store.ErrUnsigned):
			return fail("the %s key in %s was never signed by you. %s", row.role, vault, warning)
		case errors.Is(err, store.ErrBadSignature):
			return fail("the %s key in %s is not the one you signed: it was replaced, or the record of it was changed. %s", row.role, vault, warning)
		case errors.Is(err, store.ErrCorrupt):
			return fail("the %s key in %s is damaged or was changed: %v. %s", row.role, vault, err, warning)
		case err != nil:
			return fail("the %s key in %s could not be checked: %v", row.role, vault, err)
		}
		_, _ = fmt.Fprintf(stdout, "  %-17s %s %s\n", row.label, keys.ShortFingerprint(got.Recipient.Fingerprint()), row.note)
	}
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
