package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/secrets"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

var addUsage = `Usage:
  qcoffer add NAME --vault FILE [--note TEXT] [--exact] [--keys-dir DIR] [--config FILE]

Adds a secret to the vault. The value is read from the standard input, never from
the command line, where other programs on this computer could read it and your
shell would keep it:

  qcoffer add GITHUB_TOKEN --vault vault.db < token.txt
  read -rs v && printf %s "$v" | qcoffer add GITHUB_TOKEN --vault vault.db

The value, its name and the note are sealed on this computer to your owner key
and your recovery key, and signed with your owner key, before the vault gets
them. The vault never sees any of them.

  NAME           what you call the secret: 1 to 128 bytes of text, with no control
                 characters and no space at either end. A name that is used is refused
  --note TEXT    a note for yourself, sealed like the value
  --exact        keep the value exactly as given. Without it, one line end at the
                 very end (as "echo" and most editors add) is taken off
  --vault FILE   the vault
  --keys-dir DIR the folder of your owner keys (default: "owner" next to the vault)
  --config FILE  a settings file (the defaults are used without one)

The value may be at most limits.max_secret_bytes bytes.
`

const removeUsage = `Usage:
  qcoffer rm NAME --vault FILE [--keys-dir DIR] [--config FILE]

Removes the secret called NAME from your list. The removal is your signature on a
new, last version of the secret, so it needs your owner key, and a vault cannot
make it up. NAME must match exactly (another case is another name, and a name
with a space at either end is refused), and exactly one secret may have it. The
name can be used again afterwards, for a new secret.

Removing does not erase anything: the earlier versions of the secret, with its
value, stay in the vault, sealed to your owner key and your recovery key, and
anybody who held them keeps what they saw. If the value may have been seen by
somebody it should not have been, replace it where it is used.

This computer writes the removal down with everything else it has seen of the
vault, so a vault that hides it, to show the secret as if it were still there,
is noticed like any vault that shows an older version.

  NAME           the name of the secret, as "qcoffer ls" shows it
  --vault FILE   the vault
  --keys-dir DIR the folder of your owner keys (default: "owner" next to the vault)
  --config FILE  a settings file (the defaults are used without one)
`

const listUsage = `Usage:
  qcoffer ls --vault FILE [--keys-dir DIR] [--config FILE]

Lists your secrets by name, with the number of their newest version and when it
was made. It opens the sealed names with your owner key and checks your signature
on every secret, so it shows only what you wrote. A secret that does not check
out is listed as a problem, and the command ends with an error. A secret that you
removed with "qcoffer rm" is not listed. No value is shown.

It also compares what the vault shows with what this computer has seen of it
before, kept in the "seen" folder beside your owner keys, and writes down every
newer version. A vault that shows an older version of a secret than this
computer has seen, another version under the same number, or no secret where
there was one, is a problem too: your signature does not show that a version is
the newest, and this does. If you restored the vault from a copy on purpose,
"qcoffer seen forget" starts the memory afresh.

  --vault FILE   the vault
  --keys-dir DIR the folder of your owner keys (default: "owner" next to the vault)
  --config FILE  a settings file (the defaults are used without one)
`

// itemLimits are the limits that the settings put on what one secret holds.
func itemLimits(cfg settings.Settings) store.ItemLimits {
	return store.ItemLimits{
		Value:    crypto.Limits{MaxPlaintext: cfg.Limits.MaxSecretBytes, MaxRecipients: cfg.Limits.MaxRecipients},
		Metadata: crypto.Limits{MaxPlaintext: cfg.Limits.MaxMetadataBytes, MaxRecipients: cfg.Limits.MaxRecipients},
	}
}

// parseInterleaved parses flags that may come before, between and after the
// words that are not flags, and returns those words. A "--" ends the flags.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return words, nil
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(words, rest...), nil
		}
		words = append(words, rest[0])
		args = rest[1:]
	}
}

// ownerSession opens the vault and the owner's keys the way every command that
// works with secrets does, and makes a session of them. The vault must be there
// already (opening one that is not would make an empty file), and the keys come
// from this computer's folder. The returned function closes both.
func ownerSession(ctx context.Context, vault, keysDir string, cfg settings.Settings) (*secrets.Session, func(), error) {
	if info, err := os.Stat(vault); err != nil || !info.Mode().IsRegular() { //nolint:gosec // the vault the owner named on the command line
		return nil, nil, fmt.Errorf("there is no vault at %s: set one up with \"qcoffer init\"", vault)
	}
	path := keysDirFor(keysDir, vault)
	dir, err := openExistingKeysDir(path, cfg)
	if err != nil {
		return nil, nil, err
	}
	owner, err := dir.LoadOwner(ctx)
	if err != nil {
		if a := keychainAdvice(err); a != "" {
			return nil, nil, fmt.Errorf("%w. %s", err, a)
		}
		return nil, nil, fmt.Errorf("the owner keys in %s do not open: %w", path, err)
	}
	// What this computer has seen of the vault is kept beside the keys, never in
	// the vault, which is the party that could show less than it did.
	mem, err := seen.Open(filepath.Join(path, seen.FolderName))
	if err != nil {
		owner.Destroy()
		return nil, nil, fmt.Errorf("%w\nIf it is nothing you did, somebody may have changed the folder %s. To start the memory afresh, on trust, once you are sure: qcoffer seen forget --keys-dir %s", err, filepath.Join(path, seen.FolderName), path)
	}
	st, err := store.Open(ctx, vault, store.Options{BusyTimeout: cfg.Store.BusyTimeout.D()})
	if err != nil {
		owner.Destroy()
		return nil, nil, err
	}
	closeAll := func() {
		_ = st.Close()
		owner.Destroy()
	}
	sess, err := secrets.NewSession(st, owner, itemLimits(cfg), mem)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	return sess, closeAll, nil
}

// vaultAdvice adds what to do about the errors that mean the vault cannot be
// trusted with a secret.
func vaultAdvice(err error, vault string) string {
	switch {
	case errors.Is(err, secrets.ErrWrongVault), errors.Is(err, secrets.ErrRecoveryKey):
		return fmt.Sprintf("\nRun \"qcoffer keys check --vault %s\" to see what is wrong.", vault)
	case errors.Is(err, secrets.ErrVaultUnreadable):
		return fmt.Sprintf("\nRun \"qcoffer ls --vault %s\" to see which.", vault)
	case errors.Is(err, secrets.ErrNameAmbiguous):
		return "\nThey cannot be told apart by name, so none of them was touched. Removing one of them by its item id is not built yet."
	case errors.Is(err, secrets.ErrNotRemembered):
		return "\nMake sure the \"" + seen.FolderName + "\" folder next to your owner keys can be written, then run \"qcoffer ls --vault " + vault + "\", which writes down what the vault shows."
	}
	return ""
}

// firstLookNote says to the owner that this computer took what the vault shows
// as its starting point.
const firstLookNote = "This computer had not seen this vault's secrets before, so it took what the vault shows now as its starting point.\nFrom now on it will notice a vault that shows an older version of a secret, or one that is missing. A vault that was already\nrolled back before this point cannot be told.\n"

// seenAdvice is what to do when the vault shows less than this computer has seen.
func seenAdvice(vault string) string {
	return fmt.Sprintf("If you restored the vault from an older copy on purpose, and know why it is older, run \"qcoffer seen forget --vault %s\": this\ncomputer then takes what the vault shows as its starting point. If you did not, somebody who can change the vault file may be hiding\nnewer versions. Do not use these secrets, and do not add to this vault.", vault)
}

// sealedTo says who a secret is sealed to, with the recovery key's fingerprint,
// which is the one on the recovery kit.
func sealedTo(r crypto.Recipient) string {
	return "owner, recovery " + keys.ShortFingerprint(r.Fingerprint()) + " (the recovery key on your kit)"
}

// readValue reads a secret's value from the input, at most max bytes. The input
// is read once into one buffer that is the size of the limit, so that no copy of
// a secret is left behind by a buffer that grew. A line end at the very end is
// taken off unless exact is set.
func readValue(in io.Reader, max int, exact bool) ([]byte, error) {
	if f, ok := in.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return nil, errors.New("the value is read from the standard input, which is a terminal here, where what you type would show on the screen. Pipe it in, or read it from a file: qcoffer add NAME < file")
		}
	}
	buf := make([]byte, max+1)
	n, err := io.ReadFull(in, buf)
	switch {
	case err == nil: // the buffer is full: more than the limit
		clear(buf)
		return nil, fmt.Errorf("the value is larger than limits.max_secret_bytes (%d bytes), so nothing was added", max)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
	default:
		clear(buf)
		return nil, fmt.Errorf("the value could not be read: %w", err)
	}
	value := buf[:n]
	if !exact {
		switch {
		case len(value) >= 2 && value[len(value)-2] == '\r' && value[len(value)-1] == '\n':
			clear(value[len(value)-2:])
			value = value[:len(value)-2]
		case len(value) >= 1 && value[len(value)-1] == '\n':
			clear(value[len(value)-1:])
			value = value[:len(value)-1]
		}
	}
	if len(value) == 0 {
		return nil, secrets.ErrNoValue
	}
	return value, nil
}

// runAdd runs "qcoffer add". It returns 0 when the secret was kept, 1 when it was
// not, and 2 for a mistake in the command line.
func runAdd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, addUsage) }
	vault := fs.String("vault", "", "")
	keysDir := fs.String("keys-dir", "", "")
	configFile := fs.String("config", "", "")
	note := fs.String("note", "", "")
	exact := fs.Bool("exact", false, "")
	words, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(words) != 1 || *vault == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer add: give the name of the secret and the vault. The value is read from the standard input, never from the command line")
		fs.Usage()
		return 2
	}
	name := words[0]
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer add: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	// The name and the note are checked before the value is read and before any
	// key is opened, so that a mistake is found at once.
	if err := (secrets.Meta{Name: name, Note: *note}).Validate(); err != nil {
		return fail("%v", err)
	}
	value, err := readValue(stdin, cfg.Limits.MaxSecretBytes, *exact)
	if err != nil {
		return fail("%v", err)
	}
	defer clear(value)

	sess, closeAll, err := ownerSession(ctx, *vault, *keysDir, cfg)
	if err != nil {
		return fail("%v", err)
	}
	defer closeAll()
	added, err := sess.Add(ctx, name, *note, value)
	// A secret that was kept but could not be written down is reported as kept,
	// and as an error.
	kept := err != nil && !added.ID.IsZero() && errors.Is(err, secrets.ErrNotRemembered)
	if err != nil && !kept {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	_, _ = fmt.Fprintf(stdout, "Added %s.\n", name)
	_, _ = fmt.Fprintf(stdout, "  Item:       %s\n", added.ID)
	_, _ = fmt.Fprintf(stdout, "  Sealed to:  %s\n", sealedTo(added.Recovery))
	_, _ = fmt.Fprintln(stdout, "              The vault holds only sealed bytes: it never saw the value, the name or the note.")
	if added.FirstLook {
		_, _ = fmt.Fprintf(stdout, "\n%s", firstLookNote)
	}
	if kept {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	return 0
}

// runRemove runs "qcoffer rm". It returns 0 when the secret was removed, 1 when it
// was not (or when it was but this computer could not write that down), and 2 for a
// mistake in the command line.
func runRemove(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, removeUsage) }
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
	if len(words) != 1 || *vault == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer rm: give the name of the secret and the vault")
		fs.Usage()
		return 2
	}
	name := words[0]
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer rm: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	// A name that cannot be a name is found before any key is asked for.
	if err := (secrets.Meta{Name: name}).Validate(); err != nil {
		return fail("%v", err)
	}
	sess, closeAll, err := ownerSession(ctx, *vault, *keysDir, cfg)
	if err != nil {
		return fail("%v", err)
	}
	defer closeAll()
	removal, err := sess.Remove(ctx, name)
	// A removal that the vault kept is reported as removed, and as an error.
	done := removalKept(removal, err)
	if err != nil && !done {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	_, _ = fmt.Fprintf(stdout, "Removed %s.\n", removal.Name)
	_, _ = fmt.Fprintf(stdout, "  Item:       %s\n", removal.ID)
	_, _ = fmt.Fprintf(stdout, "  Removal:    your signature on version %d, the last the secret will have\n", removal.Version)
	_, _ = fmt.Fprintln(stdout, "              Its earlier versions are still in the vault, sealed to your owner key and your recovery key:")
	_, _ = fmt.Fprintln(stdout, "              removing does not erase them. If its value may have been seen by anybody who should not")
	_, _ = fmt.Fprintln(stdout, "              have seen it, replace it where it is used.")
	if removal.FirstLook {
		_, _ = fmt.Fprintf(stdout, "\n%s", firstLookNote)
	}
	if done {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	return 0
}

// removalKept says whether Remove returned an error although the vault kept the
// removal. A removal that was kept comes back with its item, whatever went wrong
// after that: this computer could not write it down, or what it had written down
// disagrees. The owner must be told that the secret is gone, and not only that
// something failed, or the next try would find no such secret.
func removalKept(removal secrets.Removal, err error) bool {
	return err != nil && !removal.ID.IsZero()
}

// runList runs "qcoffer ls". It returns 0 when every secret was read, 1 when the
// vault could not be read or holds something that does not check out, and 2 for a
// mistake in the command line.
func runList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, listUsage) }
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
	if len(words) != 0 || *vault == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer ls: give the vault")
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer ls: "+format+"\n", a...)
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
	list, err := sess.List(ctx)
	if err != nil {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	code := 0
	// The recovery key is said to be the one that was signed, so the owner can
	// compare it with the kit. A vault where it is not is an alarm, and the
	// secrets are still listed.
	if to, err := sess.Recipients(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "qcoffer ls: new secrets could not be sealed to this vault's recovery key: %v%s\n", err, vaultAdvice(err, *vault))
		code = 1
	} else {
		_, _ = fmt.Fprintf(stdout, "New secrets are sealed to: %s\n\n", sealedTo(to.Recovery))
	}
	if len(list.Entries) == 0 && len(list.Problems) == 0 {
		_, _ = fmt.Fprintf(stdout, "There are no secrets in this vault yet. Add one with: qcoffer add NAME --vault %s\n", *vault)
		return code
	}
	if list.FirstLook {
		_, _ = fmt.Fprintf(stdout, "%s\n", firstLookNote)
	}
	if len(list.Entries) > 0 {
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "NAME\tVERSION\tCHANGED\tITEM")
		for _, e := range list.Entries {
			_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", e.Name, e.Version, e.Changed.UTC().Format("2006-01-02 15:04"), shortID(e.ID))
		}
		_ = tw.Flush()
	}
	if len(list.Problems) > 0 {
		_, _ = fmt.Fprintf(stderr, "\nqcoffer ls: %d secret(s) in this vault could not be read as yours, or do not match what this computer has seen. Do not trust them, and look into how the vault file was changed:\n", len(list.Problems))
		older := false
		for _, p := range list.Problems {
			_, _ = fmt.Fprintf(stderr, "  item %s: %v\n", p.ID, p.Err)
			older = older || errors.Is(p.Err, seen.ErrRolledBack) || errors.Is(p.Err, seen.ErrForked) || errors.Is(p.Err, secrets.ErrItemGone)
		}
		if older {
			_, _ = fmt.Fprintf(stderr, "\n%s\n", seenAdvice(*vault))
		}
		code = 1
	}
	return code
}

// shortID is the first 8 characters of an item's id, enough to tell items apart
// in a list.
func shortID(id store.ID) string { return strings.ToLower(id.String())[:8] }
