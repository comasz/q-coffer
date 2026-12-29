package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/comasz/q-coffer/internal/seen"
)

const seenUsage = `Usage:
  qcoffer seen forget (--keys-dir DIR | --vault FILE)

What this computer remembers of the vault. Every time "qcoffer ls" or "qcoffer
add" reads the vault it writes down the newest version of each secret that it has
seen, in the "seen" folder beside your owner keys (never in the vault), so that a
vault that later shows an older version, another version under the same number,
or no secret where there was one, is noticed.

  forget    Throws that memory away. The next time the vault is read, this
            computer takes what the vault shows as its starting point, on trust,
            and notices an older version only from then on. Use it when you
            restored the vault from an older copy on purpose. If you did not, do
            not: the vault is showing less than it did, and that is what the
            memory is for. It never touches the vault or your keys.

  --keys-dir DIR   the folder of your owner keys
  --vault FILE     the vault whose keys they are (the folder is the one called
                   "owner" next to it, if --keys-dir is not given)
`

// runSeen runs "qcoffer seen": forget. It returns 0 when the command did what it
// was asked, 1 when it could not, and 2 for a mistake in the command line.
func runSeen(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, seenUsage)
		return 2
	}
	sub := args[0]
	if sub == "help" || sub == "--help" || sub == "-h" {
		_, _ = fmt.Fprint(stdout, seenUsage)
		return 0
	}
	if sub != "forget" {
		_, _ = fmt.Fprintf(stderr, "qcoffer seen: unknown command %q\n\n%s", sub, seenUsage)
		return 2
	}
	fs := flag.NewFlagSet("qcoffer seen forget", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, seenUsage) }
	keysDir := fs.String("keys-dir", "", "")
	vault := fs.String("vault", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || (*keysDir == "" && *vault == "") {
		_, _ = fmt.Fprintln(stderr, "qcoffer seen forget: give the folder of the owner keys (--keys-dir) or the vault (--vault)")
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer seen forget: "+format+"\n", a...)
		return 1
	}
	// The keys folder must be there: a mistyped path must not look like a computer
	// that had seen nothing. Forgetting needs no key and asks no keychain.
	path := keysDirFor(*keysDir, *vault)
	switch info, err := os.Stat(path); { //nolint:gosec // the folder the owner named on the command line
	case errors.Is(err, os.ErrNotExist):
		return fail("there is no folder %s: it holds no owner keys", path)
	case err != nil:
		return fail("%s could not be looked at: %v", path, err)
	case !info.IsDir():
		return fail("%s is not a folder", path)
	}
	dir := filepath.Join(path, seen.FolderName)
	gone, err := seen.Forget(dir)
	if err != nil {
		return fail("%v", err)
	}
	switch {
	case gone.Items == 0 && len(gone.Left) == 0:
		_, _ = fmt.Fprintln(stdout, "This computer had seen nothing of this vault, so nothing was forgotten.")
	default:
		_, _ = fmt.Fprintf(stdout, "Forgot what this computer had seen of %d secret(s).\n", gone.Items)
		_, _ = fmt.Fprintln(stdout, "The next time the vault is read, this computer takes what the vault shows as its starting point, on trust,")
		_, _ = fmt.Fprintln(stdout, "and notices an older version only from then on.")
	}
	if len(gone.Left) > 0 {
		_, _ = fmt.Fprintf(stderr, "qcoffer seen forget: these were left alone, because q-coffer did not write them. Remove them yourself if they are not yours to keep:\n")
		for _, name := range gone.Left {
			_, _ = fmt.Fprintf(stderr, "  %s\n", filepath.Join(dir, name))
		}
		return 1
	}
	return 0
}
