package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/comasz/q-coffer/internal/secrets"
	"github.com/comasz/q-coffer/internal/settings"
)

const importUsage = `Usage:
  qcoffer import FILE --vault FILE [--keys-dir DIR] [--config FILE]
  qcoffer import - --vault FILE ...      (read the standard input)

Adds every NAME=value of a .env file to the vault as a secret, all or none: if
anything is wrong, nothing is added. Each value and name is sealed on this
computer to your owner key and your recovery key and signed with your owner key,
as "qcoffer add" does; the vault sees none of them. No value is ever printed.

The file is read in the form nearly every tool reads the same way:
  NAME=value            an "export " in front is ignored; blanks around are ignored
  # comment             a whole line, or after a value and a blank
  NAME="a value"        double quotes: \n \r \t \" \\ are understood, and the value
                        may run over several lines (a key file, for one)
  NAME='a value'        single quotes: taken exactly as written, over several lines too
Nothing is expanded ($HOME stays $HOME) and a backslash without quotes is a
backslash. Quote a value that holds " #". A line with a name and no value is not a
secret: it is skipped and said so. Refused, with the line: anything that is not
one of these, a quote that is not closed, an escape that is not understood, a name
given twice, a name that a secret in the vault has already, a file that is not
UTF-8 text.

  FILE           the .env file, or - for the standard input (not a terminal)
  --vault FILE   the vault
  --keys-dir DIR the folder of your owner keys (default: "owner" next to the vault)
  --config FILE  a settings file (the defaults are used without one)

At most limits.max_import_bytes bytes are read, and at most limits.max_import_secrets
names are added at once. Importing does not change or delete the file: it still
holds the values in plain text, so delete it when "qcoffer ls" shows what you
expect, and keep it out of version control.
`

// readBounded reads a whole input, at most max bytes, into one buffer that the
// caller clears: a buffer that grew would leave copies of what it held behind.
// size is a hint for the buffer, the size of the file or 0 if not known.
func readBounded(in io.Reader, max int, size int64) ([]byte, error) {
	n := max
	if size > 0 && size < int64(max) {
		n = int(size)
	}
	buf := make([]byte, n+1)
	got, err := io.ReadFull(in, buf)
	switch {
	case err == nil: // the buffer is full: more than it was made for
		clear(buf)
		if n < max {
			return nil, errors.New("the file changed while it was being read, so nothing was imported")
		}
		return nil, fmt.Errorf("the file is larger than limits.max_import_bytes (%d bytes), so nothing was imported", max)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:got], nil
	default:
		clear(buf)
		return nil, fmt.Errorf("the file could not be read: %w", err)
	}
}

// openImport opens the file to import, or takes the standard input for "-". A
// file must be a regular file; the standard input must not be a terminal, where
// what is typed would show on the screen.
func openImport(path string, stdin io.Reader) (r io.Reader, size int64, closeFn func(), err error) {
	if path == "-" {
		if f, ok := stdin.(*os.File); ok {
			if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				return nil, 0, nil, errors.New("the standard input is a terminal here, where what you type would show on the screen. Pipe the file in: qcoffer import - < .env")
			}
		}
		return stdin, 0, func() {}, nil
	}
	f, err := os.Open(path) //nolint:gosec // the file the owner named on the command line
	if err != nil {
		return nil, 0, nil, fmt.Errorf("the file could not be opened: %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("%s is not a file that can be imported: give a regular file, or - for the standard input", path)
	}
	return f, info.Size(), func() { _ = f.Close() }, nil
}

// runImport runs "qcoffer import". It returns 0 when the secrets were kept, 1
// when they were not (or were, but this computer could not write that down), and
// 2 for a mistake in the command line.
func runImport(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, importUsage) }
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
		_, _ = fmt.Fprintln(stderr, "qcoffer import: give the .env file (or - for the standard input) and the vault")
		fs.Usage()
		return 2
	}
	file := words[0]
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer import: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}

	// The whole file is read and checked before any key is asked for.
	in, size, closeIn, err := openImport(file, stdin)
	if err != nil {
		return fail("%v", err)
	}
	data, err := readBounded(in, cfg.Limits.MaxImportBytes, size)
	closeIn()
	if err != nil {
		return fail("%v", err)
	}
	parsed, err := secrets.ParseDotenv(data, secrets.DotenvLimits{MaxValue: cfg.Limits.MaxSecretBytes, MaxEntries: cfg.Limits.MaxImportSecrets})
	clear(data)
	if err != nil {
		return fail("%s: %v\nNothing was imported.", displayFile(file), err)
	}
	defer parsed.Wipe()
	if len(parsed.Entries) == 0 {
		skipped(stderr, parsed)
		return fail("%s holds no value to import, so nothing was imported", displayFile(file))
	}

	sess, closeAll, err := ownerSession(ctx, *vault, *keysDir, cfg)
	if err != nil {
		return fail("%v", err)
	}
	defer closeAll()
	list := make([]secrets.NewSecret, len(parsed.Entries))
	for i, e := range parsed.Entries {
		list[i] = secrets.NewSecret{Name: e.Name, Value: e.Value}
	}
	added, err := sess.AddAll(ctx, list)
	// AddAll returns the ids of what it made only when the vault has them, so an
	// error that comes with ids is one that came after the secrets were kept
	// (this computer could not write them down, or what it had written down
	// disagrees): they are reported as kept, and as an error.
	kept := err != nil && len(added.IDs) > 0
	if err != nil && !kept {
		return fail("%s", importProblem(err, parsed, file, *vault))
	}
	noun := "secrets"
	if len(added.IDs) == 1 {
		noun = "secret"
	}
	_, _ = fmt.Fprintf(stdout, "Imported %d %s from %s.\n", len(added.IDs), noun, displayFile(file))
	for i, id := range added.IDs {
		_, _ = fmt.Fprintf(stdout, "  %-30s item %s  (line %d)\n", parsed.Entries[i].Name, shortID(id), parsed.Entries[i].Line)
	}
	_, _ = fmt.Fprintf(stdout, "Sealed to:  %s\n", sealedTo(added.Recovery))
	_, _ = fmt.Fprintln(stdout, "            The vault holds only sealed bytes: it never saw a value or a name. No value was printed.")
	skipped(stdout, parsed)
	if file != "-" {
		_, _ = fmt.Fprintf(stdout, "\n%s still holds the values in plain text. Check the list with \"qcoffer ls --vault %s\", then delete the file, and keep it out of version control.\n", file, *vault)
	}
	if added.FirstLook {
		_, _ = fmt.Fprintf(stdout, "\n%s", firstLookNote)
	}
	if kept {
		return fail("%v%s", err, vaultAdvice(err, *vault))
	}
	return 0
}

// displayFile is how a file is named in messages.
func displayFile(file string) string {
	if file == "-" {
		return "the standard input"
	}
	return file
}

// skipped says which names had no value, so that nothing is dropped quietly.
func skipped(w io.Writer, d secrets.Dotenv) {
	if len(d.Empty) == 0 {
		return
	}
	var parts []string
	for _, e := range d.Empty {
		parts = append(parts, fmt.Sprintf("%s (line %d)", e.Name, e.Line))
	}
	_, _ = fmt.Fprintf(w, "Skipped, with no value: %s\n", strings.Join(parts, ", "))
}

// importProblem words an error of [secrets.Session.AddAll] for the owner, with
// the line of the file that it is about.
func importProblem(err error, d secrets.Dotenv, file, vault string) string {
	var used *secrets.NamesUsedError
	var item *secrets.ItemError
	switch {
	case errors.As(err, &used):
		var parts []string
		for _, i := range used.Indexes {
			parts = append(parts, fmt.Sprintf("%s (line %d)", d.Entries[i].Name, d.Entries[i].Line))
		}
		return fmt.Sprintf("these names are in the vault already: %s\nNothing was imported. Remove the old secret with \"qcoffer rm\" first, or take the name out of the file.", strings.Join(parts, ", "))
	case errors.As(err, &item) && item.Index >= 0 && item.Index < len(d.Entries):
		return fmt.Sprintf("%s: line %d: %v\nNothing was imported.", displayFile(file), d.Entries[item.Index].Line, item.Err)
	}
	return fmt.Sprintf("%v%s\nNothing was imported.", err, vaultAdvice(err, vault))
}
