package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// maxAnswerInput is the most bytes read from the terminal while setup waits for
// the owner to type, so that a stream with no end cannot fill the memory.
const maxAnswerInput = 64 << 10

const initUsage = `Usage:
  qcoffer init --vault FILE --kit FILE [--keys-dir DIR] [--data-dir DIR] [--config FILE]

Sets a new vault up. It makes your owner keys, a recovery key and a break-glass
key, writes the recovery kit, and keeps them only after you have shown that you
can read the kit.

  --vault FILE     the vault database (made if it is not there yet)
  --kit FILE       where to write the recovery kit, a page to print. The file
                   must not exist yet. It holds the recovery key in the clear:
                   print it, keep the paper offline, then delete the file
  --keys-dir DIR   where your private owner keys are kept on this computer
                   (default: a folder called "owner" next to the vault)
  --data-dir DIR   the server's folder, as for "qcoffer serve", whose key signs
                   the first entry of the audit log
                   (default: a folder called "server" next to the vault)
  --config FILE    a settings file (the defaults are used without one)

A vault is set up once. Your owner keys are never replaced: a folder that holds
them, and a vault that has an owner, are refused before anything is written.
`

// runInit runs "qcoffer init". It returns 0 when the vault was set up, 1 when it
// was not (no kit, no owner keys and no rows are then left behind; an empty vault
// file and the server's own folder, made as "qcoffer serve" makes them, may be) or
// when the check afterwards failed, and 2 for a mistake in the command line.
func runInit(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, initUsage) }
	vault := fs.String("vault", "", "")
	kitPath := fs.String("kit", "", "")
	keysDir := fs.String("keys-dir", "", "")
	dataDir := fs.String("data-dir", "", "")
	configFile := fs.String("config", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *vault == "" || *kitPath == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer init: give the vault and the file for the recovery kit")
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer init: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		var err error
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	*keysDir = keysDirFor(*keysDir, *vault)
	if *dataDir == "" {
		*dataDir = filepath.Join(filepath.Dir(*vault), "server")
	}
	if err := checkKitPlace(*kitPath, *keysDir, *dataDir); err != nil {
		return fail("%v", err)
	}

	// Nothing is made until every place is known to be free, so that the owner is
	// never asked to print a kit for a setup that cannot be kept.
	dir, err := openKeysDir(*keysDir, cfg)
	if err != nil {
		return fail("%v", err)
	}
	st, err := store.Open(ctx, *vault, store.Options{BusyTimeout: cfg.Store.BusyTimeout.D()})
	if err != nil {
		return fail("%v", err)
	}
	defer st.Close() //nolint:errcheck // everything that matters was committed as it was written
	where := keys.Where{Store: st, Dir: dir}
	if err := where.CheckFree(ctx); err != nil {
		return fail("%s", setupRefusal(err, *keysDir))
	}
	// The keychain is asked now, while the owner is at the screen and before they
	// are asked to print a kit: a keychain that is locked or refuses is found out
	// here, not after the kit is written.
	plan, err := dir.Plan(ctx)
	if err != nil {
		return fail("nothing was set up. %s", keychainRefusal(err))
	}
	if plan.Fallback != nil {
		_, _ = fmt.Fprintf(stdout, "Note: %v.\nYour owner keys will be kept in files that only you can read. To make this an error instead, set keys.storage to \"keychain\" in the settings file.\n\n", plan.Fallback)
	}
	state, err := server.LoadState(*dataDir, cfg, time.Now())
	if err != nil {
		return fail("%v", err)
	}
	defer state.Close()
	if where.Log, err = audit.New(st, state.Signing, nil); err != nil {
		return fail("%v", err)
	}
	// The setup is the first entry of the log, written before anything is kept. A
	// log that cannot be added to (another server's, or a damaged end) is found
	// now, not after the owner has printed a kit.
	if _, err := st.AuditHead(ctx, state.Signing.VerifyingKey()); err != nil {
		return fail("the audit log in this vault cannot be added to, so nothing was set up: %v", err)
	}

	setup, err := keys.NewSetup(time.Now())
	if err != nil {
		return fail("the keys could not be made: %v", err)
	}
	defer setup.Destroy()
	// The kit is on paper, away from this computer: the fingerprint of the key that
	// signs the audit log goes on it, so that a check of the log later has an anchor
	// that the vault and this computer cannot change.
	setup.Kit().SetAuditKey(state.Signing.VerifyingKey())
	if err := keys.WriteKit(*kitPath, setup.Kit()); err != nil {
		return fail("%v", err)
	}
	// From here until the setup is kept, a kit file is a key that opens nothing.
	// It is taken away again unless the setup went through.
	kept := false
	defer func() {
		if !kept {
			if err := keys.RemoveKit(*kitPath); err != nil {
				_, _ = fmt.Fprintf(stderr, "qcoffer init: %v: it holds a key that was never kept, so delete it yourself\n", err)
			}
		}
	}()

	_, _ = fmt.Fprintf(stdout, "The recovery kit is in %s.\n", *kitPath)
	_, _ = fmt.Fprintln(stdout, "Open it in a browser and print it. Keep the paper offline, for example in a safe. It holds the key that opens everything in this vault if you lose your other keys.")
	if err := confirmKit(ctx, setup, bufio.NewReader(io.LimitReader(stdin, maxAnswerInput)), cfg.Recovery, stdout); err != nil {
		return fail("%v", err)
	}

	if err := setup.Keep(ctx, where); err != nil {
		if keys.KeepsTheKit(err) {
			// The vault holds the setup or may hold it, and the kit is the only copy of
			// the recovery key. It is left where it is, and the message says what to do.
			kept = true
		}
		return fail("%s", setupRefusal(err, *keysDir))
	}
	kept = true

	owner, recovery := setup.Kit().OwnerFingerprint(), setup.Kit().RecoveryFingerprint()
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintln(stdout, "q-coffer is set up.")
	_, _ = fmt.Fprintf(stdout, "  Owner keys:       %s\n", *keysDir)
	if setup.Protection() == keys.InKeychain {
		_, _ = fmt.Fprintln(stdout, "                    The private keys of this computer, wrapped with a key in this computer's keychain: a copy of this folder alone opens nothing.")
		_, _ = fmt.Fprintln(stdout, "                    If you lose that keychain (a new computer, a reset), you lose these keys, and your recovery kit is the way back to your secrets.")
	} else {
		_, _ = fmt.Fprintln(stdout, "                    The private keys of this computer, in files that only you can read. Keep a copy somewhere safe and never share them.")
	}
	_, _ = fmt.Fprintf(stdout, "  Recovery kit:     %s\n", *kitPath)
	_, _ = fmt.Fprintln(stdout, "                    Print it, keep the paper offline, then delete this file.")
	_, _ = fmt.Fprintf(stdout, "  Fingerprints:     owner key %s, recovery key %s, audit-log key %s\n", owner, recovery, setup.Kit().AuditFingerprint())
	_, _ = fmt.Fprintln(stdout, "                    They are on the kit as well, and tell you later which vault it belongs to. \"qcoffer audit verify\" prints the audit-log one for the key it checks with.")
	_, _ = fmt.Fprintln(stdout, "  Break glass:      the break-glass key was split in two and is kept whole nowhere.")
	if state.New {
		_, _ = fmt.Fprintf(stdout, "  Server keys:      made in %s.\n", *dataDir)
		_, _ = fmt.Fprintf(stdout, "                    Copy %s to a place that is not this computer. It is what proves later that the audit log is the one this server wrote.\n", filepath.Join(*dataDir, server.SigningPublicFile))
	}
	_, _ = fmt.Fprintf(stdout, "\nStart the vault with: qcoffer serve --vault %s", *vault)
	if *dataDir != filepath.Join(filepath.Dir(*vault), "server") {
		_, _ = fmt.Fprintf(stdout, " --data-dir %s", *dataDir)
	}
	if *configFile != "" {
		_, _ = fmt.Fprintf(stdout, " --config %s", *configFile)
	}
	_, _ = fmt.Fprintln(stdout)
	return 0
}

// checkKitPlace refuses a place for the recovery kit that is plainly wrong, before
// anything is made: a file that is there, a folder that is not, and the folder
// that holds the owner's keys, which would put the kit that belongs on paper next
// to the keys that belong on this computer.
func checkKitPlace(kit, keysDir, dataDir string) error {
	if _, err := os.Lstat(kit); err == nil {
		return fmt.Errorf("%s exists already, so the recovery kit was not written there; give a path that is not used", kit)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s could not be looked at: %w", kit, err)
	}
	folder, err := filepath.Abs(filepath.Dir(kit))
	if err != nil {
		return fmt.Errorf("%s is not a place a file can go: %w", kit, err)
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return fmt.Errorf("the folder for the recovery kit (%s) is not there; make it first", folder)
	}
	// Links are followed, so that a folder that leads into one of these is found
	// too, and a folder that is not made yet counts by the place it will be made in.
	resolved := resolve(folder)
	for _, k := range []struct{ path, what string }{{keysDir, "your owner keys"}, {dataDir, "the server's keys"}} {
		if rel, err := filepath.Rel(resolve(k.path), resolved); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("the recovery kit must not go in the folder of %s (%s): the kit is for paper, and those keys stay on this computer", k.what, k.path)
		}
	}
	return nil
}

// resolve makes a path absolute and follows the links in the part of it that
// exists, so that two paths to one folder compare equal. What does not exist yet
// is added back as it was written.
func resolve(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	rest := ""
	for p := abs; ; {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return abs
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// setupRefusal says, in plain words, why a setup was not kept.
func setupRefusal(err error, keysDir string) string {
	switch {
	case errors.Is(err, keys.ErrKeysExist):
		return fmt.Sprintf("%s already holds owner keys, so nothing was set up. They belong to the vault that was set up with them: to set up another vault, give another --keys-dir. If a setup stopped half way and you are sure no vault uses them, remove the key files in that folder yourself.", keysDir)
	case errors.Is(err, keys.ErrMemoryExists):
		return fmt.Sprintf("%s holds what an earlier vault had seen of itself (the \"seen\" folder in it), so nothing was set up: a new vault that started with it would find every secret of the old one missing. If that vault is gone for good, run \"qcoffer seen forget --keys-dir %s\" and then set this one up.", keysDir, keysDir)
	case errors.Is(err, store.ErrAlreadySetUp):
		return "this vault was set up already, so nothing was changed. Your owner keys, recovery key and break-glass key cannot be made again."
	case keys.KeepsTheKit(err):
		return err.Error()
	default:
		return fmt.Sprintf("the setup was not kept: %v", err)
	}
}

// confirmKit asks the owner for the end of the recovery key, as printed on the
// kit they saved, until they give it or the tries are used up.
func confirmKit(ctx context.Context, setup *keys.Setup, in *bufio.Reader, r settings.Recovery, stdout io.Writer) error {
	for try := 1; try <= r.ConfirmAttempts; try++ {
		_, _ = fmt.Fprintf(stdout, "\nTo show that you can read it, type the last %d characters of the recovery key, as they are on the kit (try %d of %d): ", r.ConfirmCharacters, try, r.ConfirmAttempts)
		line, err := readLine(ctx, in)
		if err != nil {
			_, _ = fmt.Fprintln(stdout)
			if ctx.Err() != nil {
				return errors.New("stopped, so nothing was set up")
			}
			return errors.New("no answer was given, so nothing was set up")
		}
		if setup.Confirm(line, r.ConfirmCharacters) {
			_, _ = fmt.Fprintln(stdout, "That is right.")
			return nil
		}
		_, _ = fmt.Fprintln(stdout, "That is not the end of the recovery key. Look at the kit again: it is the key's last characters, at the end of the line that starts AGE-SECRET-KEY.")
	}
	return fmt.Errorf("the end of the recovery key was not given right in %d tries, so nothing was set up and the kit file was removed. Run the command again to make a new kit", r.ConfirmAttempts)
}

// readLine reads one line, and gives up when ctx ends, which a blocked read from
// a terminal would not on its own.
func readLine(ctx context.Context, in *bufio.Reader) (string, error) {
	type answer struct {
		line string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		line, err := in.ReadString('\n')
		got <- answer{line, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case a := <-got:
		if a.err != nil && (!errors.Is(a.err, io.EOF) || a.line == "") {
			return "", a.err
		}
		return strings.TrimRight(a.line, "\r\n"), nil
	}
}
