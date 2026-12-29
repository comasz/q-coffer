package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

func (f initFiles) seenDir() string { return filepath.Join(f.keys, seen.FolderName) }

// seenFiles are the files of what this computer has seen.
func (f initFiles) seenFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.seenDir())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// rememberAs makes this computer remember a secret at a later version than the
// vault shows, as it would after the vault was shown at that version once.
func (f initFiles) rememberAs(t *testing.T, name string, number int) store.ID {
	t.Helper()
	id := f.open(t, name).ID
	mem, err := seen.Open(f.seenDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.Observe(seen.ID(id), number, crypto.ItemDigest{9}); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f initFiles) seenCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runWithInput(t, strings.NewReader(""), append([]string{"seen"}, args...)...)
}

func (f initFiles) removeItem(t *testing.T, id store.ID) {
	t.Helper()
	for _, q := range []string{`DELETE FROM item_records WHERE item_id = ?`, `DELETE FROM item_versions WHERE item_id = ?`, `DELETE FROM items WHERE id = ?`} {
		onVault(t, f.vault, q, id[:])
	}
}

func TestAddAndLsWriteDownWhatTheVaultShowsAndSayNothingAboutIt(t *testing.T) {
	f := readyVault(t, "")
	if code, out, errOut := f.add(t, cliName, cliValue); code != 0 || strings.Contains(out, "starting point") || errOut != "" {
		t.Fatalf("add: exit %d: %q %q", code, out, errOut)
	}
	if files := f.seenFiles(t); len(files) != 1 {
		t.Fatalf("what was seen: %v", files)
	}
	// The next command compares, and finds the vault as it was.
	code, out, errOut := f.ls(t)
	if code != 0 || errOut != "" || strings.Contains(out, "starting point") || !strings.Contains(out, cliName) {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	// What is kept is not private information, and is not in the vault.
	requireNoPlaintext(t, f, "after ls")
	for _, name := range f.seenFiles(t) {
		if strings.Contains(name, "TEST_NAME") {
			t.Errorf("the file name %q holds the secret's name", name)
		}
	}
	if folder, err := os.Stat(f.seenDir()); err != nil || folder.Mode().Perm()&0o077 != 0 && !isWindows() {
		t.Errorf("the folder is not private: %v %v", folder, err)
	}
}

func isWindows() bool { return filepath.Separator == '\\' }

func TestLsNoticesAVaultThatShowsAnOlderVersion(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	id := f.rememberAs(t, cliName, 2) // this computer has seen version 2; the vault shows 1

	code, out, errOut := f.ls(t)
	if code != 1 {
		t.Errorf("exit %d for a vault that shows an older version", code)
	}
	for _, want := range []string{"item " + id.String(), "older version", "version 1", "version 2", "qcoffer seen forget --vault " + f.vault, "Do not use these secrets"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
	// The one that is not older is listed; the older one is not, and no value or
	// name is in what was said about it.
	if !strings.Contains(out, "OTHER_NAME") || strings.Contains(out, cliName) || strings.Contains(errOut, cliName) {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
	}
	for _, text := range []string{"test-value", "test-note", "TEST_NAME"} {
		if strings.Contains(out+errOut, text) {
			t.Errorf("the output holds %q", text)
		}
	}
	// Nothing is added to a vault that shows this.
	before := f.itemCount(t)
	code, out, errOut = f.add(t, "NEW_NAME", "test-value-new")
	if code != 1 || !strings.Contains(errOut, "do not match what this computer has seen") || !strings.Contains(errOut, `qcoffer ls --vault `+f.vault) {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before {
		t.Error("a secret was added to a vault that shows an older version")
	}
}

func TestLsNoticesASecretThatTheVaultNoLongerShows(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	if code, _, errOut := f.ls(t); code != 0 {
		t.Fatalf("setup: %s", errOut)
	}
	id := f.open(t, cliName).ID
	f.removeItem(t, id)

	code, out, errOut := f.ls(t)
	if code != 1 || !strings.Contains(errOut, "item "+id.String()) || !strings.Contains(errOut, "no longer shows a secret that this computer has seen") ||
		!strings.Contains(errOut, "qcoffer seen forget") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if !strings.Contains(out, "OTHER_NAME") {
		t.Errorf("the one that is still there is not listed:\n%s", out)
	}
	if code, _, _ := f.add(t, "NEW_NAME", "test-value-new"); code != 1 {
		t.Errorf("add exit %d for a vault that lost a secret", code)
	}
}

// What the owner does after restoring a vault on purpose.
func TestSeenForgetStartsTheMemoryAfresh(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.rememberAs(t, cliName, 5)
	if code, _, _ := f.ls(t); code != 1 {
		t.Fatalf("setup: exit %d", code)
	}

	code, out, errOut := f.seenCmd(t, "forget", "--vault", f.vault)
	if code != 0 || errOut != "" || !strings.Contains(out, "Forgot what this computer had seen of 1 secret(s)") || !strings.Contains(out, "on trust") {
		t.Fatalf("forget: exit %d: %q %q", code, out, errOut)
	}
	if files := f.seenFiles(t); len(files) != 0 {
		t.Errorf("the memory still holds %v", files)
	}
	// The vault and the keys are as they were.
	if f.itemCount(t) != 1 {
		t.Error("forgetting changed the vault")
	}
	// The next look takes the vault as it is, says so, and from then on compares.
	code, out, errOut = f.ls(t)
	if code != 0 || errOut != "" || !strings.Contains(out, "starting point") || !strings.Contains(out, cliName) {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	code, out, errOut = f.ls(t)
	if code != 0 || errOut != "" || strings.Contains(out, "starting point") {
		t.Errorf("the second ls: exit %d: %q %q", code, out, errOut)
	}
	if files := f.seenFiles(t); len(files) != 1 {
		t.Errorf("what was seen after: %v", files)
	}
	// And a vault that shows less is noticed again.
	f.rememberAs(t, cliName, 7)
	if code, _, _ := f.ls(t); code != 1 {
		t.Errorf("exit %d after the memory was learned again", code)
	}
}

func TestAnAddToAVaultThatThisComputerHasNotSeenSaysSo(t *testing.T) {
	f := readyVault(t, "")
	if code, out, _ := f.add(t, "FIRST", "test-value-first"); code != 0 || strings.Contains(out, "starting point") {
		t.Fatalf("the first add: exit %d: %q", code, out)
	}
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := f.add(t, "SECOND", "test-value-second")
	if code != 0 || errOut != "" || !strings.Contains(out, "Added SECOND") || !strings.Contains(out, "starting point") {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if code, out, _ := f.add(t, "THIRD", "test-value-third"); code != 0 || strings.Contains(out, "starting point") {
		t.Errorf("a third add: exit %d: %q", code, out)
	}
}

func TestAnEmptyVaultIsNotAFirstLook(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := f.ls(t)
	if code != 0 || errOut != "" || strings.Contains(out, "starting point") || !strings.Contains(out, "no secrets in this vault yet") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if files := f.seenFiles(t); len(files) != 0 {
		t.Errorf("an empty vault left %v", files)
	}
}

// A memory that does not read is not guessed at and not skipped.
func TestADamagedMemoryStopsEveryCommandThatNeedsIt(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	if err := os.WriteFile(filepath.Join(f.seenDir(), "notes.txt"), []byte("test-note-not-a-real-note"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.itemCount(t)
	for name, run := range map[string]func() (int, string, string){
		"ls":  func() (int, string, string) { return f.ls(t) },
		"add": func() (int, string, string) { return f.add(t, "NEW_NAME", "test-value-new") },
	} {
		code, out, errOut := run()
		if code != 1 || !strings.Contains(errOut, "damaged") || !strings.Contains(errOut, "qcoffer seen forget --keys-dir "+f.keys) || strings.Contains(out+errOut, "test-value") {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	if f.itemCount(t) != before {
		t.Error("something was added with a damaged memory")
	}
	// Forgetting is the way out, and does not take a file that is not its own.
	code, out, errOut := f.seenCmd(t, "forget", "--keys-dir", f.keys)
	if code != 1 || !strings.Contains(out, "Forgot") || !strings.Contains(errOut, "left alone") || !strings.Contains(errOut, "notes.txt") {
		t.Errorf("forget: exit %d: %q %q", code, out, errOut)
	}
	if err := os.Remove(filepath.Join(f.seenDir(), "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := f.ls(t); code != 0 || !strings.Contains(out, cliName) {
		t.Errorf("ls after: exit %d: %q %q", code, out, errOut)
	}
}

// A computer that cannot write down what the vault shows would let an older vault
// pass at the next look, so it says so. A secret that was kept is still reported
// as kept.
func TestACommandThatCannotWriteDownWhatItSawFailsAndSaysWhatWasKept(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "FIRST_NAME", "test-value-first")
	if code, _, errOut := f.ls(t); code != 0 {
		t.Fatalf("setup: %s", errOut)
	}
	if err := os.Chmod(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed

	// Everything in the vault was seen already, so a list writes nothing and works;
	// an add makes a new secret, which has to be written down.
	if code, _, errOut := f.ls(t); code != 0 {
		t.Errorf("ls: exit %d: %s", code, errOut)
	}
	before := f.itemCount(t)
	code, out, errOut := f.add(t, "SECOND_NAME", "test-value-second")
	if code != 1 || !strings.Contains(out, "Added SECOND_NAME") || !strings.Contains(errOut, "was kept in the vault, but") ||
		!strings.Contains(errOut, "could not write down what the vault shows") || !strings.Contains(errOut, `"seen" folder`) {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before+1 {
		t.Error("the secret was not kept")
	}
	// The list now meets a secret it has not written down, and says it cannot.
	code, out, errOut = f.ls(t)
	if code != 1 || strings.Contains(out, "SECOND_NAME") || !strings.Contains(errOut, "could not write down what the vault shows") {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
}

// An add that cannot even read the vault into its memory has added nothing, and
// does not say it has.
func TestAnAddThatFailsBeforeTheSecretIsMadeDoesNotSayItAdded(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "FIRST_NAME", "test-value-first")
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	// An empty memory that cannot be written: the list that an add starts with has
	// a secret to write down, and cannot.
	if err := os.Mkdir(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed
	before := f.itemCount(t)
	code, out, errOut := f.add(t, "SECOND_NAME", "test-value-second")
	if code != 1 || strings.Contains(out, "Added") || !strings.Contains(errOut, "could not write down what the vault shows") || strings.Contains(errOut, "was kept in the vault") {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before {
		t.Error("a secret was added")
	}
}

// The memory of an old vault must not be the starting point of a new one: it would
// find every secret of the old vault missing.
func TestInitStopsInAFolderThatHoldsWhatAnEarlierVaultHadSeen(t *testing.T) {
	f := newInitFiles(t, "")
	if err := os.MkdirAll(f.seenDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(f.seenDir(), "0102030405060708090a0b0c0d0e0f10-2")
	if err := os.WriteFile(old, []byte("test-not-a-real-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "had seen of itself") || !strings.Contains(errOut, "qcoffer seen forget --keys-dir "+f.keys) {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	notAskedToPrint(t, "a folder with a memory", out)
	if exists(f.kit) {
		t.Error("a refused setup wrote the kit")
	}
	if !exists(old) {
		t.Error("a refused setup removed the memory")
	}
	entries, _ := os.ReadDir(f.keys)
	if len(entries) != 1 {
		t.Errorf("a refused setup wrote keys: %v", entries)
	}
	// Forgetting is the owner's to do, and then the vault can be set up.
	if code, _, errOut := runWithInput(t, strings.NewReader(""), "seen", "forget", "--keys-dir", f.keys); code != 0 {
		t.Fatal(errOut)
	}
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("after forgetting: exit %d: %q %q", code, out, errOut)
	}
}

func TestSeenForgetOfNothingSaysSo(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := f.seenCmd(t, "forget", "--vault", f.vault)
	if code != 0 || errOut != "" || !strings.Contains(out, "had seen nothing") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
}

func TestSeenForgetNeedsTheFolderOfTheKeys(t *testing.T) {
	f := readyVault(t, "")
	gone := filepath.Join(f.dir, "no-such-folder")
	code, _, errOut := f.seenCmd(t, "forget", "--keys-dir", gone)
	if code != 1 || !strings.Contains(errOut, "there is no folder") {
		t.Errorf("exit %d: %q", code, errOut)
	}
	if _, err := os.Stat(gone); err == nil {
		t.Error("forget made a folder")
	}
	file := filepath.Join(f.dir, "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := f.seenCmd(t, "forget", "--keys-dir", file); code != 1 || !strings.Contains(errOut, "is not a folder") {
		t.Errorf("a file: exit %d: %q", code, errOut)
	}
}

func TestSeenForgetNeverTouchesTheKeysOrTheVault(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	vaultBefore, keysBefore := fileText(t, f.vault), ""
	entries, err := os.ReadDir(f.keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			keysBefore += e.Name() + ":" + fileText(t, filepath.Join(f.keys, e.Name())) + "\n"
		}
	}
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	keysAfter := ""
	entries, _ = os.ReadDir(f.keys)
	for _, e := range entries {
		if !e.IsDir() {
			keysAfter += e.Name() + ":" + fileText(t, filepath.Join(f.keys, e.Name())) + "\n"
		}
	}
	if keysAfter != keysBefore {
		t.Error("forget changed the owner's keys")
	}
	if fileText(t, f.vault) != vaultBefore {
		t.Error("forget changed the vault")
	}
}

func TestSeenCommandLineMistakes(t *testing.T) {
	f := readyVault(t, "")
	for name, args := range map[string][]string{
		"nothing":                      {},
		"another command":              {"remember"},
		"another command with a vault": {"remember", "--vault", f.vault},
		"no folder, no vault":          {"forget"},
		"a stray word":                 {"forget", "--vault", f.vault, "extra"},
		"a flag that is not":           {"forget", "--vault", f.vault, "--all"},
	} {
		if code, _, _ := f.seenCmd(t, args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	for _, help := range []string{"help", "--help", "-h"} {
		if code, out, _ := f.seenCmd(t, help); code != 0 || !strings.Contains(out, "qcoffer seen forget") {
			t.Errorf("%s: exit %d: %q", help, code, out)
		}
	}
	if code, out, _ := f.seenCmd(t, "forget", "--help"); code != 0 || out != "" {
		t.Errorf("forget --help: exit %d: %q", code, out)
	}
	// A word that is not a command does nothing, whatever follows it.
	if files := f.seenFiles(t); len(files) != 0 {
		t.Errorf("a mistake in the command line changed the memory: %v", files)
	}
	// A word that is not a command does nothing, whatever follows it: it is a
	// vault with a memory that must still be there.
	if code, _, errOut := f.add(t, cliName, cliValue); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, _ := f.seenCmd(t, "remember", "--vault", f.vault); code != 2 {
		t.Errorf("exit %d", code)
	}
	if files := f.seenFiles(t); len(files) != 1 {
		t.Errorf("a mistake in the command line changed the memory: %v", files)
	}
	// The command is in the list of commands.
	if code, out, _ := runWithInput(t, strings.NewReader(""), "help"); code != 0 || !strings.Contains(out, "seen ") {
		t.Errorf("help does not list seen: %q", out)
	}
}
