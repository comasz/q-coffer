package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
	"github.com/comasz/q-coffer/internal/keys"
)

// useKeychain gives the commands this keychain, and records the timeout they asked
// for it with.
func useKeychain(t *testing.T, kc keychain.Keychain) *time.Duration {
	t.Helper()
	old := newKeychain
	t.Cleanup(func() { newKeychain = old })
	asked := new(time.Duration)
	newKeychain = func(d time.Duration) keychain.Keychain { *asked = d; return kc }
	return asked
}

// runKeysCmd runs "qcoffer keys ..." and returns what it said.
func runKeysCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code = runWith(ctx, append([]string{"keys"}, args...), io.NopCloser(strings.NewReader("")), &out, &errOut)
	return code, out.String(), errOut.String()
}

func noKeyText(t *testing.T, what string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(s, "AGE-SECRET-KEY") {
			t.Errorf("%s: the output holds a private key", what)
		}
	}
}

func folderNames(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestInitWrapsTheOwnersKeysWithTheKeychainAndTheKeysCheckOut(t *testing.T) {
	kc := keychaintest.New()
	asked := useKeychain(t, kc)
	f := newInitFiles(t, "[keys]\nkeychain_timeout = \"7s\"\n")
	code, out, errOut := setUp(t, f, last(4))
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if *asked != 7*time.Second {
		t.Errorf("the keychain was made with a timeout of %v, the settings say 7s", *asked)
	}
	for _, want := range []string{"wrapped with a key in this computer's keychain", "a copy of this folder alone opens nothing", "your recovery kit is the way back"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Note:") || strings.Contains(out, "Keep a copy somewhere safe") {
		t.Errorf("the output speaks of plain files:\n%s", out)
	}
	if names := folderNames(t, f.keys); len(names) != 1 || names[0] != keys.OwnerWrappedFile {
		t.Fatalf("the keys folder holds %v", names)
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries in the keychain", len(kc.Entries()))
	}
	for _, v := range kc.Entries() {
		noKeyText(t, "init", out, errOut)
		if strings.Contains(out+errOut, v) {
			t.Error("the output holds the key that wraps the owner's keys")
		}
	}
	// The kit and the keys agree, and the keys open through the keychain.
	code, out, errOut = runKeysCmd(t, "check", "--keys-dir", f.keys)
	if code != 0 {
		t.Fatalf("keys check: exit %d: %q %q", code, out, errOut)
	}
	if !strings.Contains(out, "wrapped with a key in this computer's keychain") || !strings.Contains(out, "owner key ") {
		t.Errorf("keys check says:\n%s", out)
	}
	noKeyText(t, "keys check", out, errOut)
	kit := fileText(t, f.kit)
	fp := out[strings.Index(out, "owner key ")+len("owner key "):]
	fp = strings.TrimSpace(strings.SplitN(fp, "\n", 2)[0])
	if !strings.Contains(kit, fp) {
		t.Errorf("the fingerprint %q that keys check prints is not on the kit", fp)
	}
	// The vault is named instead of the folder: the same folder is found.
	if code, out, errOut := runKeysCmd(t, "check", "--vault", f.vault); code != 0 {
		t.Fatalf("keys check --vault: exit %d: %q %q", code, out, errOut)
	}
}

func TestInitWithALockedKeychainStopsBeforeAKitIsWritten(t *testing.T) {
	kc := keychaintest.New()
	kc.Fail(keychaintest.OpSet, errors.New("test-keychain-is-locked"))
	useKeychain(t, kc)
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"nothing was set up", "unlock it", `keys.storage to "file"`} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the error does not say %q:\n%s", want, errOut)
		}
	}
	notAskedToPrint(t, "a locked keychain", out)
	requireNothingSetUp(t, f, "a locked keychain")
	if len(kc.Entries()) != 0 {
		t.Fatalf("the keychain holds %v", kc.Accounts())
	}
}

func TestInitWhereTheKeychainGivesUpSaysToUnlockIt(t *testing.T) {
	kc := keychaintest.New()
	kc.Fail(keychaintest.OpSet, keychain.ErrTimeout)
	useKeychain(t, kc)
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "allow q-coffer when it asks") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	notAskedToPrint(t, "a keychain that gives up", out)
	requireNothingSetUp(t, f, "a keychain that gives up")
}

func TestInitOnAComputerWithNoKeychainKeepsPlainFilesAndSaysWhy(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, last(4)) // the default test computer has none
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"Note: this computer has no keychain that q-coffer can use", "files that only you can read", `"keychain"`, "Keep a copy somewhere safe"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	if names := folderNames(t, f.keys); len(names) != 2 {
		t.Fatalf("the keys folder holds %v", names)
	}
	// The note comes before the kit is written, so that nobody prints a kit first.
	if strings.Index(out, "Note:") > strings.Index(out, "recovery kit is in") {
		t.Errorf("the note about the keychain comes after the kit:\n%s", out)
	}
	if code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys); code != 0 || !strings.Contains(out, "in plain files that only you can read") {
		t.Fatalf("keys check: exit %d: %q %q", code, out, errOut)
	}
}

func TestInitThatMustUseTheKeychainRefusesWhereThereIsNone(t *testing.T) {
	f := newInitFiles(t, "[keys]\nstorage = \"keychain\"\n")
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "no keychain that q-coffer can use") || !strings.Contains(errOut, "nothing was set up") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	notAskedToPrint(t, "a keychain that is required and missing", out)
	requireNothingSetUp(t, f, "a keychain that is required and missing")
}

func TestInitSetToFilesNeverTouchesTheKeychain(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	f := newInitFiles(t, "[keys]\nstorage = \"file\"\n")
	code, out, errOut := setUp(t, f, last(4))
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if len(kc.Calls()) != 0 {
		t.Fatalf("the keychain was used: %v", kc.Calls())
	}
	if strings.Contains(out, "Note:") {
		t.Errorf("a choice was reported as a fallback:\n%s", out)
	}
	if names := folderNames(t, f.keys); len(names) != 2 {
		t.Fatalf("the keys folder holds %v", names)
	}
}

func TestKeysProtectMovesPlainKeysUnderTheKeychainAndSaysWhatItDid(t *testing.T) {
	f := newInitFiles(t, "[keys]\nstorage = \"file\"\n")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	code, checkBefore, _ := runKeysCmd(t, "check", "--keys-dir", f.keys)
	if code != 0 {
		t.Fatal("the plain keys do not check out")
	}
	fpBefore := checkBefore[strings.Index(checkBefore, "owner key "):]

	// A config that lets the keychain be used, and a keychain that works.
	kc := keychaintest.New()
	useKeychain(t, kc)
	cfg := filepath.Join(f.dir, "keys.toml")
	if err := os.WriteFile(cfg, []byte("[keys]\nstorage = \"auto\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runKeysCmd(t, "protect", "--keys-dir", f.keys, "--config", cfg)
	if code != 0 {
		t.Fatalf("protect: exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"now wrapped with a key in this computer's keychain", "overwritten and removed", "a backup made before still holds the plain keys", "recovery kit is the way back"} {
		if !strings.Contains(out, want) {
			t.Errorf("protect does not say %q:\n%s", want, out)
		}
	}
	noKeyText(t, "protect", out, errOut)
	if names := folderNames(t, f.keys); len(names) != 1 || names[0] != keys.OwnerWrappedFile {
		t.Fatalf("the keys folder holds %v", names)
	}
	code, checkAfter, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--config", cfg)
	if code != 0 || !strings.Contains(checkAfter, "wrapped with a key") {
		t.Fatalf("check after protect: exit %d: %q %q", code, checkAfter, errOut)
	}
	if checkAfter[strings.Index(checkAfter, "owner key "):] != fpBefore {
		t.Errorf("the owner key changed in the move:\n%s\n%s", fpBefore, checkAfter)
	}
	// Run again: nothing to do, and said so.
	code, out, _ = runKeysCmd(t, "protect", "--keys-dir", f.keys, "--config", cfg)
	if code != 0 || !strings.Contains(out, "wrapped with a key in this computer's keychain already") {
		t.Fatalf("a second protect: exit %d: %q", code, out)
	}
}

func TestKeysProtectDoesNothingWhenTheSettingsKeepKeysOutOfTheKeychain(t *testing.T) {
	f := newInitFiles(t, "[keys]\nstorage = \"file\"\n")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	kc := keychaintest.New()
	useKeychain(t, kc)
	code, out, errOut := runKeysCmd(t, "protect", "--keys-dir", f.keys, "--config", f.config)
	if code != 1 || !strings.Contains(errOut, "keys.storage") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if len(kc.Calls()) != 0 || len(folderNames(t, f.keys)) != 2 {
		t.Fatal("something was changed")
	}
}

func TestKeysProtectWithNoKeychainOrALockedOneLeavesTheKeysAlone(t *testing.T) {
	f := newInitFiles(t, "[keys]\nstorage = \"file\"\n")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	cfg := filepath.Join(f.dir, "keys.toml")
	if err := os.WriteFile(cfg, []byte("[keys]\nstorage = \"keychain\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, cause := range map[string]error{
		"locked":      errors.New("test-keychain-is-locked"),
		"timed out":   keychain.ErrTimeout,
		"unavailable": keychain.ErrUnavailable,
	} {
		kc := keychaintest.New()
		kc.Fail(keychaintest.OpSet, cause)
		useKeychain(t, kc)
		code, out, errOut := runKeysCmd(t, "protect", "--keys-dir", f.keys, "--config", cfg)
		if code != 1 {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
		if names := folderNames(t, f.keys); len(names) != 2 {
			t.Errorf("%s: the keys folder holds %v", name, names)
		}
		if len(kc.Entries()) != 0 {
			t.Errorf("%s: the keychain holds %v", name, kc.Accounts())
		}
		noKeyText(t, name, out, errOut)
	}
	// The advice is the advice for the error.
	kc := keychaintest.New()
	kc.Fail(keychaintest.OpSet, keychain.ErrTimeout)
	useKeychain(t, kc)
	if _, _, errOut := runKeysCmd(t, "protect", "--keys-dir", f.keys, "--config", cfg); !strings.Contains(errOut, "allow q-coffer when it asks") {
		t.Errorf("a keychain that gave up gives no advice:\n%s", errOut)
	}
}

func TestKeysCheckSaysWhyTheKeysDoNotOpen(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	// The keychain gives up.
	kc.Fail(keychaintest.OpGet, keychain.ErrTimeout)
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys)
	if code != 1 || out != "" || !strings.Contains(errOut, "allow q-coffer when it asks") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	kc.Fail(keychaintest.OpGet, nil)
	// The entry is gone.
	for _, a := range kc.Accounts() {
		kc.Remove(a)
	}
	code, out, errOut = runKeysCmd(t, "check", "--keys-dir", f.keys)
	if code != 1 || out != "" || !strings.Contains(errOut, "is not in this computer's keychain") || !strings.Contains(errOut, "recovery kit") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	noKeyText(t, "check", out, errOut)
}

func TestKeysCommandsNeverMakeAFolder(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nowhere")
	for _, sub := range []string{"check", "protect"} {
		code, out, errOut := runKeysCmd(t, sub, "--keys-dir", missing)
		if code != 1 || !strings.Contains(errOut, "there is no folder") {
			t.Errorf("%s: exit %d: %q %q", sub, code, out, errOut)
		}
		if exists(missing) {
			t.Errorf("%s made the folder", sub)
		}
	}
	empty := t.TempDir()
	if err := os.Chmod(empty, 0o700); err != nil { //nolint:gosec // a folder needs its search bit
		t.Fatal(err)
	}
	for _, sub := range []string{"check", "protect"} {
		code, _, errOut := runKeysCmd(t, sub, "--keys-dir", empty)
		if code != 1 || !strings.Contains(errOut, "no owner keys") {
			t.Errorf("%s on an empty folder: exit %d: %q", sub, code, errOut)
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runKeysCmd(t, "check", "--keys-dir", file); code != 1 || !strings.Contains(errOut, "not a folder") {
		t.Errorf("a file: exit %d: %q", code, errOut)
	}
}

func TestKeysCommandLineMistakesAreExitTwo(t *testing.T) {
	for name, args := range map[string][]string{
		"no subcommand":       {},
		"an unknown one":      {"frobnicate"},
		"no folder or vault":  {"check"},
		"no folder, protect":  {"protect"},
		"an extra argument":   {"check", "--keys-dir", "x", "y"},
		"an unknown flag":     {"check", "--frobnicate"},
		"a flag without text": {"protect", "--keys-dir"},
	} {
		if code, _, _ := runKeysCmd(t, args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"check", "--help"}} {
		if code, _, _ := runKeysCmd(t, args...); code != 0 {
			t.Errorf("%v: exit %d, want 0", args, code)
		}
	}
	// A bad settings file or a bad value is a failure, not a mistake in the command line.
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("[keys]\nstorage = \"cloud\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runKeysCmd(t, "check", "--keys-dir", t.TempDir(), "--config", bad); code != 1 || !strings.Contains(errOut, "keys.storage") {
		t.Errorf("a bad setting: exit %d: %q", code, errOut)
	}
}

func TestTheKeysCommandIsInTheHelp(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"help"}, &out, io.Discard); code != 0 || !strings.Contains(out.String(), "keys ") {
		t.Fatalf("exit %d: %q", code, out.String())
	}
}

func TestAFolderNamedBeatsTheFolderBesideTheVault(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	// A vault whose own folder holds no keys, and the folder that does.
	elsewhere := filepath.Join(t.TempDir(), "vault.db")
	if code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", elsewhere); code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	// And the other way round: the vault alone names the folder next to it.
	if code, _, errOut := runKeysCmd(t, "check", "--vault", elsewhere); code != 1 || !strings.Contains(errOut, "there is no folder") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
}

func TestTheAdviceForAKeychainThatDidNotAnswerIsGivenOnce(t *testing.T) {
	err := keychain.ErrTimeout
	if a := keychainAdvice(err); !strings.Contains(a, "allow q-coffer when it asks") {
		t.Fatalf("%q", a)
	}
	for _, other := range []error{keychain.ErrUnavailable, errors.New("test-other"), nil} {
		if a := keychainAdvice(other); a != "" {
			t.Errorf("advice %q for %v", a, other)
		}
	}
}

func TestTheSettingForStorageIsReadInOnePlace(t *testing.T) {
	for in, want := range map[string]keys.Storage{"auto": keys.StorageAuto, "keychain": keys.StorageKeychain, "file": keys.StorageFile} {
		if got, err := storageFor(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "Auto", "files", "keychain ", "cloud"} {
		if got, err := storageFor(in); err == nil || got != keys.StorageFile {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
}

func TestInitAndTheKeysCommandsLookInTheSameFolderForAVault(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	f := newInitFiles(t, "")
	// No --keys-dir: both name the folder next to the vault.
	args := []string{"init", "--vault", f.vault, "--kit", f.kit, "--data-dir", f.data, "--config", f.config}
	if code, out, errOut := setUpWith(t, f.kit, args, typed(t, f.kit, last(4))); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	if !exists(filepath.Join(f.dir, "owner", keys.OwnerWrappedFile)) {
		t.Fatal("init did not keep the keys in the folder next to the vault")
	}
	if code, out, errOut := runKeysCmd(t, "check", "--vault", f.vault); code != 0 {
		t.Fatalf("keys check --vault: exit %d: %q %q", code, out, errOut)
	}
}

// onVault runs one statement on the vault file as anybody who can write it could.
func onVault(t *testing.T, vault, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+vault+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// lineWith returns the line of text that has want in it, or "".
func lineWith(text, want string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, want) {
			return line
		}
	}
	return ""
}

func TestKeysCheckShowsTheKeysTheOwnerSignedAndTheRecoveryFingerprintIsOnTheKit(t *testing.T) {
	useKeychain(t, keychaintest.New())
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", f.vault)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"each signed by your owner key", "Recovery key:", "Break-glass key:", "the same as on your recovery kit"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	// The recovery key's fingerprint is on the paper: it is what the owner compares.
	recovery := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(lineWith(out, "Recovery key:"), "  Recovery key:"), "(the same as on your recovery kit)"))
	if len(recovery) != 19 || !strings.Contains(fileText(t, f.kit), recovery) {
		t.Errorf("the recovery fingerprint %q is not on the kit", recovery)
	}
	glass := strings.TrimSpace(strings.TrimPrefix(lineWith(out, "Break-glass key:"), "  Break-glass key:"))
	if len(glass) != 19 || glass == recovery {
		t.Errorf("the break-glass fingerprint %q", glass)
	}
	noKeyText(t, "keys check", out, errOut)
	// Only fingerprints: no recipient text is printed.
	if strings.Contains(out, "age1pq1") {
		t.Errorf("a whole key was printed:\n%s", out)
	}
	// The folder next to the vault is found without --keys-dir, and shows the same.
	if f.keys != filepath.Join(f.dir, "owner") {
		t.Fatal("the test's keys are not in the folder next to the vault")
	}
	code, again, errOut := runKeysCmd(t, "check", "--vault", f.vault)
	if code != 0 || errOut != "" || lineWith(again, "Recovery key:") != lineWith(out, "Recovery key:") {
		t.Fatalf("with only --vault: exit %d: %q %q", code, again, errOut)
	}
}

func TestKeysCheckRefusesAVaultWhoseKeyWasReplaced(t *testing.T) {
	for name, c := range map[string]struct {
		damage func(t *testing.T, vault string, other string)
		says   string
		kind   string
	}{
		"the recovery key was replaced": {func(t *testing.T, v, other string) {
			onVault(t, v, `UPDATE public_keys SET recipient = ? WHERE kind = 2`, []byte(other))
		}, "the recovery key in", "Recovery key:"},
		"the break-glass key was replaced": {func(t *testing.T, v, other string) {
			onVault(t, v, `UPDATE public_keys SET recipient = ? WHERE kind = 3`, []byte(other))
		}, "the break-glass key in", "Break-glass key:"},
		"the two keys traded places": {func(t *testing.T, v, _ string) {
			onVault(t, v, `UPDATE public_keys SET kind = 5 - kind WHERE kind IN (2, 3)`)
		}, "is damaged or was changed", "Recovery key:"},
	} {
		useKeychain(t, keychaintest.New())
		f := newInitFiles(t, "")
		if code, out, errOut := setUp(t, f, last(4)); code != 0 {
			t.Fatalf("init: exit %d: %q %q", code, out, errOut)
		}
		other, err := crypto.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		c.damage(t, f.vault, other.Recipient().String())
		other.Destroy()
		code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", f.vault)
		if code != 1 {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
		for _, want := range []string{c.says, "Do not add secrets to this vault"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: the error does not say %q: %q", name, want, errOut)
			}
		}
		// The key that was swapped in is never shown as one the owner signed (a key
		// that is fine may be shown before the damaged one is reached).
		if strings.Contains(out, c.kind) {
			t.Errorf("%s: a fingerprint was shown for a key that is not the owner's:\n%s", name, out)
		}
		noKeyText(t, name, out, errOut)
	}
}

func TestKeysCheckSaysWhenTheOwnerNeverSignedAKey(t *testing.T) {
	useKeychain(t, keychaintest.New())
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	onVault(t, f.vault, `DELETE FROM recipient_records`)
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", f.vault)
	if code != 1 || !strings.Contains(errOut, "was never signed by you") || !strings.Contains(errOut, "Do not add secrets") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if strings.Contains(out, "Recovery key:") {
		t.Errorf("a key nobody signed was shown:\n%s", out)
	}
}

func TestKeysCheckSaysWhenTheVaultIsAnotherOwners(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	mine, theirs := newInitFiles(t, ""), newInitFiles(t, "")
	for _, f := range []initFiles{mine, theirs} {
		if code, out, errOut := setUp(t, f, last(4)); code != 0 {
			t.Fatalf("init: exit %d: %q %q", code, out, errOut)
		}
	}
	// My keys, their vault: not mine, and nothing of it is shown as checked.
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", mine.keys, "--vault", theirs.vault)
	if code != 1 || !strings.Contains(errOut, "not the vault these keys belong to") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if strings.Contains(out, "Recovery key:") {
		t.Errorf("another owner's key was shown:\n%s", out)
	}
}

func TestKeysCheckWithNoVaultFileSaysSoAndMakesNone(t *testing.T) {
	useKeychain(t, keychaintest.New())
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	missing := filepath.Join(t.TempDir(), "vault.db")
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", missing)
	if code != 0 || errOut != "" || !strings.Contains(out, "so the recovery key and the break-glass key were not checked") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("checking the keys made a vault")
	}
	// Without --vault there is nothing to say about one.
	if _, out, _ := runKeysCmd(t, "check", "--keys-dir", f.keys); strings.Contains(out, "vault") {
		t.Errorf("a check with no vault speaks of one:\n%s", out)
	}
}

func TestKeysCheckWillNotOpenAFileThatIsNotAVault(t *testing.T) {
	useKeychain(t, keychaintest.New())
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	notes := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notes, []byte("test-value-not-a-real-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", notes)
	if code != 1 || !strings.Contains(errOut, "not a q-coffer vault") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if got := fileText(t, notes); got != "test-value-not-a-real-secret\n" {
		t.Fatalf("the file was changed: %q", got)
	}
}

func TestKeysCheckSaysWhenTheVaultHoldsNoKeyForARole(t *testing.T) {
	useKeychain(t, keychaintest.New())
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("init: exit %d: %q %q", code, out, errOut)
	}
	onVault(t, f.vault, `DELETE FROM recipient_records WHERE role = 2`)
	onVault(t, f.vault, `DELETE FROM breakglass_shares`)
	onVault(t, f.vault, `DELETE FROM public_keys WHERE kind = 3`)
	code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", f.vault)
	if code != 1 || !strings.Contains(errOut, "holds no break-glass key") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
}

// A second owner key, or an owner key with another recipient, is not the vault
// these keys belong to, even if every record still checks.
func TestKeysCheckSaysWhenTheVaultsOwnerRowIsNotTheFoldersKey(t *testing.T) {
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	otherSigning, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer otherSigning.Destroy()
	for name, damage := range map[string]func(t *testing.T, vault string){
		"another recipient": func(t *testing.T, vault string) {
			onVault(t, vault, `UPDATE public_keys SET recipient = ? WHERE kind = 1`, []byte(other.Recipient().String()))
		},
		"another signing key": func(t *testing.T, vault string) {
			onVault(t, vault, `UPDATE public_keys SET verifying_key = ? WHERE kind = 1`, otherSigning.VerifyingKey().Bytes())
		},
		"a second owner key": func(t *testing.T, vault string) {
			// Made later than the real one, so that it is not the first row anybody reads.
			onVault(t, vault, `INSERT INTO public_keys (id, kind, verifying_key, recipient, created_at) VALUES (?, 1, ?, ?, 4102444800)`,
				bytes.Repeat([]byte{9}, 16), otherSigning.VerifyingKey().Bytes(), []byte(other.Recipient().String()))
		},
		"no owner key": func(t *testing.T, vault string) {
			onVault(t, vault, `DELETE FROM public_keys WHERE kind = 1`)
		},
	} {
		useKeychain(t, keychaintest.New())
		f := newInitFiles(t, "")
		if code, out, errOut := setUp(t, f, last(4)); code != 0 {
			t.Fatalf("init: exit %d: %q %q", code, out, errOut)
		}
		damage(t, f.vault)
		code, out, errOut := runKeysCmd(t, "check", "--keys-dir", f.keys, "--vault", f.vault)
		if code != 1 || !strings.Contains(errOut, "not the vault these keys belong to") {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
}
