package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
