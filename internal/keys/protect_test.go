package keys

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
)

// plainKeys makes a folder that holds plain owner keys, as an earlier version
// made them, and has a keychain.
func plainKeys(t *testing.T, storage Storage) (*Dir, *keychaintest.Fake, *Owner) {
	t.Helper()
	d, kc := newWrapped(t, storage)
	o := newOwner(t)
	if err := d.savePlain(o, madeAt); err != nil {
		t.Fatal(err)
	}
	return d, kc, o
}

// snapshot reads every file in the folder.
func snapshot(t *testing.T, d *Dir) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, n := range folderEntries(t, d) {
		out[n] = readFile(t, filepath.Join(d.Path(), n))
	}
	return out
}

func sameSnapshot(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func requireUntouched(t *testing.T, d *Dir, kc *keychaintest.Fake, before map[string][]byte, what string) {
	t.Helper()
	if !sameSnapshot(before, snapshot(t, d)) {
		t.Fatalf("%s: the folder changed: %v", what, folderEntries(t, d))
	}
	if len(kc.Entries()) != 0 {
		t.Fatalf("%s: the keychain holds %v", what, kc.Accounts())
	}
}

func TestPlainKeysAreMovedUnderTheKeychainAndTheKeysAreTheSame(t *testing.T) {
	d, kc, o := plainKeys(t, StorageAuto)
	moved, err := d.Protect(bg)
	if err != nil || !moved {
		t.Fatalf("%v %v", moved, err)
	}
	if names := folderEntries(t, d); len(names) != 1 || names[0] != OwnerWrappedFile {
		t.Fatalf("the folder holds %v", names)
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries", len(kc.Entries()))
	}
	got, err := d.LoadOwner(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if !sameKeys(got, o) {
		t.Fatal("the keys changed in the move")
	}
	seedBefore, _ := o.Signing.Export()
	seedAfter, _ := got.Signing.Export()
	textBefore, _ := o.Identity.Export()
	textAfter, _ := got.Identity.Export()
	if !bytes.Equal(seedBefore, seedAfter) || !bytes.Equal(textBefore, textAfter) {
		t.Fatal("the private keys are not the same")
	}
	// A second run has nothing to do and touches nothing.
	calls := len(kc.Calls())
	if moved, err := d.Protect(bg); err != nil || moved {
		t.Fatalf("a second run: %v %v", moved, err)
	}
	if len(kc.Calls()) != calls {
		t.Fatal("a second run used the keychain")
	}
}

func TestThePlainFilesAreOverwrittenBeforeTheyAreRemoved(t *testing.T) {
	d, _, _ := plainKeys(t, StorageKeychain)
	sizes := map[string]int{}
	seen := map[string]bool{}
	old := removeKeyFile
	t.Cleanup(func() { removeKeyFile = old })
	removeKeyFile = func(path string) error {
		b := readFile(t, path)
		sizes[filepath.Base(path)] = len(b)
		seen[filepath.Base(path)] = len(b) > 0 && bytes.Equal(b, make([]byte, len(b)))
		return old(path)
	}
	if _, err := d.Protect(bg); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		if !seen[name] || sizes[name] == 0 {
			t.Errorf("%s was removed without being overwritten first (size %d)", name, sizes[name])
		}
	}
	if sizes[OwnerSigningFile] != crypto.SigningKeySize {
		t.Errorf("the signing key file was overwritten at %d bytes", sizes[OwnerSigningFile])
	}
}

func TestAMoveThatCannotWrapLeavesThePlainKeysAlone(t *testing.T) {
	boom := errors.New("test-keychain-is-locked")
	for name, setup := range map[string]func(*keychaintest.Fake){
		"locked":      func(f *keychaintest.Fake) { f.Fail(keychaintest.OpSet, boom) },
		"unreadable":  func(f *keychaintest.Fake) { f.Fail(keychaintest.OpGet, boom) },
		"timed out":   func(f *keychaintest.Fake) { f.Fail(keychaintest.OpSet, keychain.ErrTimeout) },
		"unavailable": (*keychaintest.Fake).Unavailable,
		"half a key": func(f *keychaintest.Fake) {
			f.After = func(op keychaintest.Op, account string) error {
				if op == keychaintest.OpSet {
					f.Put(account, f.Entries()[account][:40])
				}
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, kc, _ := plainKeys(t, StorageKeychain)
			before := snapshot(t, d)
			setup(kc)
			moved, err := d.Protect(bg)
			if err == nil || moved {
				t.Fatalf("%v %v", moved, err)
			}
			requireUntouched(t, d, kc, before, name)
			// The keys still open.
			if o, err := d.LoadOwner(bg); err != nil {
				t.Fatalf("the plain keys do not open any more: %v", err)
			} else {
				o.Destroy()
			}
		})
	}
}

func TestAMoveWhoseWrappedKeysDoNotOpenAgainTakesWhatItMadeBackAndKeepsThePlainKeys(t *testing.T) {
	boom := errors.New("test-keychain-went-away")
	d, kc, _ := plainKeys(t, StorageKeychain)
	before := snapshot(t, d)
	var gets atomic.Int32
	kc.Before = func(_ context.Context, op keychaintest.Op, _ string) error {
		// The first read is the check made while saving; the second is the one that
		// opens the wrapped keys again.
		if op == keychaintest.OpGet && gets.Add(1) == 2 {
			return boom
		}
		return nil
	}
	moved, err := d.Protect(bg)
	if !errors.Is(err, boom) || moved {
		t.Fatalf("%v %v", moved, err)
	}
	requireUntouched(t, d, kc, before, "the second read failed")
}

func TestAMoveWhoseWrappedKeysOpenAsOtherKeysIsRefused(t *testing.T) {
	d, kc, _ := plainKeys(t, StorageKeychain)
	before := snapshot(t, d)
	other, err := NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	// Right after the wrapped file is linked into place, it becomes another owner's
	// keys, sealed to the same key: it opens, and it is not what was moved.
	old := syncFolder
	t.Cleanup(func() { syncFolder = old })
	swapped := false
	syncFolder = func(dir string) error {
		if !swapped {
			swapped = true
			path := filepath.Join(dir, OwnerWrappedFile)
			b := readFile(t, path)
			var id keyID
			copy(id[:], b[2:18])
			device, err := crypto.ParseIdentity([]byte(kc.Entries()[id.account()]))
			if err != nil {
				t.Error(err)
				return nil
			}
			defer device.Destroy()
			bundle, _ := marshalBundle(other)
			sealed, err := crypto.Seal(bundle, []crypto.Recipient{device.Recipient()}, wrapLimits)
			if err != nil {
				t.Error(err)
				return nil
			}
			if err := os.WriteFile(path, marshalWrapped(id, sealed), 0o600); err != nil {
				t.Error(err)
			}
		}
		return old(dir)
	}
	moved, err := d.Protect(bg)
	if err == nil || moved || !strings.Contains(err.Error(), "other keys") {
		t.Fatalf("%v %v", moved, err)
	}
	requireUntouched(t, d, kc, before, "the wrapped keys were other keys")
}

func TestAMoveThatIsStoppedBeforeTheKeysAreWrappedTakesItsEntryBack(t *testing.T) {
	d, kc, _ := plainKeys(t, StorageKeychain)
	before := snapshot(t, d)
	ctx, cancel := context.WithCancel(bg)
	kc.After = func(op keychaintest.Op, _ string) error {
		if op == keychaintest.OpSet {
			cancel()
		}
		return nil
	}
	if moved, err := d.Protect(ctx); err == nil || moved {
		t.Fatalf("%v %v", moved, err)
	}
	requireUntouched(t, d, kc, before, "a stopped move")
}

func TestAMoveThatIsStoppedAfterTheKeysAreSafeInBothPlacesFinishes(t *testing.T) {
	d, kc, o := plainKeys(t, StorageKeychain)
	ctx, cancel := context.WithCancel(bg)
	var gets atomic.Int32
	kc.After = func(op keychaintest.Op, _ string) error {
		if op == keychaintest.OpGet && gets.Add(1) == 2 {
			cancel() // Ctrl-C just after the wrapped keys opened
		}
		return nil
	}
	moved, err := d.Protect(ctx)
	if err != nil || !moved {
		t.Fatalf("%v %v", moved, err)
	}
	if names := folderEntries(t, d); len(names) != 1 || names[0] != OwnerWrappedFile {
		t.Fatalf("the move was left half done: %v", names)
	}
	got, err := d.LoadOwner(bg)
	if err != nil || !sameKeys(got, o) {
		t.Fatalf("%v", err)
	}
	got.Destroy()
}

// A move that stops while the plain files are being removed leaves keys in both
// forms, which opens nothing until the move is run again, and which that run
// finishes.
func TestAMoveThatStopsWhileRemovingIsFinishedByRunningItAgain(t *testing.T) {
	for name, failAt := range map[string]int{"the first removal fails": 1, "the second removal fails": 2} {
		t.Run(name, func(t *testing.T) {
			d, kc, o := plainKeys(t, StorageKeychain)
			old := removeKeyFile
			t.Cleanup(func() { removeKeyFile = old })
			calls := 0
			removeKeyFile = func(path string) error {
				calls++
				if calls == failAt {
					return errors.New("test-no-permission")
				}
				return old(path)
			}
			moved, err := d.Protect(bg)
			if err == nil || !strings.Contains(err.Error(), "run the move again") {
				t.Fatalf("%v %v", moved, err)
			}
			if _, err := d.LoadOwner(bg); !errors.Is(err, ErrBothKinds) {
				t.Fatalf("keys that are kept twice: %v", err)
			}
			removeKeyFile = old
			moved, err = d.Protect(bg)
			if err != nil || !moved {
				t.Fatalf("the second run: %v %v", moved, err)
			}
			if names := folderEntries(t, d); len(names) != 1 || names[0] != OwnerWrappedFile {
				t.Fatalf("the folder holds %v", names)
			}
			got, err := d.LoadOwner(bg)
			if err != nil || !sameKeys(got, o) {
				t.Fatalf("%v", err)
			}
			got.Destroy()
			if len(kc.Entries()) != 1 {
				t.Fatalf("%d entries", len(kc.Entries()))
			}
		})
	}
}

func TestAPlainFileLeftOverThatHoldsOtherKeysIsNeverRemoved(t *testing.T) {
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		t.Run(name, func(t *testing.T) {
			d, kc, _ := plainKeys(t, StorageKeychain)
			if _, err := d.Protect(bg); err != nil {
				t.Fatal(err)
			}
			other := newOwner(t)
			// Put another owner's file where a leftover would be.
			stray := newDirAt(t, d)
			if err := stray.savePlain(other, madeAt); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(stray.Path(), name), filepath.Join(d.Path(), name)); err != nil {
				t.Fatal(err)
			}
			keep := readFile(t, filepath.Join(d.Path(), name))
			moved, err := d.Protect(bg)
			if err == nil || moved || !strings.Contains(err.Error(), "left alone") {
				t.Fatalf("%v %v", moved, err)
			}
			if !bytes.Equal(keep, readFile(t, filepath.Join(d.Path(), name))) {
				t.Fatal("a file with other keys was changed")
			}
			if len(kc.Entries()) != 1 {
				t.Fatalf("%d entries", len(kc.Entries()))
			}
		})
	}
}

// newDirAt makes a second, separate folder that uses the same keychain.
func newDirAt(t *testing.T, like *Dir) *Dir {
	t.Helper()
	d, err := OpenDir(filepath.Join(t.TempDir(), "stray"), WithKeychain(like.keychain, StorageFile))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWhatIsLeftOverIsOnlyRemovedWhenItIsTheSameOrAlreadyOverwritten(t *testing.T) {
	garbage := map[string][]byte{
		"text":       []byte("test-not-a-key"),
		"empty":      {},
		"half a key": []byte("AGE-SECRET-KEY-PQ-1"),
	}
	for what, content := range garbage {
		for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
			d, _, _ := plainKeys(t, StorageKeychain)
			if _, err := d.Protect(bg); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(d.Path(), name)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if moved, err := d.Protect(bg); err == nil || moved {
				t.Errorf("%s as %s: %v %v", what, name, moved, err)
			}
			if !bytes.Equal(readFile(t, path), content) {
				t.Errorf("%s as %s was changed", what, name)
			}
		}
	}
	// Overwritten with zeros, as a move that stopped between the two steps leaves it.
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		d, _, _ := plainKeys(t, StorageKeychain)
		if _, err := d.Protect(bg); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(d.Path(), name)
		if err := os.WriteFile(path, make([]byte, 77), 0o600); err != nil {
			t.Fatal(err)
		}
		if moved, err := d.Protect(bg); err != nil || !moved {
			t.Errorf("zeros as %s: %v %v", name, moved, err)
		}
		if exists(path) {
			t.Errorf("zeros as %s were not removed", name)
		}
	}
}

func TestLeftoverPlainFilesAreNotTouchedWhenTheWrappedKeysDoNotOpen(t *testing.T) {
	d, kc, o := plainKeys(t, StorageKeychain)
	if _, err := d.Protect(bg); err != nil {
		t.Fatal(err)
	}
	// Put the plain keys back, as a stopped move leaves them, and lose the key.
	if err := d.savePlain(o, madeAt); err != nil {
		t.Fatal(err)
	}
	for _, a := range kc.Accounts() {
		kc.Remove(a)
	}
	before := snapshot(t, d)
	moved, err := d.Protect(bg)
	if !errors.Is(err, ErrDeviceKeyMissing) || moved {
		t.Fatalf("%v %v", moved, err)
	}
	if !sameSnapshot(before, snapshot(t, d)) {
		t.Fatal("the plain files, now the only copy, were touched")
	}
}

func TestALeftoverThatIsALinkIsNotWrittenThrough(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on this system")
	}
	d, _, _ := plainKeys(t, StorageKeychain)
	if _, err := d.Protect(bg); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(target, []byte("test-precious-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(d.Path(), OwnerIdentityFile)); err != nil {
		t.Fatal(err)
	}
	if moved, err := d.Protect(bg); err == nil || moved {
		t.Fatalf("%v %v", moved, err)
	}
	if string(readFile(t, target)) != "test-precious-file" {
		t.Fatal("a file was overwritten through a link")
	}
	// And the wipe itself does not follow a link either.
	wipe(filepath.Join(d.Path(), OwnerIdentityFile))
	if string(readFile(t, target)) != "test-precious-file" {
		t.Fatal("wipe wrote through a link")
	}
}

func TestAMoveRefusesWhatItCannotDo(t *testing.T) {
	// No keys at all.
	d, _ := newWrapped(t, StorageKeychain)
	if moved, err := d.Protect(bg); !errors.Is(err, ErrNoOwnerKeys) || moved {
		t.Fatalf("no keys: %v %v", moved, err)
	}
	// The settings keep the keys out of the keychain.
	d, kc, _ := plainKeys(t, StorageFile)
	before := snapshot(t, d)
	if moved, err := d.Protect(bg); !errors.Is(err, ErrStorageIsFile) || moved {
		t.Fatalf("files: %v %v", moved, err)
	}
	requireUntouched(t, d, kc, before, "storage file")
	if len(kc.Calls()) != 0 {
		t.Fatal("the keychain was used")
	}
	// No keychain was given.
	bare, err := OpenDir(filepath.Join(t.TempDir(), "owner"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bare.savePlain(newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if moved, err := bare.Protect(bg); !errors.Is(err, keychain.ErrUnavailable) || moved {
		t.Fatalf("no keychain: %v %v", moved, err)
	}
	// Half a pair is not moved.
	half, kc2, _ := plainKeys(t, StorageKeychain)
	if err := os.Remove(filepath.Join(half.Path(), OwnerSigningFile)); err != nil {
		t.Fatal(err)
	}
	if moved, err := half.Protect(bg); err == nil || moved {
		t.Fatalf("half a pair: %v %v", moved, err)
	}
	if len(kc2.Entries()) != 0 {
		t.Fatal("an entry was made for half a pair")
	}
	// A keychain that is locked and a computer with none are not told apart from
	// a refusal: the keys stay where they are.
	d3, kc3, _ := plainKeys(t, StorageAuto)
	kc3.Unavailable()
	if moved, err := d3.Protect(bg); !errors.Is(err, keychain.ErrUnavailable) || moved {
		t.Fatalf("auto with none: %v %v", moved, err)
	}
	if names := folderEntries(t, d3); len(names) != 2 {
		t.Fatalf("%v", names)
	}
}

func TestPlainFilesOtherUsersCanReadAreMadePrivateBeforeTheyAreWrapped(t *testing.T) {
	noMode(t)
	d, _, o := plainKeys(t, StorageKeychain)
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		if err := os.Chmod(filepath.Join(d.Path(), name), 0o644); err != nil { //nolint:gosec // the point of the test
			t.Fatal(err)
		}
	}
	if moved, err := d.Protect(bg); err != nil || !moved {
		t.Fatalf("%v %v", moved, err)
	}
	got, err := d.LoadOwner(bg)
	if err != nil || !sameKeys(got, o) {
		t.Fatalf("%v", err)
	}
	got.Destroy()
}

func TestOnlyWhatTheMoveMadeIsTakenBackAfterAFailedCheck(t *testing.T) {
	// Another vault's entry, in the same keychain, is never touched by a move that
	// fails.
	d, kc, _ := plainKeys(t, StorageKeychain)
	kc.Put("owner-keys-"+strings.Repeat("2", 32), "test-another-vaults-entry")
	kc.Fail(keychaintest.OpDelete, nil)
	var gets atomic.Int32
	kc.Before = func(_ context.Context, op keychaintest.Op, _ string) error {
		if op == keychaintest.OpGet && gets.Add(1) == 2 {
			return errors.New("test-keychain-went-away")
		}
		return nil
	}
	if _, err := d.Protect(bg); err == nil {
		t.Fatal("expected an error")
	}
	if a := kc.Accounts(); len(a) != 1 || a[0] != "owner-keys-"+strings.Repeat("2", 32) {
		t.Fatalf("the keychain holds %v", a)
	}
}
