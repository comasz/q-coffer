package keys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
	"github.com/comasz/q-coffer/internal/store"
)

// wrappedFixture is a fixture whose key folder wraps the owner's keys with a
// keychain that the test holds.
func wrappedFixture(t *testing.T, storage Storage) (*fixture, *keychaintest.Fake) {
	t.Helper()
	f := newFixture(t)
	kc := keychaintest.New()
	dir, err := OpenDir(f.dir.Path(), WithKeychain(kc, storage))
	if err != nil {
		t.Fatal(err)
	}
	f.dir = dir
	return f, kc
}

func TestASetupWrapsTheOwnersKeysAndChecksThemThroughTheKeychain(t *testing.T) {
	f, kc := wrappedFixture(t, StorageAuto)
	s := confirmedSetup(t)
	if s.Protection() != NotKept {
		t.Fatal("a setup that was not kept says how it kept the keys")
	}
	if err := s.Keep(context.Background(), f.where()); err != nil {
		t.Fatal(err)
	}
	if s.Protection() != InKeychain {
		t.Fatalf("the keys were kept %v", s.Protection())
	}
	if names := folderEntries(t, f.dir); len(names) != 1 || names[0] != OwnerWrappedFile {
		t.Fatalf("the folder holds %v", names)
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries in the keychain", len(kc.Entries()))
	}
	owner, err := f.dir.LoadOwner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Destroy()
	if !sameKeys(owner, s.Owner()) {
		t.Fatal("the keys in the folder are not the ones that were made")
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
}

func TestTheCheckAfterwardsNoticesThatTheKeychainNoLongerHoldsTheKey(t *testing.T) {
	f, kc := wrappedFixture(t, StorageKeychain)
	old := beforeVerify
	t.Cleanup(func() { beforeVerify = old })
	beforeVerify = func() {
		for _, a := range kc.Accounts() {
			kc.Remove(a)
		}
	}
	s := confirmedSetup(t)
	err := s.Keep(context.Background(), f.where())
	if !errors.Is(err, ErrCheckFailed) {
		t.Fatalf("Keep gave %v", err)
	}
	// The vault is set up and the file stays: nothing is taken back from a vault.
	if has, _ := f.dir.HasOwner(); !has {
		t.Fatal("the owner's keys were taken back after the vault had been set up")
	}
	if got, _ := f.st.PublicKeys(context.Background(), store.KeyOwner); len(got) != 1 {
		t.Fatal("the owner's key is gone from the vault")
	}
}

func TestAWrappedSetupThatTheVaultRefusedTakesBackTheFileAndTheEntry(t *testing.T) {
	f, kc := wrappedFixture(t, StorageKeychain)
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(context.Context, *store.Store, store.Setup) error {
		return errors.New("the vault would not take it")
	}
	s := confirmedSetup(t)
	if err := s.Keep(context.Background(), f.where()); err == nil {
		t.Fatal("a setup the vault refused was kept")
	}
	f.requireNothingKept("a vault that refused a wrapped setup")
	if len(kc.Entries()) != 0 {
		t.Fatalf("the key that wrapped the owner's keys was left in the keychain: %v", kc.Accounts())
	}
}

func TestAWrappedSetupThatIsStoppedTakesItsEntryBackAnyway(t *testing.T) {
	f, kc := wrappedFixture(t, StorageKeychain)
	ctx, cancel := context.WithCancel(context.Background())
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
		cancel() // Ctrl-C while the vault is being written
		return old(ctx, st, rec)
	}
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err == nil {
		t.Fatal("a stopped setup went through")
	}
	f.requireNothingKept("a wrapped setup that was stopped")
	if len(kc.Entries()) != 0 {
		t.Fatalf("the entry was left in the keychain by a setup that was stopped: %v", kc.Accounts())
	}
}

func TestAWrappedSetupThatMayBeInTheVaultKeepsTheFileAndTheEntry(t *testing.T) {
	f, kc := wrappedFixture(t, StorageKeychain)
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
		if err := old(ctx, st, rec); err != nil {
			return err
		}
		_ = st.Close()
		return errors.New("the connection broke after the commit")
	}
	s := confirmedSetup(t)
	if err := s.Keep(context.Background(), f.where()); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("Keep gave %v", err)
	}
	if has, _ := f.dir.HasOwner(); !has || len(kc.Entries()) != 1 {
		t.Fatalf("the owner's keys, the only copy, were taken back: %v %d", has, len(kc.Entries()))
	}
}

func TestASetupOnAComputerWithNoKeychainAtAllKeepsPlainFilesIfAllowedTo(t *testing.T) {
	f, kc := wrappedFixture(t, StorageAuto)
	kc.Unavailable()
	s := confirmedSetup(t)
	if err := s.Keep(context.Background(), f.where()); err != nil {
		t.Fatal(err)
	}
	if s.Protection() != InFiles {
		t.Fatalf("the keys were kept %v", s.Protection())
	}
	if names := folderEntries(t, f.dir); len(names) != 2 {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestASetupThatNeedsTheKeychainAndFindsItLockedKeepsNothingAndWritesNothing(t *testing.T) {
	for _, st := range []Storage{StorageKeychain, StorageAuto} {
		f, kc := wrappedFixture(t, st)
		boom := errors.New("test-keychain-is-locked")
		kc.Fail(keychaintest.OpSet, boom)
		s := confirmedSetup(t)
		if err := s.Keep(context.Background(), f.where()); !errors.Is(err, boom) {
			t.Fatalf("storage %v: Keep gave %v", st, err)
		}
		f.requireNothingKept("a locked keychain")
		if s.Protection() != NotKept {
			t.Fatal("a setup that was not kept says how it kept the keys")
		}
		// Nothing was written to the audit log either: the entry that says the vault
		// was set up is written after the owner's keys are safe.
		if n := len(f.entries()); n != 0 {
			t.Fatalf("storage %v: %d audit entries for a setup that kept nothing", st, n)
		}
	}
}

func TestACheckForFreeFolderSeesWrappedKeys(t *testing.T) {
	f, _ := wrappedFixture(t, StorageKeychain)
	saveWrappedOwner(t, f.dir)
	if err := f.where().CheckFree(context.Background()); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("%v", err)
	}
}

func TestAWrappedSetupWhoseFileIsDamagedAtOnceStillTakesItsEntryBack(t *testing.T) {
	f, kc := wrappedFixture(t, StorageKeychain)
	old := syncFolder
	t.Cleanup(func() { syncFolder = old })
	damaged := false
	syncFolder = func(dir string) error {
		if !damaged { // right after the wrapped file is linked into place
			damaged = true
			if err := os.WriteFile(filepath.Join(dir, OwnerWrappedFile), []byte("test-not-a-wrapped-file"), 0o600); err != nil {
				t.Error(err)
			}
		}
		return old(dir)
	}
	s := confirmedSetup(t)
	if err := s.Keep(context.Background(), f.where()); err == nil {
		t.Fatal("a setup whose keys cannot be read back was kept")
	}
	f.requireNothingKept("a wrapped file that was damaged at once")
	if len(kc.Entries()) != 0 {
		t.Fatalf("the key that wrapped the owner's keys was left in the keychain: %v", kc.Accounts())
	}
}
