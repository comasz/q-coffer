package secrets

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

// newVersion adds the next version of an item, the way an owner's device that
// rotates a secret will: sealed to the owner and the recovery key, signed, and
// handed to the vault.
func (f *fixture) newVersion(id store.ID, name, value string) store.Version {
	f.t.Helper()
	ctx := context.Background()
	to, err := f.sess.Recipients(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	latest, err := f.st.Latest(ctx, f.owner.VerifyingKey(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	meta, err := Meta{Name: name}.encode()
	if err != nil {
		f.t.Fatal(err)
	}
	for_ := []crypto.Recipient{f.owner.Recipient(), to.Recovery}
	v := store.Version{
		ItemID: id, Number: latest.Number + 1, CreatedAt: fixedNow.Add(24 * time.Hour),
		Value: sealTo(f.t, value, testLimits.Value, for_...), Metadata: sealTo(f.t, string(meta), testLimits.Metadata, for_...),
	}
	v.Signature, err = crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: v.Number, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.AddVersion(ctx, f.owner.VerifyingKey(), v, testLimits); err != nil {
		f.t.Fatal(err)
	}
	return v
}

// hideNewest is a vault that is shown with its newest version of an item gone,
// as a restored copy or a file holder makes it: what is left carries its own
// good signature.
func (f *fixture) hideNewest(id store.ID) {
	f.t.Helper()
	db := f.raw()
	if _, err := db.Exec(`DELETE FROM item_records WHERE item_id = ? AND version = (SELECT MAX(version) FROM item_versions WHERE item_id = ?)`, id[:], id[:]); err != nil {
		f.t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM item_versions WHERE item_id = ? AND version = (SELECT MAX(version) FROM item_versions WHERE item_id = ?)`, id[:], id[:]); err != nil {
		f.t.Fatal(err)
	}
}

// removeItem is a vault from which an item was taken, with everything of it.
func (f *fixture) removeItem(id store.ID) {
	f.t.Helper()
	db := f.raw()
	for _, q := range []string{`DELETE FROM item_records WHERE item_id = ?`, `DELETE FROM item_versions WHERE item_id = ?`, `DELETE FROM items WHERE id = ?`} {
		if _, err := db.Exec(q, id[:]); err != nil {
			f.t.Fatal(err)
		}
	}
}

// digestOf is the digest of a stored version, as a reader works it out.
func digestOf(t *testing.T, v store.Version) crypto.ItemDigest {
	t.Helper()
	d, err := crypto.ItemRecordDigest(crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(v.ItemID), Number: v.Number, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata,
		Removed: v.Removed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (f *fixture) latest(id store.ID) store.Version {
	f.t.Helper()
	v, err := f.st.Latest(context.Background(), f.owner.VerifyingKey(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func TestAnAddIsWrittenDownAsSeen(t *testing.T) {
	f := newFixture(t)
	got := f.add(testName, testNote, testValue)
	want := seen.Version{Number: 1, Digest: digestOf(t, f.latest(got.ID))}
	if v, ok := f.mem.Highest(seen.ID(got.ID)); !ok || v != want {
		t.Fatalf("seen %+v %v, want %+v", v, ok, want)
	}
	// The next command, with a new handle on the folder, has seen the same, and
	// reading it back is the same version: no fork against its own add.
	f.anotherCommand()
	if v, ok := f.mem.Highest(seen.ID(got.ID)); !ok || v != want {
		t.Fatalf("the next command has seen %+v %v", v, ok)
	}
	list, err := f.sess.List(context.Background())
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.FirstLook {
		t.Errorf("list: %+v, %v", list, err)
	}
}

func TestANewerVersionIsWrittenDownAndTheOlderOneIsForgotten(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	v2 := f.newVersion(a.ID, testName, "test-value-newer")
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].Version != 2 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if v, _ := f.mem.Highest(seen.ID(a.ID)); v.Number != 2 || v.Digest != digestOf(t, v2) {
		t.Errorf("seen %+v", v)
	}
	s, err := f.sess.Open(ctx, a.ID)
	if err != nil || string(s.Value) != "test-value-newer" {
		t.Fatalf("open: %v", err)
	}
	if entries, _ := os.ReadDir(f.seenDir); len(entries) != 1 {
		t.Errorf("the folder holds %d files, want one for the one item", len(entries))
	}
}

// The case the memory is for: the vault shows version 1 of a secret that this
// computer has seen at version 2, and version 1 has the owner's own good
// signature.
func TestAVaultThatShowsAnOlderVersionIsCaught(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, testNote, "test-value-first")
	other := f.add("OTHER", "", "test-value-other")
	f.newVersion(a.ID, testName, "test-value-second")
	if list, err := f.sess.List(ctx); err != nil || len(list.Problems) != 0 {
		t.Fatalf("setup: %+v, %v", list, err)
	}
	f.hideNewest(a.ID)
	// The vault itself cannot tell: the old version still checks out.
	if v := f.latest(a.ID); v.Number != 1 {
		t.Fatalf("setup: the vault shows version %d", v.Number)
	}

	// A new command, as the owner would run it the next day.
	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Problems) != 1 || list.Problems[0].ID != a.ID || !errors.Is(list.Problems[0].Err, seen.ErrRolledBack) {
		t.Fatalf("problems: %+v", list.Problems)
	}
	if text := list.Problems[0].Err.Error(); !strings.Contains(text, "version 1") || !strings.Contains(text, "version 2") {
		t.Errorf("the reason does not say which versions: %v", text)
	}
	// The rolled back secret is not listed as if it were fine; the other is.
	if len(list.Entries) != 1 || list.Entries[0].ID != other.ID {
		t.Errorf("entries: %+v", list.Entries)
	}
	// Its value is not given out: the version the owner replaced may be one that
	// was leaked.
	got, err := f.sess.Open(ctx, a.ID)
	if !errors.Is(err, seen.ErrRolledBack) || got.Value != nil || got.Name != "" {
		t.Errorf("open: %+v, %v", got, err)
	}
	// And nothing is added to a vault that shows this.
	before := f.itemCount()
	if _, err := f.sess.Add(ctx, "NEW", "", []byte(testValue)); !errors.Is(err, ErrVaultUnreadable) {
		t.Errorf("add: %v", err)
	}
	if f.itemCount() != before {
		t.Error("an item was added to a vault that shows an older version")
	}
	// What was seen did not go down.
	if v, _ := f.mem.Highest(seen.ID(a.ID)); v.Number != 2 {
		t.Errorf("seen %+v", v)
	}
	for _, p := range list.Problems {
		for _, secret := range []string{testName, testNote, "test-value"} {
			if strings.Contains(p.Err.Error(), secret) {
				t.Errorf("the reason holds %q: %v", secret, p.Err)
			}
		}
	}
}

// Nothing of a secret is opened before the memory has said it is not an older
// version: a version that is sealed to nobody this device holds would otherwise
// fail to open and hide the rollback behind that.
func TestARolledBackSecretIsRefusedBeforeAnythingIsOpened(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stranger, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	id, _ := store.NewID()
	meta, _ := Meta{Name: "X"}.encode()
	value, sealedMeta := sealTo(t, testValue, testLimits.Value, stranger.Recipient()), sealTo(t, string(meta), testLimits.Metadata, stranger.Recipient())
	sig, err := crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: fixedNow.Unix(), Value: value, Metadata: sealedMeta})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: value, Metadata: sealedMeta, CreatedAt: fixedNow, Signature: sig}, testLimits); err != nil {
		t.Fatal(err)
	}
	// Without a memory of it, the version cannot be opened.
	if _, err := f.sess.Open(ctx, id); !errors.Is(err, crypto.ErrWrongKey) {
		t.Fatalf("setup: %v", err)
	}
	// With one, the memory speaks first.
	if err := f.mem.Observe(seen.ID(id), 2, crypto.ItemDigest{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sess.Open(ctx, id); !errors.Is(err, seen.ErrRolledBack) || errors.Is(err, crypto.ErrWrongKey) {
		t.Errorf("open: %v", err)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, seen.ErrRolledBack) || errors.Is(list.Problems[0].Err, crypto.ErrWrongKey) {
		t.Errorf("list: %+v, %v", list, err)
	}
}

// The owner signed one version under a number, and the vault now shows another
// under the same number: restored and then added to, or a second device, or a
// vault that makes things up.
func TestAnotherVersionUnderANumberThatWasSeenIsCaught(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", "test-value-first")
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	// The vault is restored to before the add, and the owner's other device adds
	// another secret that happens to get the same id: made by hand here.
	f.removeItem(a.ID)
	meta, _ := Meta{Name: "SOMETHING_ELSE"}.encode()
	to, _ := f.sess.Recipients(ctx)
	r := []crypto.Recipient{f.owner.Recipient(), to.Recovery}
	v := store.Version{ItemID: a.ID, Number: 1, CreatedAt: fixedNow, Value: sealTo(t, "test-value-second", testLimits.Value, r...), Metadata: sealTo(t, string(meta), testLimits.Metadata, r...)}
	var err error
	if v.Signature, err = crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(v.ItemID), Number: 1, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), v, testLimits); err != nil {
		t.Fatal(err)
	}
	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Entries) != 0 || len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, seen.ErrForked) {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if _, err := f.sess.Open(ctx, a.ID); !errors.Is(err, seen.ErrForked) {
		t.Errorf("open: %v", err)
	}
}

func TestASecretThatTheVaultNoLongerShowsIsCaught(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	gone := f.add("GONE", "", "test-value-gone")
	kept := f.add("KEPT", "", "test-value-kept")
	f.newVersion(gone.ID, "GONE", "test-value-gone-2")
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.removeItem(gone.ID)

	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 1 || list.Entries[0].ID != kept.ID {
		t.Errorf("entries: %+v", list.Entries)
	}
	if len(list.Problems) != 1 || list.Problems[0].ID != gone.ID || !errors.Is(list.Problems[0].Err, ErrItemGone) {
		t.Fatalf("problems: %+v", list.Problems)
	}
	if text := list.Problems[0].Err.Error(); !strings.Contains(text, "version 2") || strings.Contains(text, "GONE") {
		t.Errorf("the reason: %v", text)
	}
	if _, err := f.sess.Add(ctx, "NEW", "", []byte(testValue)); !errors.Is(err, ErrVaultUnreadable) {
		t.Errorf("add: %v", err)
	}
	if _, err := f.sess.Open(ctx, gone.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("open: %v", err)
	}
	// The memory still holds it: the vault did not make this computer forget.
	if _, ok := f.mem.Highest(seen.ID(gone.ID)); !ok {
		t.Error("the memory forgot the secret that was removed")
	}
}

// A computer with no memory of the vault takes what the vault shows. It is the
// limit of the design, and it is pinned here so that nobody takes it for a bug
// that is already closed: it is said to the owner (FirstLook), and the docs name it.
func TestAComputerThatHasSeenNothingTakesWhatTheVaultShowsOnTrust(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", "test-value-first")
	f.newVersion(a.ID, testName, "test-value-second")
	f.hideNewest(a.ID)

	// A new computer, or one that was told to forget: an empty folder.
	f.seenDir = filepath.Join(t.TempDir(), "owner", seen.FolderName)
	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].Version != 1 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if !list.FirstLook {
		t.Error("the first look was not said")
	}
	// From here on it is compared.
	if again, err := f.sess.List(ctx); err != nil || again.FirstLook || len(again.Problems) != 0 {
		t.Errorf("the second look: %+v, %v", again, err)
	}
	f.newVersion(a.ID, testName, "test-value-third") // the vault makes a version 2 again
	f.anotherCommand()
	if l, err := f.sess.List(ctx); err != nil || len(l.Problems) != 0 || l.Entries[0].Version != 2 {
		t.Errorf("after: %+v, %v", l, err)
	}
	f.hideNewest(a.ID)
	f.anotherCommand()
	if l, err := f.sess.List(ctx); err != nil || len(l.Problems) != 1 || !errors.Is(l.Problems[0].Err, seen.ErrRolledBack) {
		t.Errorf("hidden after being seen: %+v, %v", l, err)
	}
}

func TestTheFirstLookIsSaidOnlyForAVaultWithSecretsAndNothingSeen(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if l, err := f.sess.List(ctx); err != nil || l.FirstLook {
		t.Errorf("an empty vault: %+v, %v", l, err)
	}
	if got := f.add("FIRST", "", testValue); got.FirstLook {
		t.Error("the first secret of a vault is not a first look")
	}
	if got := f.add("SECOND", "", testValue); got.FirstLook {
		t.Error("a second secret, after the first was written down")
	}
	// The same vault from a computer that has seen nothing.
	f.seenDir = filepath.Join(t.TempDir(), "owner", seen.FolderName)
	f.anotherCommand()
	if got := f.add("THIRD", "", testValue); !got.FirstLook {
		t.Error("an add to a vault that held secrets, on a computer that had seen none, did not say so")
	}
	if got := f.add("FOURTH", "", testValue); got.FirstLook {
		t.Error("said again")
	}
}

// If this computer cannot write down what the vault shows, nothing is listed or
// opened as if it had: an older vault would pass the next look.
func TestAMemoryThatCannotBeWrittenFailsClosed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	// The folder is made into a file (not there yet, since nothing was written
	// before the first add; remove it and put a file in its place).
	if err := os.RemoveAll(f.seenDir); err != nil {
		t.Fatal(err)
	}
	f.anotherCommand()
	if err := os.WriteFile(f.seenDir, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := f.sess.List(ctx)
	if !errors.Is(err, ErrNotRemembered) || len(list.Entries) != 0 || len(list.Problems) != 0 {
		t.Errorf("list: %+v, %v", list, err)
	}
	got, err := f.sess.Open(ctx, a.ID)
	if !errors.Is(err, ErrNotRemembered) || got.Value != nil {
		t.Errorf("open: %+v, %v", got, err)
	}
	// The secret was kept in the vault, and the error says that it was not written
	// down. Add returns what was made along with the error.
	before := f.itemCount()
	if _, err := f.sess.Add(ctx, "NEW", "", []byte(testValue)); !errors.Is(err, ErrNotRemembered) {
		t.Errorf("add: %v", err)
	}
	if f.itemCount() != before {
		t.Error("an item was added although the vault could not be listed and remembered")
	}
}

func TestAnAddThatCannotBeWrittenDownIsStillReportedAsAdded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add("EXISTING", "", testValue)
	// The memory is fine for the list, and breaks between the add and its
	// writing down: the folder is replaced by a file after the list read it.
	f.anotherCommand()
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	broken := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !broken && l == testLimits.Metadata {
			broken = true // the second thing sealed is the metadata, just before the add
			if err := os.RemoveAll(f.seenDir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.seenDir, []byte("a file"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return crypto.Seal(p, r, l)
	}
	got, err := f.sess.Add(ctx, "NEW", "", []byte(testValue))
	if !errors.Is(err, ErrNotRemembered) || got.ID.IsZero() || got.Version != 1 {
		t.Fatalf("add: %+v, %v", got, err)
	}
	if !strings.Contains(err.Error(), "was kept in the vault") {
		t.Errorf("the error does not say that the secret was kept: %v", err)
	}
	if _, err := f.st.Latest(ctx, f.owner.VerifyingKey(), got.ID); err != nil {
		t.Errorf("the secret is not in the vault: %v", err)
	}
}

func TestTheMemoryHoldsNoNameNoteOrValue(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, testNote, testValue)
	f.newVersion(a.ID, testName, "test-value-newer")
	if _, err := f.sess.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(f.seenDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d files, %v", len(entries), err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(f.seenDir, e.Name())) //nolint:gosec // the test's own folder
		if err != nil || len(b) != 90 {
			t.Fatalf("%s: %d bytes, %v", e.Name(), len(b), err)
		}
		for _, text := range []string{testName, testNote, testValue, "test-value", "TEST_NAME"} {
			if bytes.Contains(b, []byte(text)) || strings.Contains(e.Name(), text) {
				t.Errorf("%s holds %q", e.Name(), text)
			}
		}
	}
}

func TestASessionNeedsWhatThisComputerHasSeen(t *testing.T) {
	f := newFixture(t)
	if _, err := NewSession(f.st, f.owner, testLimits, nil); err == nil {
		t.Error("a session with no memory was made")
	}
}
