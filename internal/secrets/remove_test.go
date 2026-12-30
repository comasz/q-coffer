package secrets

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

// newItemNamed puts a new item in the vault under a name that may be in use
// already, the way a second device that added the same name at the same moment
// would have. Add refuses a name that is used; the vault itself does not.
func (f *fixture) newItemNamed(name, value string) store.ID {
	f.t.Helper()
	ctx := context.Background()
	to, err := f.sess.Recipients(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		f.t.Fatal(err)
	}
	meta, err := Meta{Name: name}.encode()
	if err != nil {
		f.t.Fatal(err)
	}
	for_ := []crypto.Recipient{f.owner.Recipient(), to.Recovery}
	v := store.Version{
		ItemID: id, Number: 1, CreatedAt: fixedNow,
		Value: sealTo(f.t, value, testLimits.Value, for_...), Metadata: sealTo(f.t, string(meta), testLimits.Metadata, for_...),
	}
	v.Signature, err = crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), v, testLimits); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// removeOnAnotherDevice stores the owner's removal of an item as another device
// of the owner would, without this session knowing of it.
func (f *fixture) removeOnAnotherDevice(id store.ID) store.Version {
	f.t.Helper()
	latest := f.latest(id)
	other := f.session(f.owner)
	to, err := other.Recipients(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for_ := []crypto.Recipient{f.owner.Recipient(), to.Recovery}
	v := store.Version{
		ItemID: id, Number: latest.Number + 1, CreatedAt: fixedNow.Add(48 * time.Hour), Removed: true,
		Value: sealTo(f.t, "", testLimits.Value, for_...), Metadata: sealTo(f.t, "", testLimits.Metadata, for_...),
	}
	var sigErr error
	v.Signature, sigErr = crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: v.Number, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata, Removed: true,
	})
	if sigErr != nil {
		f.t.Fatal(sigErr)
	}
	if err := f.st.AddVersion(context.Background(), f.owner.VerifyingKey(), v, testLimits); err != nil {
		f.t.Fatal(err)
	}
	return v
}

func (f *fixture) names() []string {
	f.t.Helper()
	list, err := f.sess.List(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, e := range list.Entries {
		out = append(out, e.Name)
	}
	return out
}

func TestARemovedSecretIsGoneFromTheListAndStaysInTheVault(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, testNote, "test-value-first")
	f.add("OTHER", "", "test-value-other")
	f.newVersion(a.ID, testName, "test-value-second") // so that the removal is version 3

	got, err := f.sess.Remove(ctx, testName)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != a.ID || got.Name != testName || got.Version != 3 || !got.At.Equal(fixedNow) || got.FirstLook {
		t.Fatalf("removal: %+v", got)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].Name != "OTHER" {
		t.Fatalf("the list after the removal: %+v, %v", list, err)
	}
	// The vault still has the item and all of its versions, the removal being the
	// newest, so nothing is erased and the history reads.
	all, err := f.st.Versions(ctx, f.owner.VerifyingKey(), a.ID)
	if err != nil || len(all) != 3 || !all[2].Removed || all[0].Removed || all[1].Removed {
		t.Fatalf("history: %d versions, %v", len(all), err)
	}
	if f.itemCount() != 2 {
		t.Fatalf("%d items", f.itemCount())
	}
	// The other secret is untouched, and so is the removed one's old value, which
	// the recovery key still opens: removing does not erase it.
	old, err := crypto.Open(all[1].Value, f.recovery, testLimits.Value)
	if err != nil || string(old) != "test-value-second" {
		t.Fatalf("the earlier value no longer opens with the recovery key: %q, %v", old, err)
	}
	// Taking the secret again is not possible: it is not listed.
	if _, err := f.sess.Remove(ctx, testName); !errors.Is(err, ErrNoSuchSecret) {
		t.Errorf("removing it twice: %v", err)
	}
}

func TestTheRemovalIsASignedVersionSealedToTheOwnerAndTheRecoveryKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, testNote, testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	v := f.latest(a.ID)
	if v.Number != 2 || !v.Removed {
		t.Fatalf("newest: version %d, removed=%v", v.Number, v.Removed)
	}
	rec := crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(a.ID), Number: 2, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata, Removed: true,
	}
	if err := crypto.VerifyItemRecord(f.owner.VerifyingKey(), rec, v.Signature); err != nil {
		t.Fatalf("the signature is not the owner's on a removal: %v", err)
	}
	// It is no signature on a live version, which is what stops the vault from
	// showing it as one.
	rec.Removed = false
	if err := crypto.VerifyItemRecord(f.owner.VerifyingKey(), rec, v.Signature); !errors.Is(err, crypto.ErrBadSignature) {
		t.Errorf("the removal's signature as a live version: %v", err)
	}
	// Sealed to the owner and the recovery key, and to nobody else, and it holds
	// nothing: neither the old value, nor the name, nor the note.
	for who, id := range map[string]*crypto.Identity{"owner": f.owner.Identity, "recovery": f.recovery} {
		for what, blob := range map[string][]byte{"value": v.Value, "metadata": v.Metadata} {
			lim := testLimits.Value
			if what == "metadata" {
				lim = testLimits.Metadata
			}
			plain, err := crypto.Open(blob, id, lim)
			if err != nil || len(plain) != 0 {
				t.Errorf("%s opens the removal's %s as %q: %v", who, what, plain, err)
			}
		}
	}
	stranger, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	if _, err := crypto.Open(v.Value, stranger, testLimits.Value); !errors.Is(err, crypto.ErrWrongKey) {
		t.Errorf("a stranger opens the removal: %v", err)
	}
	f.requireNoLeak("after add and remove", testName, testNote, testValue, "test-value", "TEST_NAME")
}

func TestARemovedSecretIsNotOpened(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, testNote, testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	got, err := f.sess.Open(ctx, a.ID)
	if !errors.Is(err, ErrRemoved) || got.Value != nil || got.Name != "" {
		t.Fatalf("open: %+v, %v", got, err)
	}
	for _, secret := range []string{testName, testNote, "test-value"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error holds %q: %v", secret, err)
		}
	}
}

// What a removal holds is not looked at: one that is sealed to nobody this
// device holds is still a removal, and not a failure to open.
func TestARemovalIsReadWithoutOpeningAnything(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stranger, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	id := f.newItemNamed(testName, testValue)
	value, meta := sealTo(t, "", testLimits.Value, stranger.Recipient()), sealTo(t, "", testLimits.Metadata, stranger.Recipient())
	at := fixedNow.Add(time.Hour)
	sig, err := crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 2, CreatedAt: at.Unix(), Value: value, Metadata: meta, Removed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.AddVersion(ctx, f.owner.VerifyingKey(), store.Version{ItemID: id, Number: 2, Value: value, Metadata: meta, CreatedAt: at, Signature: sig, Removed: true}, testLimits); err != nil {
		t.Fatal(err)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Entries) != 0 || len(list.Problems) != 0 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if _, err := f.sess.Open(ctx, id); !errors.Is(err, ErrRemoved) || errors.Is(err, crypto.ErrWrongKey) {
		t.Fatalf("open: %v", err)
	}
}

func TestANameCanBeUsedAgainAfterTheSecretWasRemoved(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first := f.add(testName, "", "test-value-old")
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	second, err := f.sess.Add(ctx, testName, "", []byte("test-value-new"))
	if err != nil {
		t.Fatalf("add after the removal: %v", err)
	}
	if second.ID == first.ID || second.Version != 1 {
		t.Fatalf("the new secret is %+v, the old %v", second, first.ID)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].ID != second.ID {
		t.Fatalf("list: %+v, %v", list, err)
	}
	got, err := f.sess.Open(ctx, second.ID)
	if err != nil || string(got.Value) != "test-value-new" {
		t.Fatalf("open: %q, %v", got.Value, err)
	}
	// And it can be removed in its turn, which leaves the first one alone.
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	if f.itemCount() != 2 || len(f.names()) != 0 {
		t.Errorf("%d items, names %v", f.itemCount(), f.names())
	}
}

func TestRemovingRefusesWhatItMustAndChangesNothing(t *testing.T) {
	ctx := context.Background()
	t.Run("a name that does not match exactly", func(t *testing.T) {
		f := newFixture(t)
		f.add("Token", "", testValue)
		for _, name := range []string{"token", "TOKEN", "Token ", " Token", "Tok", "Token\u200b"} {
			_, err := f.sess.Remove(ctx, name)
			if !errors.Is(err, ErrNoSuchSecret) && !errors.Is(err, ErrBadName) {
				t.Errorf("%q: %v", name, err)
			}
		}
		if got := f.names(); len(got) != 1 {
			t.Errorf("names after: %v", got)
		}
	})
	t.Run("a name that cannot be a name", func(t *testing.T) {
		f := newFixture(t)
		f.add("Token", "", testValue)
		for _, name := range []string{"", "a\nb", strings.Repeat("x", MaxNameBytes+1)} {
			if _, err := f.sess.Remove(ctx, name); !errors.Is(err, ErrBadName) {
				t.Errorf("%q: %v", name, err)
			}
		}
	})
	t.Run("an empty vault", func(t *testing.T) {
		f := newFixture(t)
		if _, err := f.sess.Remove(ctx, "Token"); !errors.Is(err, ErrNoSuchSecret) {
			t.Error(err)
		}
	})
	t.Run("two secrets with one name", func(t *testing.T) {
		f := newFixture(t)
		one := f.newItemNamed("Token", "test-value-one")
		two := f.newItemNamed("Token", "test-value-two")
		f.add("Other", "", testValue)
		_, err := f.sess.Remove(ctx, "Token")
		if !errors.Is(err, ErrNameAmbiguous) {
			t.Fatalf("got %v", err)
		}
		// It says which, so that the owner can tell them apart.
		for _, id := range []store.ID{one, two} {
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(id.String())) {
				t.Errorf("the error does not name item %s: %v", id, err)
			}
		}
		for _, id := range []store.ID{one, two} {
			if f.latest(id).Removed || f.latest(id).Number != 1 {
				t.Errorf("item %s was touched", id)
			}
		}
	})
	t.Run("a vault that is not the owner's", func(t *testing.T) {
		f := newFixture(t)
		f.add("Token", "", testValue)
		// Keys of another owner over this vault.
		other := newFixture(t)
		wrong := f.session(other.owner)
		if _, err := wrong.Remove(ctx, "Token"); !errors.Is(err, ErrWrongVault) {
			t.Errorf("got %v", err)
		}
		if f.latest(firstID(t, f)).Removed {
			t.Error("it was removed")
		}
	})
}

func firstID(t *testing.T, f *fixture) store.ID {
	t.Helper()
	items, err := f.st.Items(context.Background())
	if err != nil || len(items) == 0 {
		t.Fatalf("items: %v, %v", items, err)
	}
	return items[0].ID
}

// A secret that cannot be read is no part of removing one that can: a secret that
// may have leaked must be removable whatever else the vault shows. But the secret
// that was meant may be the one that cannot be read, and then the answer is that
// the vault shows a problem, and not that there is no such secret.
func TestAProblemElsewhereInTheVaultDoesNotStopARemoval(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add("Token", "", testValue)
	broken := f.add("Broken", "", testValue)
	gone := f.add("Gone", "", testValue)
	f.newVersion(broken.ID, "Broken", "test-value-second")
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(broken.ID) // a vault that shows an older version
	f.removeItem(gone.ID)   // and one that does not show a secret at all
	f.anotherCommand()
	if list, err := f.sess.List(ctx); err != nil || len(list.Problems) != 2 {
		t.Fatalf("setup: %+v, %v", list, err)
	}

	// The secret that reads is removed, and the problems stay as they were.
	got, err := f.sess.Remove(ctx, "Token")
	if err != nil || got.ID != a.ID || got.Version != 2 {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if v := f.latest(a.ID); !v.Removed {
		t.Error("the secret was not removed")
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 2 || len(list.Entries) != 0 {
		t.Fatalf("list after: %+v, %v", list, err)
	}
	if v, _ := f.mem.Highest(seen.ID(broken.ID)); v.Number != 2 {
		t.Errorf("what was seen of the secret that shows an older version went down: %+v", v)
	}

	// The one that was meant may be among the problems: not "no such secret", and
	// nothing is written.
	for _, name := range []string{"Broken", "Gone", "Nothing"} {
		if _, err := f.sess.Remove(ctx, name); !errors.Is(err, ErrVaultUnreadable) || errors.Is(err, ErrNoSuchSecret) {
			t.Errorf("%q: got %v", name, err)
		}
	}
	if v := f.latest(broken.ID); v.Removed || v.Number != 1 {
		t.Errorf("a secret that shows an older version was written to: version %d, removed=%v", v.Number, v.Removed)
	}
}

// What was removed is reported as removed whatever the memory says about it, so
// that the caller does not take a secret that is gone for one that is still there.
func TestARemovalThatIsKeptIsReportedEvenWhenTheMemoryDisagrees(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	f.anotherCommand()
	acted := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !acted {
			acted = true // another command on this computer saw another version 2 of it
			if err := f.mem.Observe(seen.ID(a.ID), 2, crypto.ItemDigest{7}); err != nil {
				t.Fatal(err)
			}
		}
		return crypto.Seal(p, r, l)
	}
	got, err := f.sess.Remove(ctx, testName)
	if !errors.Is(err, seen.ErrForked) || got.ID != a.ID || got.Version != 2 {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if !strings.Contains(err.Error(), "was removed in the vault") {
		t.Errorf("the error does not say that it was removed: %v", err)
	}
	if v := f.latest(a.ID); !v.Removed {
		t.Error("the removal is not in the vault")
	}
}

func TestARemovalIsWrittenDownAsSeenWithItsOwnDigest(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	got, ok := f.mem.Highest(seen.ID(a.ID))
	if !ok || got.Number != 2 {
		t.Fatalf("seen %+v, %v", got, ok)
	}
	v := f.latest(a.ID)
	if got.Digest != digestOf(t, v) {
		t.Error("what was written down is not the digest of the removal")
	}
	// The same bytes taken as a live version have another digest, so a vault that
	// shows the live version under number 2 is a fork and not the same version.
	live := v
	live.Removed = false
	if got.Digest == digestOf(t, live) {
		t.Error("the removal and a live version have one digest")
	}
	// Reading it again, as the next command, finds nothing new to write.
	f.anotherCommand()
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	if got2, _ := f.mem.Highest(seen.ID(a.ID)); got2 != got {
		t.Errorf("the memory changed on a second look: %+v", got2)
	}
}

// What the memory is for: a vault that hides the removal shows the secret as if
// it were still there, and it is not shown as fine.
func TestAVaultThatHidesTheRemovalIsCaught(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, testNote, testValue)
	other := f.add("OTHER", "", testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(a.ID)
	// The vault cannot tell: version 1 is the owner's and checks out.
	if v := f.latest(a.ID); v.Number != 1 || v.Removed {
		t.Fatalf("setup: the vault shows version %d, removed=%v", v.Number, v.Removed)
	}

	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Problems) != 1 || list.Problems[0].ID != a.ID || !errors.Is(list.Problems[0].Err, seen.ErrRolledBack) {
		t.Fatalf("problems: %+v", list.Problems)
	}
	if len(list.Entries) != 1 || list.Entries[0].ID != other.ID {
		t.Errorf("the removed secret is listed as if it were fine: %+v", list.Entries)
	}
	if got, err := f.sess.Open(ctx, a.ID); !errors.Is(err, seen.ErrRolledBack) || got.Value != nil {
		t.Errorf("open: %+v, %v", got, err)
	}
	// And nothing is added to, or removed from, a vault that shows this.
	if _, err := f.sess.Add(ctx, "NEW", "", []byte(testValue)); !errors.Is(err, ErrVaultUnreadable) {
		t.Errorf("add: %v", err)
	}
	// The secret whose removal is hidden is the one a removal would mean, and it
	// cannot be read: the vault is said to show a problem. Another secret that reads
	// can still be removed.
	if _, err := f.sess.Remove(ctx, testName); !errors.Is(err, ErrVaultUnreadable) {
		t.Errorf("remove the one that shows an older version: %v", err)
	}
	if _, err := f.sess.Remove(ctx, "OTHER"); err != nil {
		t.Errorf("remove another: %v", err)
	}
}

// The owner signed a removal as version 2, and the vault shows a live version
// under that number: the other device that rotated at the same moment, or a vault
// that puts it back.
func TestALiveVersionInThePlaceOfARemovalIsAFork(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(a.ID)
	f.newVersion(a.ID, testName, "test-value-put-back") // live, number 2, signed by the owner

	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, seen.ErrForked) || len(list.Entries) != 0 {
		t.Fatalf("list: %+v", list)
	}
	if got, err := f.sess.Open(ctx, a.ID); !errors.Is(err, seen.ErrForked) || got.Value != nil {
		t.Errorf("open: %+v, %v", got, err)
	}
}

// The same from the other side: what this computer saw as a live version, the
// vault now shows as a removal under the same number. That is the owner's removal
// and a fork all the same, and it is not read as a removal.
func TestARemovalInThePlaceOfALiveVersionIsAFork(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	f.newVersion(a.ID, testName, "test-value-second")
	if _, err := f.sess.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(a.ID)
	f.removeOnAnotherDevice(a.ID) // a removal as number 2

	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, seen.ErrForked) || len(list.Entries) != 0 {
		t.Fatalf("list: %+v", list)
	}
}

// A removal on one device is seen by another that had seen the secret live: it
// takes the removal as the next version, and the secret is gone for it too.
func TestARemovalFromAnotherDeviceIsTakenAsTheNextVersion(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	f.add("OTHER", "", testValue)
	f.removeOnAnotherDevice(a.ID)

	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].Name != "OTHER" {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if v, _ := f.mem.Highest(seen.ID(a.ID)); v.Number != 2 {
		t.Errorf("seen %+v", v)
	}
	if _, err := f.sess.Remove(ctx, testName); !errors.Is(err, ErrNoSuchSecret) {
		t.Errorf("removing what the other device removed: %v", err)
	}
}

func TestARemovedItemThatTheVaultNoLongerShowsIsStillMissing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	if _, err := f.sess.Remove(ctx, testName); err != nil {
		t.Fatal(err)
	}
	f.removeItem(a.ID)
	f.anotherCommand()
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, ErrItemGone) {
		t.Fatalf("list: %+v, %v", list, err)
	}
}

// Another device gets there between the look and the removal: nothing is removed
// of what the owner did not see.
func TestASecretThatChangedWhileItWasBeingRemovedIsNotRemoved(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", "test-value-first")
	f.anotherCommand()
	acted := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !acted {
			acted = true
			f.newVersion(a.ID, testName, "test-value-second") // the other device rotates it
		}
		return crypto.Seal(p, r, l)
	}
	got, err := f.sess.Remove(ctx, testName)
	if !errors.Is(err, store.ErrConflict) || !got.ID.IsZero() {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if !strings.Contains(err.Error(), "changed in the vault while it was being removed") {
		t.Errorf("the error does not say what happened: %v", err)
	}
	if v := f.latest(a.ID); v.Removed || v.Number != 2 {
		t.Errorf("newest is version %d, removed=%v", v.Number, v.Removed)
	}
}

func TestASecretThatWasRemovedWhileItWasBeingRemovedIsSaidSo(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	f.anotherCommand()
	acted := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !acted {
			acted = true
			f.removeOnAnotherDevice(a.ID)
		}
		return crypto.Seal(p, r, l)
	}
	_, err := f.sess.Remove(ctx, testName)
	if !errors.Is(err, ErrRemoved) || !errors.Is(err, store.ErrRemoved) {
		t.Fatalf("remove: %v", err)
	}
	if v := f.latest(a.ID); v.Number != 2 || !v.Removed {
		t.Errorf("newest is version %d, removed=%v", v.Number, v.Removed)
	}
}

func TestARemovalThatCannotBeSealedOrOpenedIsNotSent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	old := seal
	t.Cleanup(func() { seal = old })

	seal = func([]byte, []crypto.Recipient, crypto.Limits) ([]byte, error) { return nil, crypto.ErrSealFailed }
	if _, err := f.sess.Remove(ctx, testName); !errors.Is(err, crypto.ErrSealFailed) {
		t.Errorf("sealing fails: %v", err)
	}
	// What was sealed does not open with the owner's key.
	stranger, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	seal = func(p []byte, _ []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		return crypto.Seal(p, []crypto.Recipient{stranger.Recipient()}, l)
	}
	if _, err := f.sess.Remove(ctx, testName); !errors.Is(err, ErrNotSealedRight) {
		t.Errorf("sealed to a stranger: %v", err)
	}
	if v := f.latest(a.ID); v.Removed || v.Number != 1 {
		t.Errorf("something was sent: version %d, removed=%v", v.Number, v.Removed)
	}
}

func TestARemovalThatCannotBeWrittenDownIsStillReportedAsDone(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(testName, "", testValue)
	f.anotherCommand()
	broken := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !broken && l == testLimits.Metadata {
			broken = true
			breakTheMemory(t, f)
		}
		return crypto.Seal(p, r, l)
	}
	got, err := f.sess.Remove(ctx, testName)
	if !errors.Is(err, ErrNotRemembered) || got.ID != a.ID || got.Version != 2 {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if !strings.Contains(err.Error(), "was removed in the vault") {
		t.Errorf("the error does not say that it was removed: %v", err)
	}
	if v := f.latest(a.ID); !v.Removed {
		t.Error("the removal is not in the vault")
	}
}

// A computer that has seen nothing of the vault says so when it removes a secret,
// as it does when it lists or adds.
func TestARemovalOnAComputerThatHasSeenNothingSaysSo(t *testing.T) {
	f := newFixture(t)
	f.add(testName, "", testValue)
	f.add("OTHER", "", testValue)
	if _, err := seen.Forget(f.seenDir); err != nil {
		t.Fatal(err)
	}
	f.anotherCommand()
	got, err := f.sess.Remove(context.Background(), testName)
	if err != nil || !got.FirstLook {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	// And the removal was written down, so the next look is not a first one.
	f.anotherCommand()
	list, err := f.sess.List(context.Background())
	if err != nil || list.FirstLook || len(list.Entries) != 1 {
		t.Fatalf("list: %+v, %v", list, err)
	}
}

// A vault that fails for a reason of its own is not taken for a removal that was
// done.
func TestARemovalTheVaultCannotKeepIsReported(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", testValue)
	db := f.raw()
	if _, err := db.Exec(`CREATE TRIGGER fail_records BEFORE INSERT ON item_records BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	got, err := f.sess.Remove(context.Background(), testName)
	if err == nil || !got.ID.IsZero() || !strings.Contains(err.Error(), "could not be kept") {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if v := f.latest(a.ID); v.Removed || v.Number != 1 {
		t.Errorf("newest is version %d, removed=%v", v.Number, v.Removed)
	}
	if v, _ := f.mem.Highest(seen.ID(a.ID)); v.Number != 1 {
		t.Errorf("a removal that was not kept was written down: %+v", v)
	}
}

func TestACancelledRemovalChangesNothing(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", testValue)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.sess.Remove(ctx, testName); err == nil {
		t.Fatal("a cancelled removal went through")
	}
	if v := f.latest(a.ID); v.Removed {
		t.Error("it was removed")
	}
}

func TestRemovalErrorsHoldNoNameNoteOrValue(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.newItemNamed(testName, testValue)
	f.newItemNamed(testName, testValue)
	_, err := f.sess.Remove(ctx, testName)
	if !errors.Is(err, ErrNameAmbiguous) {
		t.Fatal(err)
	}
	for _, secret := range []string{testValue, testNote, "test-value"} {
		if bytes.Contains([]byte(err.Error()), []byte(secret)) {
			t.Errorf("the error holds %q: %v", secret, err)
		}
	}
}
