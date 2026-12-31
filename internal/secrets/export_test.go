package secrets

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

// openAge opens an age file of an export with an identity, the way the age tool
// does: the two header bytes of a stored message are the only thing missing.
func openAge(t *testing.T, stored, file []byte, id *crypto.Identity, lim crypto.Limits) []byte {
	t.Helper()
	whole := append(bytes.Clone(stored[:2]), file...)
	got, err := crypto.Open(whole, id, lim)
	if err != nil {
		t.Fatalf("the exported file does not open: %v", err)
	}
	return got
}

func (f *fixture) backup() (Backup, error) {
	f.t.Helper()
	return f.sess.Backup(context.Background())
}

func TestABackupHoldsTheNewestVersionOfEverySecretAsAgeFiles(t *testing.T) {
	f := newFixture(t)
	a := f.add("FIRST", "note one", "test-value-first")
	b := f.add("SECOND", "", "test-value-second")
	f.newVersion(b.ID, "SECOND_RENAMED", "test-value-second-newer")

	got, err := f.backup()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || len(got.Problems) != 0 {
		t.Fatalf("backup: %+v", got)
	}
	want := map[store.ID]struct{ name, value string }{
		a.ID: {"FIRST", "test-value-first"},
		b.ID: {"SECOND_RENAMED", "test-value-second-newer"},
	}
	for _, item := range got.Items {
		w, ok := want[item.ID]
		if !ok {
			t.Fatalf("an item that was not added: %s", item.ID)
		}
		stored := f.latest(item.ID)
		if item.Version != stored.Number {
			t.Errorf("version %d, the vault's newest is %d", item.Version, stored.Number)
		}
		// Exactly what the vault holds, without its two header bytes, and nothing
		// sealed again.
		if !bytes.Equal(item.Value, stored.Value[2:]) || !bytes.Equal(item.Metadata, stored.Metadata[2:]) {
			t.Errorf("item %s: the files are not what the vault holds", item.ID)
		}
		// The recovery key opens both, and so does the owner's key: those are the
		// two people a secret is sealed to.
		for who, id := range map[string]*crypto.Identity{"recovery": f.recovery, "owner": f.owner.Identity} {
			value := openAge(t, stored.Value, item.Value, id, testLimits.Value)
			if string(value) != w.value {
				t.Errorf("%s key: the value is %q", who, value)
			}
			meta := openAge(t, stored.Metadata, item.Metadata, id, testLimits.Metadata)
			decoded, err := decodeMeta(meta)
			if err != nil || decoded.Name != w.name {
				t.Errorf("%s key: the metadata is %q, %v", who, meta, err)
			}
		}
	}
}

func TestABackupIsInTheOrderOfTheIds(t *testing.T) {
	f := newFixture(t)
	// The vault lists by the time of the first version, so the secrets are made
	// at different times: their ids, which are random, are then in no order.
	tick := 0
	f.sess.now = func() time.Time { tick++; return fixedNow.Add(time.Duration(tick) * time.Second) }
	for _, name := range []string{"A", "B", "C", "D", "E", "F", "G", "H"} {
		f.add(name, "", "test-value-"+name)
	}
	got, err := f.backup()
	if err != nil || len(got.Items) != 8 {
		t.Fatalf("backup: %d items, %v", len(got.Items), err)
	}
	for i := 1; i < len(got.Items); i++ {
		if bytes.Compare(got.Items[i-1].ID[:], got.Items[i].ID[:]) >= 0 {
			t.Fatal("the items are not in the order of their ids")
		}
	}
}

func TestABackupHoldsNothingInTheClear(t *testing.T) {
	f := newFixture(t)
	f.add(testName, testNote, testValue)
	got, err := f.backup()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range got.Items {
		for _, file := range [][]byte{item.Value, item.Metadata} {
			if !bytes.HasPrefix(file, []byte("age-encryption.org/v1\n")) {
				t.Errorf("not an age file: %q", file[:20])
			}
			for _, text := range []string{testValue, testName, testNote, "test-value"} {
				if bytes.Contains(file, []byte(text)) {
					t.Errorf("a file holds %q in the clear", text)
				}
			}
		}
	}
}

func TestABackupLeavesOutARemovedSecretAndAllItsVersions(t *testing.T) {
	f := newFixture(t)
	gone := f.add("GONE", "", "test-value-gone")
	f.newVersion(gone.ID, "GONE", "test-value-gone-newer")
	kept := f.add("KEPT", "", "test-value-kept")
	if _, err := f.sess.Remove(context.Background(), "GONE"); err != nil {
		t.Fatal(err)
	}
	got, err := f.backup()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].ID != kept.ID {
		t.Fatalf("items: %+v", got.Items)
	}
}

func TestABackupOfAVaultWithNothingToExportSaysSo(t *testing.T) {
	f := newFixture(t)
	if _, err := f.backup(); !errors.Is(err, ErrNothingToExport) {
		t.Errorf("an empty vault: %v", err)
	}
	f.add(testName, "", testValue)
	if _, err := f.sess.Remove(context.Background(), testName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.backup(); !errors.Is(err, ErrNothingToExport) {
		t.Errorf("a vault where everything was removed: %v", err)
	}
}

// All or none: a backup that quietly left out the secret that could not be read
// would look whole, and be found short when it is needed.
func TestABackupIsRefusedWholeWhenOneSecretCannotBeRead(t *testing.T) {
	damages := map[string]func(f *fixture, id store.ID){
		"a value that was changed": func(f *fixture, id store.ID) { f.damage("value", id, flipLast) },
		"a name that was changed":  func(f *fixture, id store.ID) { f.damage("metadata", id, flipLast) },
	}
	for what, damage := range damages {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			f.add("GOOD", "", "test-value-good")
			bad := f.add("BAD", "", "test-value-bad")
			damage(f, bad.ID)
			got, err := f.backup()
			if !errors.Is(err, ErrCannotExport) {
				t.Fatalf("error: %v", err)
			}
			if len(got.Items) != 0 {
				t.Errorf("a refused backup still holds %d items", len(got.Items))
			}
			if len(got.Problems) != 1 || got.Problems[0].ID != bad.ID {
				t.Errorf("problems: %+v", got.Problems)
			}
		})
	}
}

func TestABackupRefusesAValueThatTheOwnerCannotOpen(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add("GOOD", "", "test-value-good")
	// A version the owner signed, correctly, but sealed to the recovery key alone:
	// it is a backup of something the owner's own device could not use.
	to, err := f.sess.Recipients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := store.NewID()
	meta, err := Meta{Name: "ODD"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	v := store.Version{
		ItemID: id, Number: 1, CreatedAt: fixedNow,
		Value:    sealTo(t, testValue, testLimits.Value, to.Recovery),
		Metadata: sealTo(t, string(meta), testLimits.Metadata, f.owner.Recipient(), to.Recovery),
	}
	v.Signature, err = crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), v, testLimits); err != nil {
		t.Fatal(err)
	}
	got, err := f.backup()
	if !errors.Is(err, ErrCannotExport) || len(got.Items) != 0 || len(got.Problems) != 1 || got.Problems[0].ID != id {
		t.Fatalf("backup: %+v, %v", got, err)
	}
}

func TestABackupIsRefusedFromAVaultThatShowsAnOlderVersion(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", "test-value-old")
	f.newVersion(a.ID, testName, "test-value-newer")
	if _, err := f.backup(); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(a.ID)

	f.anotherCommand()
	got, err := f.backup()
	if !errors.Is(err, ErrCannotExport) || len(got.Items) != 0 {
		t.Fatalf("backup: %+v, %v", got, err)
	}
	if len(got.Problems) != 1 || !errors.Is(got.Problems[0].Err, seen.ErrRolledBack) {
		t.Errorf("problems: %+v", got.Problems)
	}
}

func TestABackupIsRefusedFromAVaultThatLostASecret(t *testing.T) {
	f := newFixture(t)
	f.add("KEPT", "", testValue)
	lost := f.add("LOST", "", testValue)
	f.removeItem(lost.ID)
	got, err := f.backup()
	if !errors.Is(err, ErrCannotExport) || len(got.Items) != 0 {
		t.Fatalf("backup: %+v, %v", got, err)
	}
	if len(got.Problems) != 1 || got.Problems[0].ID != lost.ID || !errors.Is(got.Problems[0].Err, ErrItemGone) {
		t.Errorf("problems: %+v", got.Problems)
	}
}

func TestABackupIsRefusedFromAVaultThatHidesARemoval(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", testValue)
	f.add("OTHER", "", testValue)
	if _, err := f.sess.Remove(context.Background(), testName); err != nil {
		t.Fatal(err)
	}
	f.hideNewest(a.ID)
	f.anotherCommand()
	got, err := f.backup()
	if !errors.Is(err, ErrCannotExport) || len(got.Items) != 0 {
		t.Fatalf("a removed secret was exported again: %+v, %v", got, err)
	}
	if len(got.Problems) != 1 || got.Problems[0].ID != a.ID {
		t.Errorf("problems: %+v", got.Problems)
	}
}

func TestABackupWritesDownWhatItSawAndStopsWhenItCannot(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", testValue)
	f.newVersion(a.ID, testName, "test-value-newer")
	f.anotherCommand()
	if _, err := f.backup(); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.mem.Highest(seen.ID(a.ID)); v.Number != 2 {
		t.Errorf("the memory holds version %d, not 2", v.Number)
	}

	g := newFixture(t)
	b := g.add(testName, "", testValue)
	g.newVersion(b.ID, testName, "test-value-newer")
	breakTheMemory(t, g)
	got, err := g.backup()
	if !errors.Is(err, ErrNotRemembered) || len(got.Items) != 0 {
		t.Errorf("backup: %+v, %v", got, err)
	}
}

func TestABackupSaysWhenThisComputerHadSeenNothing(t *testing.T) {
	f := newFixture(t)
	f.add(testName, "", testValue)
	f.anotherCommand()
	if _, err := seen.Forget(f.seenDir); err != nil {
		t.Fatal(err)
	}
	f.anotherCommand()
	got, err := f.backup()
	if err != nil || !got.FirstLook {
		t.Fatalf("backup: %+v, %v", got, err)
	}
	f.anotherCommand()
	if got, err = f.backup(); err != nil || got.FirstLook {
		t.Errorf("the second look: %+v, %v", got, err)
	}
}

func TestABackupOfAnotherOwnersVaultIsRefused(t *testing.T) {
	f := newFixture(t)
	f.add(testName, "", testValue)
	stranger, err := keys.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	if _, err := f.session(stranger).Backup(context.Background()); !errors.Is(err, ErrWrongVault) {
		t.Errorf("backup: %v", err)
	}
}

func TestABackupChangesNothingInTheVault(t *testing.T) {
	f := newFixture(t)
	a := f.add(testName, "", testValue)
	before := f.latest(a.ID)
	if _, err := f.backup(); err != nil {
		t.Fatal(err)
	}
	after := f.latest(a.ID)
	if after.Number != before.Number || !bytes.Equal(after.Value, before.Value) || !bytes.Equal(after.Signature, before.Signature) || f.itemCount() != 1 {
		t.Error("the vault changed")
	}
}

func TestACancelledBackupGivesNothing(t *testing.T) {
	f := newFixture(t)
	f.add(testName, "", testValue)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := f.sess.Backup(ctx)
	if err == nil || len(got.Items) != 0 {
		t.Errorf("backup: %+v, %v", got, err)
	}
}

func TestBackupErrorsHoldNoNameNoteOrValue(t *testing.T) {
	f := newFixture(t)
	bad := f.add(testName, testNote, testValue)
	f.damage("value", bad.ID, flipLast)
	got, err := f.backup()
	if err == nil {
		t.Fatal("no error")
	}
	texts := []string{err.Error(), ErrNothingToExport.Error()}
	for _, p := range got.Problems {
		texts = append(texts, p.Err.Error())
	}
	for _, text := range texts {
		for _, secret := range []string{testName, testNote, testValue, "test-value"} {
			if strings.Contains(text, secret) {
				t.Errorf("%q holds %q", text, secret)
			}
		}
	}
}
