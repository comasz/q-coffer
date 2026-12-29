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
	"github.com/comasz/q-coffer/internal/store"
)

func TestASecretIsAddedAndReadBack(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	got := f.add(testName, testNote, testValue)
	if got.ID.IsZero() || got.Version != 1 || !got.At.Equal(fixedNow) {
		t.Errorf("added: %+v", got)
	}
	rec, err := f.sess.Recipients(ctx)
	if err != nil || got.Recovery != rec.Recovery || got.Recovery != f.recovery.Recipient() {
		t.Errorf("the secret was sealed to %v; the recovery key is %v (%v)", got.Recovery, f.recovery.Recipient(), err)
	}

	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	want := Entry{ID: got.ID, Name: testName, Note: testNote, Version: 1, Changed: fixedNow}
	if e := list.Entries[0]; e != want {
		t.Errorf("listed %+v, want %+v", e, want)
	}

	s, err := f.sess.Open(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Wipe()
	if string(s.Value) != testValue || s.Entry != want {
		t.Errorf("opened %q %+v", s.Value, s.Entry)
	}
	s.Wipe()
	if bytes.Contains(s.Value, []byte("test-value")) {
		t.Error("Wipe left the value")
	}
}

func TestAddDoesNotChangeOrKeepTheValue(t *testing.T) {
	f := newFixture(t)
	value := []byte(testValue)
	if _, err := f.sess.Add(context.Background(), testName, "", value); err != nil {
		t.Fatal(err)
	}
	if string(value) != testValue {
		t.Error("Add changed the caller's value")
	}
}

func TestTheVaultFileHoldsNeitherNameNorNoteNorValue(t *testing.T) {
	f := newFixture(t)
	f.add(testName, testNote, testValue)
	f.requireNoLeak("after adding", testValue, testName, testNote, "test-value", "TEST_NAME")
	// A checkpoint writes what is in the log into the database file, so look at
	// that too.
	if _, err := f.raw().Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	f.requireNoLeak("after a checkpoint", testValue, testName, testNote)
}

func TestWhatIsKeptIsSealedToTheOwnerAndTheRecoveryKeyOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added := f.add(testName, testNote, testValue)
	v, err := f.st.Latest(ctx, f.owner.VerifyingKey(), added.ID)
	if err != nil {
		t.Fatal(err)
	}
	lim := testLimits
	for what, sealed := range map[string][]byte{"value": v.Value, "metadata": v.Metadata} {
		l := lim.Value
		if what == "metadata" {
			l = lim.Metadata
		}
		for who, id := range map[string]*crypto.Identity{"owner": f.owner.Identity, "recovery": f.recovery} {
			if _, err := crypto.Open(sealed, id, l); err != nil {
				t.Errorf("the %s does not open for the %s key: %v", what, who, err)
			}
		}
		other, err := crypto.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := crypto.Open(sealed, other, l); !errors.Is(err, crypto.ErrWrongKey) {
			t.Errorf("the %s opens for a key that is nobody's: %v", what, err)
		}
		// Exactly two recipients: the owner and the recovery key. The vault holds a
		// break-glass key too, and a third stanza would be it.
		tight := crypto.Limits{MaxPlaintext: l.MaxPlaintext, MaxRecipients: 2}
		if _, err := crypto.Open(sealed, f.owner.Identity, tight); err != nil {
			t.Errorf("the %s has more than two recipients: %v", what, err)
		}
		tighter := crypto.Limits{MaxPlaintext: l.MaxPlaintext, MaxRecipients: 1}
		if _, err := crypto.Open(sealed, f.owner.Identity, tighter); !errors.Is(err, crypto.ErrTooManyRecipients) {
			t.Errorf("the %s has fewer than two recipients: %v", what, err)
		}
	}
	// Whoever holds only the break-glass public key has no way in: it is a
	// recipient the vault lists, and it is not one of the two.
	glass, err := f.st.PublicKeys(ctx, store.KeyBreakGlass)
	if err != nil || len(glass) != 1 {
		t.Fatalf("break-glass keys: %v, %v", glass, err)
	}
	if glass[0].Recipient == f.owner.Recipient() || glass[0].Recipient == f.recovery.Recipient() {
		t.Error("the break-glass key is the same as another")
	}
}

func TestARecoveryKeyThatSomeoneReplacedIsNotSealedTo(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add("EARLIER", "", "test-value-earlier")
	thief, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer thief.Destroy()
	// Somebody who can write the file puts their own key in the recovery key's row.
	res, err := f.raw().Exec(`UPDATE public_keys SET recipient = ? WHERE kind = ?`, []byte(thief.Recipient().String()), int(store.KeyRecovery))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("the replacement changed %d rows", n)
	}
	before := f.itemCount()
	_, err = f.sess.Add(ctx, testName, testNote, []byte(testValue))
	if !errors.Is(err, ErrRecoveryKey) {
		t.Fatalf("add with a swapped recovery key: %v, want ErrRecoveryKey", err)
	}
	if f.itemCount() != before {
		t.Error("an item was stored")
	}
	if _, err := f.sess.Recipients(ctx); !errors.Is(err, ErrRecoveryKey) {
		t.Errorf("Recipients: %v", err)
	}
}

func TestARecoveryKeyThatIsNotSignedOrNotThereIsNotSealedTo(t *testing.T) {
	for name, damage := range map[string]string{
		"the records are gone":     `DELETE FROM recipient_records`,
		"a signature is changed":   `UPDATE recipient_records SET signature = zeroblob(length(signature))`,
		"the key entry is deleted": `PRAGMA foreign_keys = OFF; DELETE FROM public_keys WHERE kind = 2`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if _, err := f.raw().Exec(damage); err != nil {
				t.Skipf("this vault does not allow the damage: %v", err)
			}
			if _, err := f.sess.Add(context.Background(), testName, "", []byte(testValue)); !errors.Is(err, ErrRecoveryKey) {
				t.Errorf("add: %v, want ErrRecoveryKey", err)
			}
			if f.itemCount() != 0 {
				t.Error("an item was stored")
			}
		})
	}
}

func TestAVaultOfAnotherOwnerIsRefusedEverywhere(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added := f.add(testName, "", testValue)
	stranger, err := keys.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	s := f.session(stranger)
	if _, err := s.Add(ctx, "OTHER", "", []byte(testValue)); !errors.Is(err, ErrWrongVault) {
		t.Errorf("add: %v", err)
	}
	if _, err := s.List(ctx); !errors.Is(err, ErrWrongVault) {
		t.Errorf("list: %v", err)
	}
	if _, err := s.Open(ctx, added.ID); !errors.Is(err, ErrWrongVault) {
		t.Errorf("open: %v", err)
	}
	if _, err := s.Recipients(ctx); !errors.Is(err, ErrWrongVault) {
		t.Errorf("recipients: %v", err)
	}
	if f.itemCount() != 1 {
		t.Error("the stranger changed the vault")
	}
	// One that has the owner's recipient but another signing key is not the owner
	// either, and nor is one with the owner's signing key and another recipient.
	half, err := keys.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer half.Destroy()
	mixed := &keys.Owner{Identity: f.owner.Identity, Signing: half.Signing}
	if err := CheckOwner(ctx, f.st, mixed); !errors.Is(err, ErrWrongVault) {
		t.Errorf("the owner's recipient with another signing key: %v", err)
	}
	mixed = &keys.Owner{Identity: half.Identity, Signing: f.owner.Signing}
	if err := CheckOwner(ctx, f.st, mixed); !errors.Is(err, ErrWrongVault) {
		t.Errorf("another recipient with the owner's signing key: %v", err)
	}
	if err := CheckOwner(ctx, f.st, f.owner); err != nil {
		t.Errorf("the owner's own keys: %v", err)
	}
}

func TestTheVaultsOwnerRowIsNotTakenOnTrust(t *testing.T) {
	// A second owner row, as somebody who can write the file could add one, that
	// the list shows before the real one and one that it shows after: neither may
	// get through, whichever the vault happens to list first.
	for name, at := range map[string]time.Time{"before": time.Unix(1, 0), "after": fixedNow.Add(time.Hour)} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			other, err := keys.NewOwner()
			if err != nil {
				t.Fatal(err)
			}
			defer other.Destroy()
			id, err := store.NewID()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.st.AddPublicKey(ctx, store.PublicKey{ID: id, Kind: store.KeyOwner, Signing: other.VerifyingKey(), Recipient: other.Recipient(), AddedAt: at}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.sess.Add(ctx, testName, "", []byte(testValue)); !errors.Is(err, ErrWrongVault) {
				t.Errorf("add to a vault with two owners: %v", err)
			}
			if _, err := f.sess.List(ctx); !errors.Is(err, ErrWrongVault) {
				t.Errorf("list of a vault with two owners: %v", err)
			}
		})
	}
}

func TestNamesNotesAndValuesThatCannotBeKeptAreRefusedAndNothingIsStored(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		name, note string
		value      []byte
		want       error
	}{
		"empty name":        {"", "", []byte(testValue), ErrBadName},
		"name with escape":  {"a\x1bb", "", []byte(testValue), ErrBadName},
		"name with a space": {" a", "", []byte(testValue), ErrBadName},
		"long name":         {strings.Repeat("n", MaxNameBytes+1), "", []byte(testValue), ErrBadName},
		"note with escape":  {testName, "a\x1b[2J", []byte(testValue), ErrBadNote},
		"no value":          {testName, "", nil, ErrNoValue},
		"empty value":       {testName, "", []byte{}, ErrNoValue},
		"value too large":   {testName, "", bytes.Repeat([]byte("v"), testLimits.Value.MaxPlaintext+1), crypto.ErrTooLarge},
		"note too large":    {testName, strings.Repeat("n", testLimits.Metadata.MaxPlaintext), []byte(testValue), crypto.ErrTooLarge},
	} {
		if _, err := f.sess.Add(ctx, c.name, c.note, c.value); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if f.itemCount() != 0 {
		t.Errorf("%d items were stored", f.itemCount())
	}
}

func TestTheLargestValueThatFitsIsKept(t *testing.T) {
	f := newFixture(t)
	value := bytes.Repeat([]byte{0, 1, 2, 0xff}, testLimits.Value.MaxPlaintext/4)
	added, err := f.sess.Add(context.Background(), testName, "", value)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.sess.Open(context.Background(), added.ID)
	if err != nil || !bytes.Equal(s.Value, value) {
		t.Errorf("a value with every kind of byte did not come back: %v", err)
	}
}

func TestANameThatIsUsedIsRefusedAndTheOldSecretIsKept(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first := f.add(testName, "", "test-value-first")
	if _, err := f.sess.Add(ctx, testName, "", []byte("test-value-second")); !errors.Is(err, ErrNameUsed) {
		t.Fatalf("the same name twice: %v", err)
	}
	if f.itemCount() != 1 {
		t.Error("a second item was stored")
	}
	s, err := f.sess.Open(ctx, first.ID)
	if err != nil || string(s.Value) != "test-value-first" {
		t.Errorf("the first secret changed: %q, %v", s.Value, err)
	}
	// Names are compared byte for byte: another case is another name.
	f.add(strings.ToLower(testName), "", "test-value-lower")
	if f.itemCount() != 2 {
		t.Errorf("%d items", f.itemCount())
	}
}

func TestTheListIsInTheOrderOfTheNames(t *testing.T) {
	f := newFixture(t)
	for _, n := range []string{"b", "C", "a", "B", "é", "a1"} {
		f.add(n, "", "test-value-"+n)
	}
	list, err := f.sess.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range list.Entries {
		got = append(got, e.Name)
	}
	if want := "B C a a1 b é"; strings.Join(got, " ") != want {
		t.Errorf("order %v, want %s", got, want)
	}
}

func TestAnEmptyVaultListsNothing(t *testing.T) {
	f := newFixture(t)
	list, err := f.sess.List(context.Background())
	if err != nil || len(list.Entries) != 0 || len(list.Problems) != 0 {
		t.Errorf("%+v, %v", list, err)
	}
}

func TestOpeningWhatIsNotThereIsNotFound(t *testing.T) {
	f := newFixture(t)
	id, _ := store.NewID()
	if _, err := f.sess.Open(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

// damage changes one column of one item's only version, as somebody who can
// write the file could.
func (f *fixture) damage(column string, id store.ID, how func([]byte) []byte) {
	f.t.Helper()
	var b []byte
	if err := f.raw().QueryRow(`SELECT `+column+` FROM item_versions WHERE item_id = ?`, id[:]).Scan(&b); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.raw().Exec(`UPDATE item_versions SET `+column+` = ? WHERE item_id = ?`, how(b), id[:]); err != nil {
		f.t.Fatal(err)
	}
}

func flipLast(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-1] ^= 0x01
	return out
}

func TestADamagedSecretIsReportedAndTheOthersAreStillListed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	good := f.add("GOOD", "", "test-value-good")
	bad1 := f.add("BAD_VALUE", "", "test-value-bad-1")
	bad2 := f.add("BAD_NAME", "", "test-value-bad-2")
	f.damage("value", bad1.ID, flipLast)
	f.damage("metadata", bad2.ID, flipLast)

	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 1 || list.Entries[0].ID != good.ID {
		t.Errorf("entries: %+v", list.Entries)
	}
	if len(list.Problems) != 2 {
		t.Fatalf("problems: %+v", list.Problems)
	}
	for _, p := range list.Problems {
		if !errors.Is(p.Err, store.ErrBadSignature) {
			t.Errorf("item %s: %v, want a signature that does not match", p.ID, p.Err)
		}
		if strings.Contains(p.Err.Error(), "BAD_") || strings.Contains(p.Err.Error(), "test-value") {
			t.Errorf("the reason holds a name or a value: %v", p.Err)
		}
	}
	// A vault that holds something unreadable takes nothing new: the new name
	// could not be checked against it.
	if _, err := f.sess.Add(ctx, "NEW", "", []byte(testValue)); !errors.Is(err, ErrVaultUnreadable) {
		t.Errorf("add: %v, want ErrVaultUnreadable", err)
	}
	if _, err := f.sess.Open(ctx, bad1.ID); !errors.Is(err, store.ErrBadSignature) {
		t.Errorf("open: %v", err)
	}
	if s, err := f.sess.Open(ctx, good.ID); err != nil || string(s.Value) != "test-value-good" {
		t.Errorf("the good one: %v", err)
	}
}

func TestANameMovedFromAnotherSecretIsNotBelieved(t *testing.T) {
	f := newFixture(t)
	a := f.add("AAA", "", "test-value-a")
	b := f.add("BBB", "", "test-value-b")
	var meta []byte
	if err := f.raw().QueryRow(`SELECT metadata FROM item_versions WHERE item_id = ?`, a.ID[:]).Scan(&meta); err != nil {
		t.Fatal(err)
	}
	f.damage("metadata", b.ID, func([]byte) []byte { return meta })
	list, err := f.sess.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 1 || list.Entries[0].Name != "AAA" || len(list.Problems) != 1 || list.Problems[0].ID != b.ID {
		t.Errorf("%+v", list)
	}
}

func TestASecretSignedByAnotherKeyIsNotBelieved(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	thief, err := keys.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer thief.Destroy()
	// The forger seals a name and a value to the owner's public key (anyone can)
	// and signs with a key of their own; the store is given the forger's key to
	// check it with, as a store that is not the owner's would be.
	id, _ := store.NewID()
	to := []crypto.Recipient{f.owner.Recipient()}
	meta, _ := Meta{Name: "FORGED"}.encode()
	value, metaSealed := sealTo(t, "test-value-forged", testLimits.Value, to...), sealTo(t, string(meta), testLimits.Metadata, to...)
	sig, err := crypto.SignItemRecord(thief.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: fixedNow.Unix(), Value: value, Metadata: metaSealed})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, thief.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: value, Metadata: metaSealed, CreatedAt: fixedNow, Signature: sig}, testLimits); err != nil {
		t.Fatal(err)
	}
	list, err := f.sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 0 || len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, store.ErrBadSignature) {
		t.Errorf("a secret signed by another key was listed: %+v", list)
	}
	if _, err := f.sess.Open(ctx, id); !errors.Is(err, store.ErrBadSignature) {
		t.Errorf("open: %v", err)
	}
}

func TestMetadataThatIsSignedButNotInTheWrittenFormIsAProblem(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for name, plain := range map[string]string{
		"a name with an escape": "{\"v\":1,\"name\":\"a\\u001bb\"}",
		"an unknown field":      `{"v":1,"name":"x","extra":1}`,
		"another version":       `{"v":2,"name":"x"}`,
		"not json":              `plain name`,
	} {
		id, _ := store.NewID()
		to := []crypto.Recipient{f.owner.Recipient(), f.recovery.Recipient()}
		value, meta := sealTo(t, testValue, testLimits.Value, to...), sealTo(t, plain, testLimits.Metadata, to...)
		sig, err := crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: fixedNow.Unix(), Value: value, Metadata: meta})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: value, Metadata: meta, CreatedAt: fixedNow, Signature: sig}, testLimits); err != nil {
			t.Fatal(err)
		}
		list, err := f.sess.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, p := range list.Problems {
			if p.ID == id {
				found = errors.Is(p.Err, ErrBadMetadata)
			}
		}
		if !found {
			t.Errorf("%s: not reported as bad metadata: %+v", name, list.Problems)
		}
		for _, e := range list.Entries {
			if e.ID == id {
				t.Errorf("%s: was listed as %q", name, e.Name)
			}
		}
		if _, err := f.sess.Open(ctx, id); !errors.Is(err, ErrBadMetadata) {
			t.Errorf("%s: open: %v", name, err)
		}
	}
}

func TestSecretsSealedToOtherKeysAreProblemsNotCrashes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	id, _ := store.NewID()
	meta, _ := Meta{Name: "X"}.encode()
	value, sealedMeta := sealTo(t, testValue, testLimits.Value, other.Recipient()), sealTo(t, string(meta), testLimits.Metadata, other.Recipient())
	sig, err := crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: fixedNow.Unix(), Value: value, Metadata: sealedMeta})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: value, Metadata: sealedMeta, CreatedAt: fixedNow, Signature: sig}, testLimits); err != nil {
		t.Fatal(err)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Entries) != 0 || len(list.Problems) != 1 || !errors.Is(list.Problems[0].Err, crypto.ErrWrongKey) {
		t.Errorf("%+v, %v", list, err)
	}
}

func TestSealingThatCannotBeOpenedAgainIsNotSent(t *testing.T) {
	f := newFixture(t)
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	old := seal
	t.Cleanup(func() { seal = old })
	// A seal that goes to the wrong keys.
	seal = func(p []byte, _ []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		return crypto.Seal(p, []crypto.Recipient{other.Recipient()}, l)
	}
	if _, err := f.sess.Add(context.Background(), testName, "", []byte(testValue)); !errors.Is(err, ErrNotSealedRight) {
		t.Errorf("sealed to the wrong keys: %v", err)
	}
	// A seal that opens to something else.
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		return crypto.Seal(append(bytes.Clone(p), 'x'), r, crypto.Limits{MaxPlaintext: l.MaxPlaintext + 1, MaxRecipients: l.MaxRecipients})
	}
	if _, err := f.sess.Add(context.Background(), testName, "", []byte(testValue)); !errors.Is(err, ErrNotSealedRight) {
		t.Errorf("sealed something else: %v", err)
	}
	// A seal that fails.
	seal = func([]byte, []crypto.Recipient, crypto.Limits) ([]byte, error) { return nil, crypto.ErrSealFailed }
	if _, err := f.sess.Add(context.Background(), testName, "", []byte(testValue)); !errors.Is(err, crypto.ErrSealFailed) {
		t.Errorf("a failed seal: %v", err)
	}
	if f.itemCount() != 0 {
		t.Error("an item was stored")
	}
}

func TestTooFewRecipientsAllowedStopsTheAdd(t *testing.T) {
	f := newFixture(t)
	lim := testLimits
	lim.Value.MaxRecipients = 1
	s, err := NewSession(f.st, f.owner, lim, f.mem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(context.Background(), testName, "", []byte(testValue)); !errors.Is(err, crypto.ErrTooManyRecipients) {
		t.Errorf("%v", err)
	}
	if f.itemCount() != 0 {
		t.Error("an item was stored")
	}
}

func TestACancelledAddStoresNothing(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.sess.Add(ctx, testName, "", []byte(testValue)); err == nil {
		t.Error("a cancelled add went through")
	}
	if f.itemCount() != 0 {
		t.Error("an item was stored")
	}
}

func TestNoErrorHoldsTheValueTheNameOrTheNote(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add(testName, testNote, testValue)
	stranger, _ := keys.NewOwner()
	defer stranger.Destroy()
	var errs []error
	for _, run := range []func() error{
		func() error { _, e := f.sess.Add(ctx, testName, testNote, []byte(testValue)); return e },
		func() error { _, e := f.sess.Add(ctx, testName+"\x00", testNote, []byte(testValue)); return e },
		func() error { _, e := f.sess.Add(ctx, "OK", testNote+"\x00", []byte(testValue)); return e },
		func() error { _, e := f.session(stranger).Add(ctx, testName, testNote, []byte(testValue)); return e },
		func() error {
			_, e := f.sess.Add(ctx, "OK2", testNote, bytes.Repeat([]byte(testValue), 100))
			return e
		},
	} {
		errs = append(errs, run())
	}
	for _, err := range errs {
		if err == nil {
			t.Error("an error was expected")
			continue
		}
		for _, secret := range []string{"test-value", "TEST_NAME", "test-note"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%q holds %q", err, secret)
			}
		}
	}
}

func TestASessionNeedsAVaultKeysAndLimits(t *testing.T) {
	f := newFixture(t)
	if _, err := NewSession(nil, f.owner, testLimits, f.mem); err == nil {
		t.Error("no vault")
	}
	if _, err := NewSession(f.st, nil, testLimits, f.mem); err == nil {
		t.Error("no owner")
	}
	if _, err := NewSession(f.st, &keys.Owner{}, testLimits, f.mem); err == nil {
		t.Error("no keys")
	}
	if _, err := NewSession(f.st, f.owner, store.ItemLimits{}, f.mem); !errors.Is(err, crypto.ErrBadLimits) {
		t.Errorf("no limits: %v", err)
	}
	lim := testLimits
	lim.Metadata = crypto.Limits{}
	if _, err := NewSession(f.st, f.owner, lim, f.mem); !errors.Is(err, crypto.ErrBadLimits) {
		t.Errorf("no metadata limits: %v", err)
	}
}

func TestAVaultWithNoRecoveryKeySaysSo(t *testing.T) {
	f := newFixture(t)
	if _, err := f.raw().Exec(`DELETE FROM recipient_records; PRAGMA foreign_keys = OFF; DELETE FROM public_keys WHERE kind = ?`, int(store.KeyRecovery)); err != nil {
		t.Fatal(err)
	}
	_, err := f.sess.Add(context.Background(), testName, "", []byte(testValue))
	if !errors.Is(err, ErrRecoveryKey) || !strings.Contains(err.Error(), "holds no recovery key") {
		t.Errorf("%v", err)
	}
}

func TestTheTimeOfAnAddIsInUTCToTheSecond(t *testing.T) {
	f := newFixture(t)
	f.sess.now = func() time.Time {
		return time.Date(2026, 12, 28, 14, 30, 15, 987654321, time.FixedZone("test", 5*3600))
	}
	added := f.add(testName, "", testValue)
	want := time.Date(2026, 12, 28, 9, 30, 15, 0, time.UTC)
	if !added.At.Equal(want) || added.At.Nanosecond() != 0 || added.At.Location() != time.UTC {
		t.Errorf("added at %v (%v), want %v", added.At, added.At.Location(), want)
	}
	list, err := f.sess.List(context.Background())
	if err != nil || len(list.Entries) != 1 || !list.Entries[0].Changed.Equal(want) {
		t.Errorf("%+v, %v", list, err)
	}
}

func TestAListOpensNamesAndNeverValues(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stranger, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	// An item whose name is for the owner and whose value is sealed to somebody
	// else: a list shows its name without trying the value, an open does not.
	id, _ := store.NewID()
	meta, _ := Meta{Name: "ONLY_THE_NAME"}.encode()
	value := sealTo(t, testValue, testLimits.Value, stranger.Recipient())
	sealedMeta := sealTo(t, string(meta), testLimits.Metadata, f.owner.Recipient())
	sig, err := crypto.SignItemRecord(f.owner.Signing, crypto.ItemRecord{ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: fixedNow.Unix(), Value: value, Metadata: sealedMeta})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateItem(ctx, f.owner.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: value, Metadata: sealedMeta, CreatedAt: fixedNow, Signature: sig}, testLimits); err != nil {
		t.Fatal(err)
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 1 || list.Entries[0].Name != "ONLY_THE_NAME" {
		t.Errorf("%+v, %v", list, err)
	}
	if _, err := f.sess.Open(ctx, id); !errors.Is(err, crypto.ErrWrongKey) {
		t.Errorf("open: %v", err)
	}
}
