package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/store"
)

// three fake secrets, with the names out of order.
func threeSecrets() []NewSecret {
	return []NewSecret{
		{Name: "TEST_B", Note: "test-note-b", Value: []byte("test-value-b")},
		{Name: "TEST_C", Value: []byte("test-value-c")},
		{Name: "TEST_A", Note: testNote, Value: []byte("test-value-a")},
	}
}

func TestAddAllKeepsEverySecretSealedToTheOwnerAndTheRecoveryKeyOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	got, err := f.sess.AddAll(ctx, threeSecrets())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.IDs) != 3 || got.At != fixedNow.Truncate(1e9) || got.FirstLook {
		t.Fatalf("result: %+v", got)
	}
	to, _ := f.sess.Recipients(ctx)
	if got.Recovery != to.Recovery {
		t.Error("the result names another recovery key")
	}
	ids := map[store.ID]bool{}
	for i, n := range threeSecrets() {
		id := got.IDs[i]
		if id.IsZero() || ids[id] {
			t.Fatalf("id %d is zero or repeated", i)
		}
		ids[id] = true
		// The ids are in the order of the list that was given.
		s, err := f.sess.Open(ctx, id)
		if err != nil || s.Name != n.Name || s.Note != n.Note || string(s.Value) != string(n.Value) || s.Version != 1 {
			t.Fatalf("secret %d: %+v, %v", i, s.Entry, err)
		}
		s.Wipe()
		v, err := f.st.Latest(ctx, f.owner.VerifyingKey(), id)
		if err != nil || !v.CreatedAt.Equal(got.At) {
			t.Fatalf("version of %d: %v", i, err)
		}
		for what, sealed := range map[string][]byte{"value": v.Value, "metadata": v.Metadata} {
			l := testLimits.Value
			if what == "metadata" {
				l = testLimits.Metadata
			}
			for who, key := range map[string]*crypto.Identity{"owner": f.owner.Identity, "recovery": f.recovery} {
				if _, err := crypto.Open(sealed, key, l); err != nil {
					t.Errorf("secret %d: the %s does not open for the %s key: %v", i, what, who, err)
				}
			}
			// Exactly two recipients.
			l.MaxRecipients = 1
			if _, err := crypto.Open(sealed, f.owner.Identity, l); !errors.Is(err, crypto.ErrTooManyRecipients) {
				t.Errorf("secret %d: the %s is sealed to fewer or more than two: %v", i, what, err)
			}
		}
	}
	list, err := f.sess.List(ctx)
	if err != nil || len(list.Problems) != 0 || len(list.Entries) != 3 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	for i, want := range []string{"TEST_A", "TEST_B", "TEST_C"} {
		if list.Entries[i].Name != want {
			t.Errorf("entry %d is %s, want %s", i, list.Entries[i].Name, want)
		}
	}
	f.requireNoLeak("after AddAll", "test-value", "TEST_A", "TEST_B", "TEST_C", "test-note")
}

func TestAddAllWritesEveryOneDownAsSeen(t *testing.T) {
	f := newFixture(t)
	got, err := f.sess.AddAll(context.Background(), threeSecrets())
	if err != nil {
		t.Fatal(err)
	}
	if f.mem.Len() != 3 {
		t.Fatalf("%d remembered, want 3", f.mem.Len())
	}
	for i, id := range got.IDs {
		if v, ok := f.mem.Highest([16]byte(id)); !ok || v.Number != 1 {
			t.Errorf("secret %d is not remembered as version 1", i)
		}
	}
	// The next command, with only the memory and the vault, finds nothing wrong.
	next := f.anotherCommand()
	if l, err := next.List(context.Background()); err != nil || len(l.Problems) != 0 || len(l.Entries) != 3 || l.FirstLook {
		t.Fatalf("the next look: %+v, %v", l, err)
	}
}

func TestAddAllDoesNotChangeOrKeepTheValues(t *testing.T) {
	f := newFixture(t)
	list := threeSecrets()
	if _, err := f.sess.AddAll(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	for i, n := range threeSecrets() {
		if !bytes.Equal(list[i].Value, n.Value) {
			t.Errorf("value %d was changed", i)
		}
	}
}

func TestAddAllSaysAFirstLook(t *testing.T) {
	f := newFixture(t)
	f.newItemNamed("EXISTING", "test-value-existing") // this computer has not seen it
	got, err := f.sess.AddAll(context.Background(), threeSecrets())
	if err != nil || !got.FirstLook {
		t.Fatalf("%+v, %v", got, err)
	}
}

// Every refusal leaves the vault, and what this computer remembers of it, as it
// was, and says which secret of the list it is about.
func TestAddAllRefusesWholeAndSaysWhich(t *testing.T) {
	big := bytes.Repeat([]byte("x"), testLimits.Value.MaxPlaintext+1)
	cases := []struct {
		name  string
		list  []NewSecret
		want  error
		index int // -1 for an error that is not about one secret
	}{
		{"an empty list", nil, ErrNothingToAdd, -1},
		{"no value", []NewSecret{{Name: "A", Value: []byte("v")}, {Name: "B"}, {Name: "C", Value: []byte("v")}}, ErrNoValue, 1},
		{"a name that is no name", []NewSecret{{Name: "A", Value: []byte("v")}, {Name: "B", Value: []byte("v")}, {Name: " C", Value: []byte("v")}}, ErrBadName, 2},
		{"a note that is no note", []NewSecret{{Name: "A", Note: "a\x00", Value: []byte("v")}}, ErrBadNote, 0},
		{"a name twice", []NewSecret{{Name: "A", Value: []byte("v")}, {Name: "B", Value: []byte("v")}, {Name: "A", Value: []byte("w")}}, ErrNameRepeated, 2},
		{"a value that is too large", []NewSecret{{Name: "A", Value: []byte("v")}, {Name: "B", Value: big}}, crypto.ErrTooLarge, 1},
		{"a note that is too large", []NewSecret{{Name: "A", Note: strings.Repeat("n", testLimits.Metadata.MaxPlaintext), Value: []byte("v")}}, crypto.ErrTooLarge, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.add("EXISTING", "", "test-value-existing")
			_, err := f.sess.AddAll(context.Background(), c.list)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			var ie *ItemError
			switch {
			case c.index < 0:
				if errors.As(err, &ie) {
					t.Errorf("an error that is not about one secret says which: %v", err)
				}
			case !errors.As(err, &ie) || ie.Index != c.index:
				t.Errorf("the error says the wrong secret: %v", err)
			}
			if f.itemCount() != 1 || f.mem.Len() != 1 {
				t.Errorf("the vault holds %d items and remembers %d", f.itemCount(), f.mem.Len())
			}
		})
	}
}

func TestAddAllSaysWhichNamesTheVaultUsesAlready(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := f.add("TEST_B", "", "test-value-old-b")
	f.add("TEST_D", "", "test-value-old-d")
	list := []NewSecret{
		{Name: "TEST_A", Value: []byte("v")}, {Name: "TEST_B", Value: []byte("v")}, {Name: "TEST_C", Value: []byte("v")},
		{Name: "TEST_D", Value: []byte("v")}, {Name: "test_a", Value: []byte("v")},
	}
	_, err := f.sess.AddAll(ctx, list)
	var used *NamesUsedError
	if !errors.Is(err, ErrNameUsed) || !errors.As(err, &used) || fmt.Sprint(used.Indexes) != "[1 3]" {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "(2 of the secrets to add)") {
		t.Errorf("the error does not count the names that are used: %v", err)
	}
	if f.itemCount() != 2 {
		t.Errorf("%d items", f.itemCount())
	}
	if s, err := f.sess.Open(ctx, old.ID); err != nil || string(s.Value) != "test-value-old-b" {
		t.Errorf("the old secret changed: %v", err)
	}
	// Names are compared byte for byte, and the name of a removed secret is free.
	if _, err := f.sess.Remove(ctx, "TEST_B"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sess.Remove(ctx, "TEST_D"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sess.AddAll(ctx, list); err != nil {
		t.Fatalf("after the removals: %v", err)
	}
	if got := fmt.Sprint(f.names()); got != "[TEST_A TEST_B TEST_C TEST_D test_a]" {
		t.Fatalf("names: %s", got)
	}
}

func TestAddAllRefusesAVaultWithASecretThatCannotBeRead(t *testing.T) {
	f := newFixture(t)
	bad := f.add("BAD", "", "test-value-bad")
	f.damage("value", bad.ID, flipLast)
	_, err := f.sess.AddAll(context.Background(), threeSecrets())
	if !errors.Is(err, ErrVaultUnreadable) {
		t.Fatalf("got %v", err)
	}
	if f.itemCount() != 1 {
		t.Error("an item was stored")
	}
}

func TestAddAllRefusesAnotherOwnersVaultAndASwappedRecoveryKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stranger, err := keys.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	if _, err := f.session(stranger).AddAll(ctx, threeSecrets()); !errors.Is(err, ErrWrongVault) {
		t.Errorf("another owner's keys: %v", err)
	}
	thief, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer thief.Destroy()
	if _, err := f.raw().Exec(`UPDATE public_keys SET recipient = ? WHERE kind = ?`, []byte(thief.Recipient().String()), int(store.KeyRecovery)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sess.AddAll(ctx, threeSecrets()); !errors.Is(err, ErrRecoveryKey) {
		t.Errorf("a swapped recovery key: %v", err)
	}
	if f.itemCount() != 0 {
		t.Error("an item was stored")
	}
}

// A secret that cannot be sealed, or does not open again, stops the whole list
// before the vault is given anything, whichever place it has.
func TestAddAllSealsAndChecksEverythingBeforeTheVaultGetsAnything(t *testing.T) {
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	for _, at := range []int{1, 2, 3, 4, 5, 6} { // the 6 things sealed: a value and a name, three times
		for name, bad := range map[string]func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error){
			"fails": func([]byte, []crypto.Recipient, crypto.Limits) ([]byte, error) { return nil, crypto.ErrSealFailed },
			"wrong keys": func(p []byte, _ []crypto.Recipient, l crypto.Limits) ([]byte, error) {
				return crypto.Seal(p, []crypto.Recipient{other.Recipient()}, l)
			},
		} {
			t.Run(fmt.Sprintf("%s at %d", name, at), func(t *testing.T) {
				f := newFixture(t)
				old := seal
				t.Cleanup(func() { seal = old })
				calls := 0
				seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
					calls++
					if calls == at {
						return bad(p, r, l)
					}
					return crypto.Seal(p, r, l)
				}
				_, err := f.sess.AddAll(context.Background(), threeSecrets())
				var ie *ItemError
				if err == nil || !errors.As(err, &ie) || ie.Index != (at-1)/2 {
					t.Fatalf("got %v, want an error about secret %d", err, (at-1)/2)
				}
				if f.itemCount() != 0 || f.mem.Len() != 0 {
					t.Errorf("the vault holds %d items and remembers %d", f.itemCount(), f.mem.Len())
				}
			})
		}
	}
}

// A vault that fails while keeping them takes all of them back, and nothing is
// written down as seen.
func TestAddAllKeepsNoneWhenTheVaultFailsHalfWay(t *testing.T) {
	f := newFixture(t)
	if _, err := f.raw().Exec(`CREATE TRIGGER fail_second BEFORE INSERT ON item_versions WHEN (SELECT COUNT(*) FROM item_versions) >= 1 BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	_, err := f.sess.AddAll(context.Background(), threeSecrets())
	if err == nil || !strings.Contains(err.Error(), "none was") {
		t.Fatalf("got %v", err)
	}
	if f.itemCount() != 0 || f.mem.Len() != 0 {
		t.Errorf("the vault holds %d items and remembers %d", f.itemCount(), f.mem.Len())
	}
}

func TestAddAllThatCannotBeWrittenDownIsStillReportedAsKept(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add("EXISTING", "", testValue)
	f.anotherCommand()
	broken := false
	old := seal
	t.Cleanup(func() { seal = old })
	seal = func(p []byte, r []crypto.Recipient, l crypto.Limits) ([]byte, error) {
		if !broken {
			broken = true // after the list, before the vault is given the secrets
			if err := os.RemoveAll(f.seenDir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.seenDir, []byte("a file"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return crypto.Seal(p, r, l)
	}
	got, err := f.sess.AddAll(ctx, threeSecrets())
	if !errors.Is(err, ErrNotRemembered) || len(got.IDs) != 3 || !strings.Contains(err.Error(), "were kept in the vault") {
		t.Fatalf("%+v, %v", got, err)
	}
	for i, id := range got.IDs {
		if _, err := f.st.Latest(ctx, f.owner.VerifyingKey(), id); err != nil {
			t.Errorf("secret %d is not in the vault: %v", i, err)
		}
	}
}

func TestACancelledAddAllStoresNothing(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.sess.AddAll(ctx, threeSecrets()); err == nil {
		t.Fatal("a cancelled call went through")
	}
	if f.itemCount() != 0 {
		t.Error("an item was stored")
	}
}

func TestNoAddAllErrorHoldsTheValueTheNameOrTheNote(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.add("TEST_NAME_NOT_REAL", testNote, testValue)
	secret := func(name string) NewSecret { return NewSecret{Name: name, Note: testNote, Value: []byte(testValue)} }
	for name, list := range map[string][]NewSecret{
		"used":     {secret("TEST_NAME_NOT_REAL")},
		"repeated": {secret("TEST_X"), secret("TEST_X")},
		"bad name": {secret("TEST_NAME\x00_NOT_REAL")},
		"bad note": {{Name: "TEST_Y", Note: testNote + "\x00", Value: []byte(testValue)}},
		"large":    {{Name: "TEST_Z", Value: bytes.Repeat([]byte(testValue), 100)}},
		"no value": {{Name: "TEST_NAME_NOT_REAL_2"}},
	} {
		_, err := f.sess.AddAll(ctx, list)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, secret := range []string{"test-value", "TEST_NAME", "test-note", "TEST_X", "TEST_Y", "TEST_Z"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: %q holds %q", name, err, secret)
			}
		}
	}
}

func TestTheTimeOfAnAddAllIsInUTCToTheSecondAndTheSameForAll(t *testing.T) {
	f := newFixture(t)
	f.sess.now = func() time.Time {
		return time.Date(2026, 12, 28, 14, 30, 15, 987654321, time.FixedZone("test", 5*3600))
	}
	got, err := f.sess.AddAll(context.Background(), threeSecrets())
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 28, 9, 30, 15, 0, time.UTC)
	if !got.At.Equal(want) || got.At.Nanosecond() != 0 || got.At.Location() != time.UTC {
		t.Errorf("added at %v (%v), want %v", got.At, got.At.Location(), want)
	}
	list, err := f.sess.List(context.Background())
	if err != nil || len(list.Entries) != 3 {
		t.Fatalf("%+v, %v", list, err)
	}
	for _, e := range list.Entries {
		if !e.Changed.Equal(want) {
			t.Errorf("%s changed at %v, want %v", e.Name, e.Changed, want)
		}
	}
}

// A computer that cannot write down what the vault shows takes nothing new into
// it: the list that checks the names fails first, and nothing is stored.
func TestAddAllIsRefusedWhenTheVaultCannotBeRememberedAndStoresNothing(t *testing.T) {
	f := newFixture(t)
	f.newItemNamed("EXISTING", testValue) // not seen yet, so the list has to write it down
	breakTheMemory(t, f)
	before := f.itemCount()
	got, err := f.sess.AddAll(context.Background(), threeSecrets())
	if !errors.Is(err, ErrNotRemembered) || len(got.IDs) != 0 {
		t.Fatalf("%+v, %v", got, err)
	}
	if f.itemCount() != before {
		t.Error("items were added although the vault could not be listed and remembered")
	}
}
