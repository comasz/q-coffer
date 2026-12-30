package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/comasz/q-coffer/internal/vault"
)

// removal makes the owner's removal of item id as version n: sealed blobs that
// hold nothing to use, marked and signed as a removal.
func (z sealer) removal(id ID, n int) Version {
	z.t.Helper()
	v := z.unsigned(id, n, "test-removed", "test-removed")
	v.Removed = true
	return z.sign(v)
}

// removedVault is a vault whose item a has three live versions and then the
// owner's removal as version 4, and whose item b is untouched.
func removedVault(t *testing.T) (s *Store, z sealer, a, b ID) {
	t.Helper()
	s, z, a, b = vaultWith(t)
	if err := s.AddVersion(context.Background(), z.pub, z.removal(a, 4), itemLimits); err != nil {
		t.Fatal(err)
	}
	return s, z, a, b
}

func removedMark(t *testing.T, s *Store, id ID, n int) int {
	t.Helper()
	var removed int
	if err := s.db.QueryRow(`SELECT removed FROM item_records WHERE item_id = ? AND version = ?`, id[:], n).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	return removed
}

func TestTheOwnersRemovalIsTheLastVersionOfAnItem(t *testing.T) {
	s, z, a, b := removedVault(t)
	ctx := context.Background()

	got, err := s.Latest(ctx, z.pub, a)
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 4 || !got.Removed {
		t.Fatalf("the newest version is %d, removed=%v", got.Number, got.Removed)
	}
	// The history is all there, and only the last is a removal.
	all, err := s.Versions(ctx, z.pub, a)
	if err != nil || len(all) != 4 {
		t.Fatalf("%d versions, %v", len(all), err)
	}
	for i, v := range all {
		if v.Removed != (i == 3) {
			t.Errorf("version %d: removed=%v", v.Number, v.Removed)
		}
		one, err := s.Version(ctx, z.pub, a, v.Number)
		if err != nil || one.Removed != v.Removed {
			t.Errorf("version %d on its own: removed=%v, %v", v.Number, one.Removed, err)
		}
	}
	// The mark is in the record, and only on the removal.
	for n, want := range map[int]int{1: 0, 2: 0, 3: 0, 4: 1} {
		if got := removedMark(t, s, a, n); got != want {
			t.Errorf("version %d is stored with mark %d, want %d", n, got, want)
		}
	}
	// The vault still lists the item (it knows nothing of names), and another
	// item is untouched.
	items, err := s.Items(ctx)
	if err != nil || len(items) != 2 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	if other, err := s.Latest(ctx, z.pub, b); err != nil || other.Removed {
		t.Fatalf("the other item: removed=%v, %v", other.Removed, err)
	}
}

// Nothing follows a removal: not a live version, not another removal, not an
// old number or a gap, and not a grant.
func TestNothingFollowsARemoval(t *testing.T) {
	s, z, a, _ := removedVault(t)
	ctx := context.Background()
	for _, n := range []int{1, 3, 4, 5, 6, 100} {
		for name, v := range map[string]Version{
			"a live version": z.version(a, n, "test-value", "test-name"),
			"a removal":      z.removal(a, n),
		} {
			if err := s.AddVersion(ctx, z.pub, v, itemLimits); !errors.Is(err, ErrRemoved) {
				t.Errorf("%s as number %d after the removal: got %v", name, n, err)
			}
		}
	}
	if all, err := s.Versions(ctx, z.pub, a); err != nil || len(all) != 4 {
		t.Fatalf("%d versions after the refusals, %v", len(all), err)
	}
}

func TestAnItemCannotStartWithItsRemoval(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	id := testID(110)
	first := z.removal(id, 1)
	if err := s.CreateItem(context.Background(), z.pub, first, itemLimits); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	if items, err := s.Items(context.Background()); err != nil || len(items) != 0 {
		t.Fatalf("an item was stored: %v, %v", items, err)
	}
}

// A grant is for an item that lives. The owner's device does not make one for a
// removed item, and the vault does not keep one that it is handed.
func TestAGrantIsNotKeptForARemovedItem(t *testing.T) {
	g := newGranter(t)
	z := sealerFor(t, g)
	live, gone := testID(120), testID(121)
	s := vaultWithItems(t, z, live, gone)
	ctx := context.Background()

	// A grant made before the removal is history and stays where it is.
	before := g.issue(gone, 1)
	if err := s.PutGrant(ctx, g.pub, before); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, z.removal(gone, 2), itemLimits); err != nil {
		t.Fatal(err)
	}
	// No new access for it, a newer serial included: not a host, not a program,
	// not reveal, alone or together.
	for name, change := range map[string]func(*vault.GrantSpec){
		"a host":         func(sp *vault.GrantSpec) { sp.Hosts, sp.Commands = []string{"api.example.com"}, nil },
		"a program":      func(sp *vault.GrantSpec) { sp.Hosts, sp.Commands = nil, []string{"gh"} },
		"reveal":         func(sp *vault.GrantSpec) { sp.Hosts, sp.Commands, sp.Reveal = nil, nil, true },
		"all of them":    func(sp *vault.GrantSpec) { sp.Reveal = true },
		"the same again": func(*vault.GrantSpec) {},
	} {
		for _, serial := range []uint64{2, 3, 99} {
			if err := s.PutGrant(ctx, g.pub, g.issue(gone, serial, change)); !errors.Is(err, ErrRemoved) {
				t.Errorf("%s, serial %d, for a removed item: got %v", name, serial, err)
			}
		}
	}
	if n := countGrants(t, s); n != 1 {
		t.Fatalf("%d grants are stored, want only the one from before", n)
	}
	// A grant that allows nothing adds nothing, and is how the owner ends an agent's
	// access to an item that is gone. Asking every time changes none of that.
	nothing := func(sp *vault.GrantSpec) { sp.Hosts, sp.Commands = nil, nil }
	if err := s.PutGrant(ctx, g.pub, g.issue(gone, 2, nothing)); err != nil {
		t.Fatalf("a grant that allows nothing: %v", err)
	}
	if err := s.PutGrant(ctx, g.pub, g.issue(gone, 3, nothing, func(sp *vault.GrantSpec) { sp.AskEveryTime = true })); err != nil {
		t.Fatalf("a grant that allows nothing and asks every time: %v", err)
	}
	// The serial rule still holds for it.
	if err := s.PutGrant(ctx, g.pub, g.issue(gone, 3, nothing)); !errors.Is(err, ErrConflict) {
		t.Errorf("the same serial again: got %v", err)
	}
	if got, err := s.CurrentGrant(ctx, g.pub, g.hash, gone); err != nil || got.Grant.Serial != 3 || len(got.Grant.Hosts) != 0 || len(got.Grant.Commands) != 0 {
		t.Errorf("the current grant: %+v, %v", got.Grant, err)
	}
	// And a grant that allows something after it is still refused.
	if err := s.PutGrant(ctx, g.pub, g.issue(gone, 4)); !errors.Is(err, ErrRemoved) {
		t.Errorf("a grant that allows something after the ending one: got %v", err)
	}
	// A live item is untouched by it.
	if err := s.PutGrant(ctx, g.pub, g.issue(live, 1)); err != nil {
		t.Fatalf("a grant for an item that lives: %v", err)
	}
}

// If the vault cannot say whether an item was removed, it keeps no grant for it:
// not knowing is not a reason to take the grant.
func TestAGrantIsNotKeptWhenTheMarkCannotBeRead(t *testing.T) {
	g := newGranter(t)
	z := sealerFor(t, g)
	item := testID(122)
	s := vaultWithItems(t, z, item)
	tamper(t, s, `ALTER TABLE item_records RENAME COLUMN removed TO gone`)
	if err := s.PutGrant(context.Background(), g.pub, g.issue(item, 1)); err == nil {
		t.Fatal("a grant was kept for an item whose mark could not be read")
	}
	if n := countGrants(t, s); n != 0 {
		t.Fatalf("%d grants are stored", n)
	}
}

// The mark is under the signature: the file's holder cannot make a live version
// look removed or a removal look live.
func TestTheMarkOfARemovalCannotBeChangedInTheFile(t *testing.T) {
	t.Run("a live version made to look removed", func(t *testing.T) {
		s, z, a, _ := vaultWith(t)
		tamper(t, s, `UPDATE item_records SET removed = 1 WHERE item_id = ? AND version = 3`, a[:])
		requireAll(t, "version 3 marked removed", readAll(s, z.pub, a, 3), ErrBadSignature)
	})
	t.Run("a removal made to look live", func(t *testing.T) {
		s, z, a, _ := removedVault(t)
		tamper(t, s, `UPDATE item_records SET removed = 0 WHERE item_id = ? AND version = 4`, a[:])
		requireAll(t, "the removal marked live", readAll(s, z.pub, a, 4), ErrBadSignature)
	})
	t.Run("the signature of a removal moved onto a live version", func(t *testing.T) {
		s, z, a, _ := removedVault(t)
		gone, err := s.Version(context.Background(), z.pub, a, 4)
		if err != nil {
			t.Fatal(err)
		}
		tamper(t, s, `UPDATE item_records SET signature = ? WHERE item_id = ? AND version = 3`, gone.Signature, a[:])
		requireAll(t, "version 3 with the removal's signature", readAll(s, z.pub, a, 3), ErrBadSignature)
	})
}

// What is stored is held to what the owner signed, through the front door too.
func TestARemovalIsStoredOnlyAsTheOwnerSignedIt(t *testing.T) {
	ctx := context.Background()
	s, z, a, _ := vaultWith(t)
	stranger := newSealer(t)

	flagged := z.unsigned(a, 4, "test-removed", "test-removed")
	flagged.Removed = true
	signedLive := flagged
	signedLive.Removed = false
	signedLive = z.sign(signedLive) // signed as a live version
	signedLive.Removed = true       // and then flagged as a removal
	asRemoval := z.removal(a, 4)
	asRemoval.Removed = false // a removal's signature on a version that says it is live

	cases := map[string]struct {
		v    Version
		want error
	}{
		"no signature":          {flagged, ErrUnsigned},
		"another key's removal": {stranger.sign(flagged), ErrBadSignature},
		"a live signature on a version that says removed": {signedLive, ErrBadSignature},
		"a removal's signature on a live version":         {asRemoval, ErrBadSignature},
		"a removal of another item":                       {z.removal(testID(90), 4), ErrBadSignature},
	}
	for name, c := range cases {
		// The last one is a removal made for item b, offered for item a.
		v := c.v
		if name == "a removal of another item" {
			v.ItemID = a
		}
		if err := s.AddVersion(ctx, z.pub, v, itemLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if all, err := s.Versions(ctx, z.pub, a); err != nil || len(all) != 3 {
		t.Fatalf("a refused removal left %d versions, %v", len(all), err)
	}
	// And the right one is taken.
	if err := s.AddVersion(ctx, z.pub, z.removal(a, 4), itemLimits); err != nil {
		t.Fatal(err)
	}
}

// A removal that the vault hides shows the item as it was before. The store
// cannot tell, and this says so, so that nobody takes the signature for more:
// the number is what a reader that remembers one can compare.
func TestAHiddenRemovalShowsTheItemAsLive(t *testing.T) {
	s, z, a, _ := removedVault(t)
	ctx := context.Background()
	tamper(t, s, `DELETE FROM item_records WHERE item_id = ? AND version = 4`, a[:])
	tamper(t, s, `DELETE FROM item_versions WHERE item_id = ? AND version = 4`, a[:])
	got, err := s.Latest(ctx, z.pub, a)
	if err != nil {
		t.Fatal(err)
	}
	if got.Removed || got.Number != 3 {
		t.Fatalf("the newest left is version %d, removed=%v", got.Number, got.Removed)
	}
}

// The owner's devices never write a version after a removal, so a history that
// has one is not read, though every signature in it is good.
func TestAVersionAfterARemovalIsADamagedHistory(t *testing.T) {
	s, z, a, _ := removedVault(t)
	ctx := context.Background()
	after := z.version(a, 5, "test-value", "test-name")
	tamper(t, s, `INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 5, ?, ?, ?)`,
		a[:], after.Value, after.Metadata, after.CreatedAt.Unix())
	tamper(t, s, `INSERT INTO item_records (item_id, version, signature) VALUES (?, 5, ?)`, a[:], after.Signature)
	if _, err := s.Versions(ctx, z.pub, a); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("the whole history: got %v", err)
	}
	// And a removal in the middle, signed by the owner too, is no better.
	s2, z2, a2, _ := vaultWith(t)
	mid := z2.removal(a2, 2)
	tamper(t, s2, `UPDATE item_versions SET value = ?, metadata = ?, created_at = ? WHERE item_id = ? AND version = 2`,
		mid.Value, mid.Metadata, mid.CreatedAt.Unix(), a2[:])
	tamper(t, s2, `UPDATE item_records SET signature = ?, removed = 1 WHERE item_id = ? AND version = 2`, mid.Signature, a2[:])
	if _, err := s2.Versions(ctx, z2.pub, a2); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("a removal in the middle: got %v", err)
	}
}

// A mark that is neither 0 nor 1 is a damaged row, whatever the table's own
// check says.
func TestADamagedMarkIsReported(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	ctx := context.Background()
	// The table's own check refuses it. This comes first: the damage below
	// switches checks off for the connection, which goes back to the pool.
	if _, err := s.db.Exec(`UPDATE item_records SET removed = 5 WHERE item_id = ? AND version = 1`, a[:]); err == nil {
		t.Error("the table accepted a mark of 5")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`PRAGMA ignore_check_constraints = ON`, `UPDATE item_records SET removed = 2 WHERE item_id = ? AND version = 2`} {
		args := []any{}
		if q[0] == 'U' {
			args = append(args, a[:])
		}
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	for i, err := range readAll(s, z.pub, a, 2) {
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("read %d: got %v, want ErrCorrupt", i, err)
		}
	}
}

// Two devices at once, one removing the item and one rotating it: the vault
// takes one of them, and nothing follows the removal if it was first.
func TestRacingARemovalAgainstARotationHasOneWinner(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	s2, err := Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	z := newSealer(t)
	const rounds = 12
	for round := range rounds {
		id := testID(byte(130 + round))
		if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
			t.Fatal(err)
		}
		var wins, refused atomic.Int32
		var removedFirst atomic.Bool
		var wg sync.WaitGroup
		for i, v := range []Version{z.removal(id, 2), z.version(id, 2, "test-value", "test-name"), z.removal(id, 2), z.version(id, 2, "test-value", "test-name")} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st := s
				if i%2 == 1 {
					st = s2
				}
				switch err := st.AddVersion(ctx, z.pub, v, itemLimits); {
				case err == nil:
					wins.Add(1)
					removedFirst.Store(v.Removed)
				case errors.Is(err, ErrConflict), errors.Is(err, ErrRemoved):
					refused.Add(1)
				default:
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || refused.Load() != 3 {
			t.Fatalf("round %d: %d winners and %d refusals", round, wins.Load(), refused.Load())
		}
		got, err := s.Latest(ctx, z.pub, id)
		if err != nil || got.Number != 2 || got.Removed != removedFirst.Load() {
			t.Fatalf("round %d: newest is %d (removed=%v), the winner removed=%v, %v", round, got.Number, got.Removed, removedFirst.Load(), err)
		}
		if _, err := s.Versions(ctx, z.pub, id); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

// A vault from before removals were kept: the upgrade loses nothing, every
// version reads as the live version it was, and the owner can remove the item.
func TestVersionsFromBeforeRemovalsAreKeptAsLiveVersions(t *testing.T) {
	ctx := context.Background()
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if all[len(all)-1].version < 9 {
		t.Fatal("the removal migration is not there")
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db := openRaw(t, path)
	if err := migrate(ctx, db, all[:8]); err != nil {
		t.Fatal(err)
	}
	z := newSealer(t)
	id := testID(150)
	v := z.version(id, 1, "test-value", "test-name")
	if _, err := db.Exec(`INSERT INTO items (id, created_at) VALUES (?, ?)`, id[:], v.CreatedAt.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 1, ?, ?, ?)`,
		id[:], v.Value, v.Metadata, v.CreatedAt.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO item_records (item_id, version, signature) VALUES (?, 1, ?)`, id[:], v.Signature); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path, testOpts) // the upgrade
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	got, err := s.Latest(ctx, z.pub, id)
	if err != nil || got.Removed || got.Number != 1 {
		t.Fatalf("the old version: removed=%v, %v", got.Removed, err)
	}
	if err := s.AddVersion(ctx, z.pub, z.removal(id, 2), itemLimits); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Latest(ctx, z.pub, id); err != nil || !got.Removed {
		t.Fatalf("the removal after the upgrade: removed=%v, %v", got.Removed, err)
	}
}

// A removal is only a version, and does not leak what a version does not: the
// errors repeat nothing, and the file holds no plaintext of it.
func TestARemovalHoldsNoPlaintext(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(160)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value-not-a-real-secret", "test-name-not-a-real-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, z.removal(id, 2), itemLimits); err != nil {
		t.Fatal(err)
	}
	err := s.AddVersion(ctx, z.pub, z.version(id, 3, "test-value-not-a-real-secret", "test-name-not-a-real-name"), itemLimits)
	if !errors.Is(err, ErrRemoved) {
		t.Fatal(err)
	}
	for _, bad := range []string{"test-value-not-a-real-secret", "test-name-not-a-real-name", "test-removed"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("the error holds %q: %v", bad, err)
		}
	}
	raw := rawFile(t, s, path)
	for _, bad := range []string{"test-value-not-a-real-secret", "test-name-not-a-real-name", "test-removed"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("the file holds %q in the clear", bad)
		}
	}
}
