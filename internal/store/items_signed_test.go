package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// These tests play the server. It holds the file, so it can write any row it
// likes, and it knows every public key, so it can seal anything to the owner.
// What it cannot do is sign as the owner, and every read must say so.

// tamper runs SQL on the vault the way someone with the file would: with the
// table's checks and the foreign keys still on, as any other writer sees them.
func tamper(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

// vaultWith makes a vault with two items, a with three versions and b with
// two, all signed by the owner, and returns it with the sealer.
func vaultWith(t *testing.T) (s *Store, z sealer, a, b ID) {
	t.Helper()
	s, _ = openTemp(t)
	ctx := context.Background()
	z = newSealer(t)
	a, b = testID(70), testID(90)
	for _, item := range []struct {
		id ID
		n  int
	}{{a, 3}, {b, 2}} {
		for n := 1; n <= item.n; n++ {
			v := z.version(item.id, n, "test-value-"+item.id.String()+"-"+string(rune('0'+n)), "test-name-"+item.id.String())
			var err error
			if n == 1 {
				err = s.CreateItem(ctx, z.pub, v, itemLimits)
			} else {
				err = s.AddVersion(ctx, z.pub, v, itemLimits)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return s, z, a, b
}

// readAll reads an item every way there is: the one version n, the whole
// history, and the newest version if n is the newest. The errors are the
// answers.
func readAll(s *Store, owner crypto.VerifyingKey, id ID, n int) []error {
	ctx := context.Background()
	_, e1 := s.Version(ctx, owner, id, n)
	_, e2 := s.Versions(ctx, owner, id)
	errs := []error{e1, e2}
	var newest int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM item_versions WHERE item_id = ?`, id[:]).Scan(&newest); err == nil && newest == n {
		_, e3 := s.Latest(ctx, owner, id)
		errs = append(errs, e3)
	}
	return errs
}

func requireAll(t *testing.T, what string, errs []error, want error) {
	t.Helper()
	for i, err := range errs {
		if !errors.Is(err, want) {
			t.Errorf("%s: read %d gave %v, want %v", what, i, err, want)
		}
	}
}

func TestEveryStoredVersionHasItsSignedRecord(t *testing.T) {
	s, z, a, b := vaultWith(t)
	var versions, records int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM item_versions`).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM item_records`).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if versions != 5 || records != 5 {
		t.Fatalf("%d versions and %d records", versions, records)
	}
	got, err := s.Version(context.Background(), z.pub, a, 2)
	if err != nil || len(got.Signature) == 0 {
		t.Fatalf("the signature does not come back: %v", err)
	}
	if err := crypto.VerifyItemRecord(z.pub, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(a), Number: 2, CreatedAt: got.CreatedAt.Unix(), Value: got.Value, Metadata: got.Metadata,
	}, got.Signature); err != nil {
		t.Fatalf("a reader cannot check the signature that came back: %v", err)
	}
	_ = b
}

// Writes: the vault keeps only what the owner signed.
func TestOnlyTheOwnersSignedVersionsAreStored(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	stranger := newSealer(t) // another key: the server's, an agent's, a stolen one
	id := testID(71)

	good := z.version(id, 1, "test-value", "test-name")
	otherItem := z.version(testID(72), 1, "test-value", "test-name")
	cases := map[string]struct {
		v    Version
		want error
	}{
		"no signature": {z.unsigned(id, 1, "test-value", "test-name"), ErrUnsigned},
		"another key":  {stranger.sign(z.unsigned(id, 1, "test-value", "test-name")), ErrBadSignature},
		"a copied signature on another value": {
			func() Version {
				v := z.unsigned(id, 1, "test-value", "test-name")
				v.Signature = good.Signature
				return v
			}(), ErrBadSignature},
		"the record of another item": {
			func() Version { v := good; v.Signature = otherItem.Signature; return v }(), ErrBadSignature},
		"a changed time": {
			func() Version { v := good; v.CreatedAt = v.CreatedAt.Add(time.Hour); return v }(), ErrBadSignature},
		"a swapped name and value": {
			func() Version { v := good; v.Value, v.Metadata = v.Metadata, v.Value; return v }(), ErrBadSignature},
		"a cut signature":  {func() Version { v := good; v.Signature = v.Signature[:100]; return v }(), ErrBadSignature},
		"a junk signature": {func() Version { v := good; v.Signature = []byte("test-not-a-signature"); return v }(), ErrBadSignature},
		"a zero signature": {func() Version { v := good; v.Signature = make([]byte, len(v.Signature)); return v }(), ErrBadSignature},
		"the signature of a value that the server sealed itself": {
			stranger.sign(stranger.unsigned(id, 1, "test-value-chosen-by-the-server", "test-name")), ErrBadSignature},
	}
	for name, c := range cases {
		err := s.CreateItem(ctx, z.pub, c.v, itemLimits)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if items, _ := s.Items(ctx); len(items) != 0 {
		t.Fatal("something that was not the owner's was stored")
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM item_records`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d records stored, %v", n, err)
	}

	// The same for a new version of an item that exists.
	if err := s.CreateItem(ctx, z.pub, good, itemLimits); err != nil {
		t.Fatal(err)
	}
	next := z.unsigned(id, 2, "test-value-two", "test-name")
	// The owner's signature for number 3, on a version that says it is number 2.
	three := next
	three.Number = 3
	forSomeOtherNumber := z.sign(three)
	forSomeOtherNumber.Number = 2
	// A true copy of version 1, signature and all, under the next number.
	again := good
	again.Number = 2
	for name, c := range map[string]struct {
		v    Version
		want error
	}{
		"no signature":                 {next, ErrUnsigned},
		"another key":                  {stranger.sign(next), ErrBadSignature},
		"version 1 again as version 2": {again, ErrBadSignature},
		"a signature for number 3":     {forSomeOtherNumber, ErrBadSignature},
	} {
		if err := s.AddVersion(ctx, z.pub, c.v, itemLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if got, err := s.Versions(ctx, z.pub, id); err != nil || len(got) != 1 {
		t.Fatalf("a refused version was stored: %d, %v", len(got), err)
	}
	if err := s.AddVersion(ctx, z.pub, z.sign(next), itemLimits); err != nil {
		t.Fatalf("the owner's own version: %v", err)
	}
}

// A version with no time cannot be signed, so it cannot be stored either: the
// time is part of what the owner signs.
func TestAVersionWithoutATimeIsRefused(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	v := z.version(testID(76), 1, "test-value", "test-name")
	v.CreatedAt = time.Time{}
	err := s.CreateItem(context.Background(), z.pub, v, itemLimits)
	if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
	if items, _ := s.Items(context.Background()); len(items) != 0 {
		t.Fatal("an item was stored")
	}
}

func TestTheOwnersKeyIsRequired(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	err := s.CreateItem(context.Background(), crypto.VerifyingKey{}, z.version(testID(73), 1, "test-value", "test-name"), itemLimits)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("with no owner key: got %v, want ErrInvalid", err)
	}
	if items, _ := s.Items(context.Background()); len(items) != 0 {
		t.Fatal("an item was stored")
	}
	s2, z2, a, _ := vaultWith(t)
	for i, err := range readAll(s2, crypto.VerifyingKey{}, a, 1) {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("read %d with no owner key: %v", i, err)
		}
	}
	_ = z2
}

// A reader holds its own copy of the owner's key. A server that swapped the
// key it keeps, and signed everything again with its own, is not believed.
func TestAReaderWithTheRightKeyRefusesAnotherKeysSignatures(t *testing.T) {
	s, _, a, _ := vaultWith(t)
	server := newSealer(t)
	requireAll(t, "read with the server's key", readAll(s, server.pub, a, 1), ErrBadSignature)
}

// The server replaces a value with one it sealed itself to the owner's public
// recipient. The owner would open it without complaint: only the signature
// stops it.
func TestAValueTheServerMadeUpIsRefused(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	server := newSealer(t)
	server.to = z.to // sealed to the owner's recipient, which the server knows
	made := server.seal("test-value-chosen-by-the-server")

	tamper(t, s, `UPDATE item_versions SET value = ? WHERE item_id = ? AND version = 3`, made, a[:])
	for i, err := range readAll(s, z.pub, a, 3) {
		if !errors.Is(err, ErrBadSignature) {
			t.Errorf("read %d gave %v", i, err)
		}
	}
	// The older versions are still the owner's, and one can still be asked for.
	if v, err := s.Version(context.Background(), z.pub, a, 2); err != nil || v.Number != 2 {
		t.Fatalf("an untouched version was refused: %v", err)
	}
	// Signed by the server with its own key: refused too.
	forged := server.sign(Version{ItemID: a, Number: 3, Value: made, Metadata: server.seal("test-name"), CreatedAt: at})
	tamper(t, s, `UPDATE item_versions SET metadata = ?, created_at = ? WHERE item_id = ? AND version = 3`, forged.Metadata, forged.CreatedAt.Unix(), a[:])
	tamper(t, s, `UPDATE item_records SET signature = ? WHERE item_id = ? AND version = 3`, forged.Signature, a[:])
	requireAll(t, "a value signed by the server", readAll(s, z.pub, a, 3), ErrBadSignature)
}

// A value, or a name, taken from one item and put in another is refused, with
// its own signature and all.
func TestABlobMovedToAnotherItemIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, column := range []string{"value", "metadata"} {
		t.Run(column, func(t *testing.T) {
			s, z, a, b := vaultWith(t)
			// Copy item b's version 2 over item a's version 2: the blob only.
			var blob []byte
			if err := s.db.QueryRowContext(ctx, `SELECT `+column+` FROM item_versions WHERE item_id = ? AND version = 2`, b[:]).Scan(&blob); err != nil {
				t.Fatal(err)
			}
			tamper(t, s, `UPDATE item_versions SET `+column+` = ? WHERE item_id = ? AND version = 2`, blob, a[:])
			requireAll(t, "item a", readAll(s, z.pub, a, 2), ErrBadSignature)
			// Item b is untouched and still reads.
			if _, err := s.Versions(ctx, z.pub, b); err != nil {
				t.Fatalf("the other item: %v", err)
			}
		})
	}
	t.Run("the whole row with its signature", func(t *testing.T) {
		s, z, a, b := vaultWith(t)
		// Version 2 of b, signature included, becomes version 2 of a.
		tamper(t, s, `UPDATE item_versions SET value = (SELECT value FROM item_versions WHERE item_id = ?1 AND version = 2), metadata = (SELECT metadata FROM item_versions WHERE item_id = ?1 AND version = 2), created_at = (SELECT created_at FROM item_versions WHERE item_id = ?1 AND version = 2) WHERE item_id = ?2 AND version = 2`, b[:], a[:])
		tamper(t, s, `UPDATE item_records SET signature = (SELECT signature FROM item_records WHERE item_id = ?1 AND version = 2) WHERE item_id = ?2 AND version = 2`, b[:], a[:])
		requireAll(t, "item a", readAll(s, z.pub, a, 2), ErrBadSignature)
	})
	t.Run("two swapped names", func(t *testing.T) {
		s, z, a, b := vaultWith(t)
		var ma, mb []byte
		_ = s.db.QueryRow(`SELECT metadata FROM item_versions WHERE item_id = ? AND version = 1`, a[:]).Scan(&ma)
		_ = s.db.QueryRow(`SELECT metadata FROM item_versions WHERE item_id = ? AND version = 1`, b[:]).Scan(&mb)
		if bytes.Equal(ma, mb) {
			t.Fatal("setup: the names are the same")
		}
		tamper(t, s, `UPDATE item_versions SET metadata = ? WHERE item_id = ? AND version = 1`, mb, a[:])
		tamper(t, s, `UPDATE item_versions SET metadata = ? WHERE item_id = ? AND version = 1`, ma, b[:])
		requireAll(t, "item a", readAll(s, z.pub, a, 1), ErrBadSignature)
		requireAll(t, "item b", readAll(s, z.pub, b, 1), ErrBadSignature)
	})
}

// An older version put where a newer one belongs: the signature is real, and
// is for another number.
func TestAnOlderVersionReplayedAsANewerOneIsRefused(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	ctx := context.Background()
	old, err := s.Version(ctx, z.pub, a, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Version 1 copied over version 3: blobs, time and signature.
	tamper(t, s, `UPDATE item_versions SET value = ?, metadata = ?, created_at = ? WHERE item_id = ? AND version = 3`,
		old.Value, old.Metadata, old.CreatedAt.Unix(), a[:])
	tamper(t, s, `UPDATE item_records SET signature = ? WHERE item_id = ? AND version = 3`, old.Signature, a[:])
	requireAll(t, "version 1 as version 3", readAll(s, z.pub, a, 3), ErrBadSignature)
	// What was not touched can still be read one at a time.
	if _, err := s.Version(ctx, z.pub, a, 2); err != nil {
		t.Fatal(err)
	}

	// Through the front door: as the next version of another item.
	s2, z2, _, b := vaultWith(t)
	old2, _ := s2.Version(ctx, z2.pub, b, 1)
	replay := old2
	replay.Number = 3
	if err := s2.AddVersion(ctx, z2.pub, replay, itemLimits); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("an old version as the next one: got %v", err)
	}
	// Even as the correct next number with the old time moved, nothing helps.
	replay.CreatedAt = old2.CreatedAt.Add(time.Hour)
	if err := s2.AddVersion(ctx, z2.pub, replay, itemLimits); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("an old version as the next one at another time: got %v", err)
	}
}

// The limit of a signature, shown so that nobody takes it for more: with the
// newest version removed the older one is still the owner's, and reads as the
// newest. What a reader has is the number to compare with the one it expects.
func TestAHiddenNewestVersionShowsAsAnOlderOne(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	ctx := context.Background()
	tamper(t, s, `DELETE FROM item_records WHERE item_id = ? AND version = 3`, a[:])
	tamper(t, s, `DELETE FROM item_versions WHERE item_id = ? AND version = 3`, a[:])
	got, err := s.Latest(ctx, z.pub, a)
	if err != nil {
		t.Fatalf("the older version is the owner's and reads fine: %v", err)
	}
	if got.Number != 2 {
		t.Fatalf("the newest left is %d", got.Number)
	}
	// A reader that has seen version 3 before knows what to make of the answer.
	const seen = 3
	if got.Number >= seen {
		t.Fatal("the number does not let a reader see that versions are missing")
	}
}

func TestAChangedTimeIsRefused(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	tamper(t, s, `UPDATE item_versions SET created_at = created_at + 1 WHERE item_id = ? AND version = 2`, a[:])
	requireAll(t, "a time one second later", readAll(s, z.pub, a, 2), ErrBadSignature)
}

func TestAChangedBlobIsRefusedWhateverBitChanged(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	ctx := context.Background()
	v, err := s.Version(ctx, z.pub, a, 2)
	if err != nil {
		t.Fatal(err)
	}
	// A sample of places: both header bytes, the age line, the middle and the end.
	for _, at := range []int{0, 1, 2, 30, len(v.Value) / 2, len(v.Value) - 1} {
		changed := bytes.Clone(v.Value)
		changed[at] ^= 0x01
		tamper(t, s, `UPDATE item_versions SET value = ? WHERE item_id = ? AND version = 2`, changed, a[:])
		_, err := s.Version(ctx, z.pub, a, 2)
		// A changed header or age line is a blob that is not a sealed message at
		// all; the rest is a sealed message that is not the signed one.
		if !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrCorrupt) {
			t.Errorf("value byte %d changed: got %v", at, err)
		}
	}
	tamper(t, s, `UPDATE item_versions SET value = ? WHERE item_id = ? AND version = 2`, v.Value, a[:])
	if _, err := s.Version(ctx, z.pub, a, 2); err != nil {
		t.Fatalf("the original does not read again: %v", err)
	}
}

// A version with no record, as one stored by an older q-coffer or by a writer
// that skipped the store, is refused, not trusted.
func TestAVersionWithoutARecordIsRefused(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	tamper(t, s, `DELETE FROM item_records WHERE item_id = ? AND version = 2`, a[:])
	requireAll(t, "version 2 with no record", readAll(s, z.pub, a, 2), ErrUnsigned)
	// The newest version has its record, so it reads; the others around it too.
	for _, n := range []int{1, 3} {
		if _, err := s.Version(context.Background(), z.pub, a, n); err != nil {
			t.Errorf("version %d: %v", n, err)
		}
	}
	if _, err := s.Latest(context.Background(), z.pub, a); err != nil {
		t.Errorf("Latest: %v", err)
	}
}

func TestARecordCannotExistWithoutItsVersion(t *testing.T) {
	s, _ := openTemp(t)
	lone := testID(1)
	_, err := s.db.Exec(`INSERT INTO item_records (item_id, version, signature) VALUES (?, 1, ?)`, lone[:], []byte{1, 1, 1})
	if err == nil {
		t.Fatal("a record with no version was stored")
	}
	s2, _, a, _ := vaultWith(t)
	if _, err := s2.db.Exec(`DELETE FROM item_versions WHERE item_id = ? AND version = 2`, a[:]); err == nil {
		t.Fatal("a version that has a record was deleted without it")
	}
}

// A signature is stored with its version or not at all.
func TestAFailedRecordLeavesNoVersion(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	z := newSealer(t)
	id := testID(74)
	tamper(t, s, `CREATE TRIGGER fail_records BEFORE INSERT ON item_records BEGIN SELECT RAISE(ABORT, 'no'); END`)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err == nil {
		t.Fatal("the insert should have failed")
	}
	for _, table := range []string{"items", "item_versions", "item_records"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d rows stayed behind, %v", table, n, err)
		}
	}
	tamper(t, s, `DROP TRIGGER fail_records`)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `CREATE TRIGGER fail_records BEFORE INSERT ON item_records BEGIN SELECT RAISE(ABORT, 'no'); END`)
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-value", "test-name"), itemLimits); err == nil {
		t.Fatal("the insert should have failed")
	}
	if got, err := s.Versions(ctx, z.pub, id); err != nil || len(got) != 1 {
		t.Fatalf("a version without its record was stored: %d, %v", len(got), err)
	}
}

// The errors say what happened in plain language and never repeat the data.
func TestSignatureErrorsHoldNoData(t *testing.T) {
	s, z, a, _ := vaultWith(t)
	other := newSealer(t)
	_, err := s.Latest(context.Background(), other.pub, a)
	if !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
	msg := err.Error()
	for _, bad := range []string{"test-value", "test-name"} {
		if strings.Contains(msg, bad) {
			t.Errorf("the error holds %q: %s", bad, msg)
		}
	}
	if !strings.Contains(msg, a.String()) || !strings.Contains(msg, "version 3") {
		t.Errorf("the error does not say which version: %s", msg)
	}
	_ = z
}

// A vault from before records were kept: the upgrade loses nothing, and the
// versions that have no record are refused, not trusted.
func TestVersionsFromBeforeRecordsAreKeptAndRefused(t *testing.T) {
	ctx := context.Background()
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db := openRaw(t, path)
	if err := migrate(ctx, db, all[:1]); err != nil {
		t.Fatal(err)
	}
	z := newSealer(t)
	id := testID(75)
	v := z.unsigned(id, 1, "test-value", "test-name")
	if _, err := db.Exec(`INSERT INTO items (id, created_at) VALUES (?, ?)`, id[:], v.CreatedAt.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 1, ?, ?, ?)`,
		id[:], v.Value, v.Metadata, v.CreatedAt.Unix()); err != nil {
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
	if items, err := s.Items(ctx); err != nil || len(items) != 1 || items[0].Latest != 1 {
		t.Fatalf("the item was lost in the upgrade: %v, %v", items, err)
	}
	requireAll(t, "an old version", readAll(s, z.pub, id, 1), ErrUnsigned)
	// The owner can still add the next version, signed.
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
}
