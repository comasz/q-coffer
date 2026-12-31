package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// Version is one version of an item: a sealed value and its sealed metadata,
// with the owner's signature on them. Both are sealed messages that the store
// never opens. The value holds the
// secret; the metadata holds everything about it that must stay private, such
// as its name and its notes. Neither is ever stored as text.
type Version struct {
	ItemID ID
	// Number is 1 for the first version of an item and goes up by one for each
	// version after it, with no gaps.
	Number    int
	Value     []byte
	Metadata  []byte
	CreatedAt time.Time
	// Signature is the owner's signature on the record of this version
	// ([crypto.SignItemRecord]): the item, the number, the time and the hash of
	// the whole value and metadata. The store checks it before it keeps a
	// version and again every time it reads one back.
	Signature []byte
	// Removed means this version is the owner's removal of the item: the last
	// version it will ever have. The owner signed it as a record of its own kind,
	// so the store takes the flag only together with a signature that says the
	// same, and a reader cannot be shown a removal as a live version or the other
	// way round. A removal still carries a sealed value and sealed metadata, since
	// the store keeps one shape, but they hold nothing to use: a reader asks this
	// flag before it opens either.
	Removed bool
}

// Item is an item as a list shows it: its opaque id, when it was made and the
// number of its newest version. Its name is in the sealed metadata, which a
// list cannot read.
type Item struct {
	ID        ID
	CreatedAt time.Time
	Latest    int
}

// ItemLimits are the size limits for what an item may hold, taken from the
// settings (limits.max_secret_bytes for Value, limits.max_metadata_bytes for
// Metadata, and limits.max_recipients for both). They apply to what is written;
// what is read is never held to a smaller limit than it was written with. Both
// must be set, as with [crypto.Limits].
type ItemLimits struct {
	Value    crypto.Limits
	Metadata crypto.Limits
}

// check refuses a version the store must never keep: one with no item, a number
// below 1, or a value or metadata that is not a sealed message within the
// limits. A name or a secret that was handed over in the clear is refused here,
// before it reaches the file.
func (v Version) check(lim ItemLimits) error {
	if v.ItemID.IsZero() {
		return fmt.Errorf("%w: a version needs the id of its item", ErrInvalid)
	}
	if v.Number < 1 {
		return fmt.Errorf("%w: version numbers start at 1", ErrInvalid)
	}
	if err := crypto.CheckSealed(v.Value, lim.Value); err != nil {
		return fmt.Errorf("%w: the value is not a sealed message that fits the limits (%w)", ErrInvalid, err)
	}
	if err := crypto.CheckSealed(v.Metadata, lim.Metadata); err != nil {
		return fmt.Errorf("%w: the metadata is not a sealed message that fits the limits (%w)", ErrInvalid, err)
	}
	return nil
}

// verify checks the owner's signature on the version. owner must be the
// owner's verifying key from somewhere the caller trusts. A version without a
// signature is [ErrUnsigned]; one whose signature does not match what is in the
// version (another item, another number, another time, a value or a name that
// was changed) is [ErrBadSignature].
func (v Version) verify(owner crypto.VerifyingKey) error {
	if owner.IsZero() {
		return fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}
	if len(v.Signature) == 0 {
		return ErrUnsigned
	}
	err := crypto.VerifyItemRecord(owner, crypto.ItemRecord{
		ItemID:    [crypto.ItemIDSize]byte(v.ItemID),
		Number:    v.Number,
		CreatedAt: v.CreatedAt.Unix(),
		Value:     v.Value,
		Metadata:  v.Metadata,
		Removed:   v.Removed,
	}, v.Signature)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrBadItemRecord):
		return fmt.Errorf("%w: the version is not complete (%w)", ErrInvalid, err)
	default:
		return fmt.Errorf("%w (%w)", ErrBadSignature, err)
	}
}

// CreateItem stores a new item with its first version, in one transaction: all
// of it or none. v.Number must be 1. owner is the owner's verifying key; the
// version is kept only if the owner signed it (ErrBadSignature or ErrUnsigned
// otherwise), so a client that is not the owner, or a copy of an old record,
// cannot put a value in the vault. An id that is already an item is refused
// with ErrExists and nothing is changed. The first version of an item is never a
// removal.
func (s *Store) CreateItem(ctx context.Context, owner crypto.VerifyingKey, v Version, lim ItemLimits) error {
	return s.CreateItems(ctx, owner, []Version{v}, lim)
}

// CreateItems stores several new items, each with its first version, in one
// transaction: all of them or none. Every version is checked as CreateItem checks
// one, and all of them before the first is written, so a version that is not fit
// to keep, or not signed by the owner, leaves the vault as it was. An id that is
// already an item, or that is given twice, is ErrExists and nothing is changed.
// An empty list is ErrInvalid.
func (s *Store) CreateItems(ctx context.Context, owner crypto.VerifyingKey, versions []Version, lim ItemLimits) error {
	if len(versions) == 0 {
		return fmt.Errorf("%w: there is nothing to store", ErrInvalid)
	}
	for _, v := range versions {
		if v.Number != 1 {
			return fmt.Errorf("%w: the first version of an item is number 1", ErrInvalid)
		}
		if v.Removed {
			return fmt.Errorf("%w: an item cannot start with its own removal", ErrInvalid)
		}
		if err := v.check(lim); err != nil {
			return err
		}
		if err := v.verify(owner); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not store the item: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	for _, v := range versions {
		if _, err := tx.ExecContext(ctx, `INSERT INTO items (id, created_at) VALUES (?, ?)`, v.ItemID[:], v.CreatedAt.Unix()); err != nil {
			if isDuplicate(err) {
				return ErrExists
			}
			return fmt.Errorf("could not store the item: %w", err)
		}
		if err := insertVersion(ctx, tx, v); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not store the item: %w", err)
	}
	return nil
}

// AddVersion stores a new version of an item. Old versions stay. v.Number must
// be the one after the newest the item has: the owner signs the number with the
// version, so the store does not pick it, and it never leaves a gap or reuses a
// number. A number that is not next, because another change got there first, is
// refused with ErrConflict; an item that does not exist, with ErrNotFound. As
// with CreateItem the version is kept only if the owner signed it, with the
// key owner.
//
// The version may be the owner's removal of the item (Removed): the last one it
// gets. An item whose newest version is a removal takes no version after it, a
// removal or a live one, and no grant: that is ErrRemoved, whatever the number.
func (s *Store) AddVersion(ctx context.Context, owner crypto.VerifyingKey, v Version, lim ItemLimits) error {
	if err := v.check(lim); err != nil {
		return err
	}
	if err := v.verify(owner); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not store the version: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	// The transaction holds the write lock from its first statement, so nobody
	// can add a version between this read and the insert below.
	var newest int
	err = tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(v.version), 0) FROM items i LEFT JOIN item_versions v ON v.item_id = i.id WHERE i.id = ? GROUP BY i.id`,
		v.ItemID[:]).Scan(&newest)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("could not store the version: %w", err)
	}
	gone, err := newestIsARemoval(ctx, tx, v.ItemID, newest)
	if err != nil {
		return fmt.Errorf("could not store the version: %w", err)
	}
	if gone {
		return ErrRemoved
	}
	if v.Number != newest+1 {
		return fmt.Errorf("%w: this is version %d, but the next one is %d", ErrConflict, v.Number, newest+1)
	}
	if err := insertVersion(ctx, tx, v); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not store the version: %w", err)
	}
	return nil
}

// newestIsARemoval says whether version newest of an item (its newest, as the
// caller read it in the same transaction) is stored as the owner's removal of the
// item. It reads the stored flag and does not check the signature: it is the
// store's own rule about what it keeps, and a reader checks the signature, which
// covers the flag, whenever it uses a version. A version that has no record, one
// from before records were kept, is not a removal.
func newestIsARemoval(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, id ID, newest int) (bool, error) {
	var removed int
	err := q.QueryRowContext(ctx, `SELECT removed FROM item_records WHERE item_id = ? AND version = ?`, id[:], newest).Scan(&removed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	return removed == 1, nil
}

func insertVersion(ctx context.Context, tx *sql.Tx, v Version) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, ?, ?, ?, ?)`,
		v.ItemID[:], v.Number, v.Value, v.Metadata, v.CreatedAt.Unix())
	if err != nil {
		if isDuplicate(err) {
			return fmt.Errorf("%w: version %d is already stored", ErrConflict, v.Number)
		}
		return fmt.Errorf("could not store the version: %w", err)
	}
	// The record goes in with the version, in the same transaction: a version
	// is never stored without the signature that says it is the owner's.
	removed := 0
	if v.Removed {
		removed = 1
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO item_records (item_id, version, signature, removed) VALUES (?, ?, ?, ?)`,
		v.ItemID[:], v.Number, v.Signature, removed); err != nil {
		return fmt.Errorf("could not store the version: %w", err)
	}
	return nil
}

// versionColumns are what a read selects from a version joined with its
// record. The record is a LEFT JOIN so that a version without one is noticed
// and reported, not silently left out.
const (
	versionColumns = `v.item_id, v.version, v.value, v.metadata, v.created_at, r.signature, COALESCE(r.removed, 0)`
	versionFrom    = `item_versions v LEFT JOIN item_records r ON r.item_id = v.item_id AND r.version = v.version`
)

// Every read below takes owner, the owner's verifying key, and checks the
// owner's signature on each version before it returns it. A version without a
// signature is ErrUnsigned and one whose signature does not match is
// ErrBadSignature: whoever holds the file, or the server it came from, cannot
// make the owner's device take a value that the owner did not sign. The key must
// be one the caller already trusts, never one read from this vault's own
// public_keys table when the caller is a client of a server it does not trust.
//
// The signature proves a version is the owner's, not that it is the newest: a
// server can show an older version with its own valid signature. A reader that
// has seen a higher number for the item must compare it with Number.

// Latest returns the newest version of an item, or ErrNotFound.
func (s *Store) Latest(ctx context.Context, owner crypto.VerifyingKey, id ID) (Version, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+versionColumns+` FROM `+versionFrom+` WHERE v.item_id = ? ORDER BY v.version DESC LIMIT 1`, id[:])
	return readVerified(row, owner, id)
}

// Version returns one version of an item, or ErrNotFound.
func (s *Store) Version(ctx context.Context, owner crypto.VerifyingKey, id ID, number int) (Version, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+versionColumns+` FROM `+versionFrom+` WHERE v.item_id = ? AND v.version = ?`, id[:], number)
	return readVerified(row, owner, id)
}

// Versions returns every version of an item, oldest first, or ErrNotFound. If
// the numbers do not run 1, 2, 3 without a gap the file was changed behind the
// store's back, and the answer is ErrCorrupt.
func (s *Store) Versions(ctx context.Context, owner crypto.VerifyingKey, id ID) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+versionColumns+` FROM `+versionFrom+` WHERE v.item_id = ? ORDER BY v.version`, id[:])
	if err != nil {
		return nil, fmt.Errorf("could not read the item: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []Version
	for rows.Next() {
		v, err := scanVersion(rows, id)
		if err != nil {
			return nil, err
		}
		if v.Number != len(out)+1 {
			return nil, fmt.Errorf("%w: item %s is missing version %d", ErrCorrupt, id, len(out)+1)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the item: %w", err)
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	// The shape of the whole history is right; now each version must be the
	// owner's. Nothing is returned if even one is not.
	for _, v := range out {
		if err := v.verifyRead(owner, id); err != nil {
			return nil, err
		}
	}
	// A removal is the last version an item gets. The flag of each is signed and
	// has just been checked, so a version after a removal is a history that the
	// owner's devices never write.
	for i, v := range out[:len(out)-1] {
		if v.Removed {
			return nil, fmt.Errorf("%w: item %s has a version after its removal in version %d", ErrCorrupt, id, out[i].Number)
		}
	}
	return out, nil
}

// Items lists every item, oldest first. It reads no value and no metadata.
func (s *Store) Items(ctx context.Context) ([]Item, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT i.id, i.created_at, COUNT(v.version), COALESCE(MAX(v.version), 0)
		 FROM items i LEFT JOIN item_versions v ON v.item_id = i.id
		 GROUP BY i.id ORDER BY i.created_at, i.id`)
	if err != nil {
		return nil, fmt.Errorf("could not read the items: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []Item
	for rows.Next() {
		var (
			id            []byte
			at            int64
			count, newest int
		)
		if err := rows.Scan(&id, &at, &count, &newest); err != nil {
			return nil, fmt.Errorf("could not read the items: %w", err)
		}
		if len(id) != IDSize {
			return nil, fmt.Errorf("%w: an item has a bad id", ErrCorrupt)
		}
		it := Item{CreatedAt: time.Unix(at, 0).UTC(), Latest: newest}
		copy(it.ID[:], id)
		if count == 0 || count != newest {
			return nil, fmt.Errorf("%w: item %s has missing versions", ErrCorrupt, it.ID)
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the items: %w", err)
	}
	return out, nil
}

// readVerified reads one row and checks the owner's signature on it.
func readVerified(r scanner, owner crypto.VerifyingKey, want ID) (Version, error) {
	v, err := scanVersion(r, want)
	if err != nil {
		return Version{}, err
	}
	if err := v.verifyRead(owner, want); err != nil {
		return Version{}, err
	}
	return v, nil
}

// verifyRead is verify for a version that was read, with the item and the number
// named in the error.
func (v Version) verifyRead(owner crypto.VerifyingKey, item ID) error {
	if err := v.verify(owner); err != nil {
		return fmt.Errorf("item %s, version %d: %w", item, v.Number, err)
	}
	return nil
}

// scanVersion reads one row and checks it again: whatever is in the file, only
// something that looks like what the store wrote leaves it. The signature is
// read but not checked here. want is the item that was asked for.
func scanVersion(r scanner, want ID) (Version, error) {
	var (
		id, value, metadata, signature []byte
		number, removed                int
		at                             int64
	)
	if err := r.Scan(&id, &number, &value, &metadata, &at, &signature, &removed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Version{}, ErrNotFound
		}
		return Version{}, fmt.Errorf("could not read a version: %w", err)
	}
	if len(id) != IDSize || number < 1 || (removed != 0 && removed != 1) {
		return Version{}, fmt.Errorf("%w: a version has a bad id, number or mark", ErrCorrupt)
	}
	v := Version{Number: number, Value: value, Metadata: metadata, CreatedAt: time.Unix(at, 0).UTC(), Signature: signature, Removed: removed == 1}
	copy(v.ItemID[:], id)
	// The size limit is not applied here, only the shape: a value that was
	// sealed under a larger limit than today's is still the owner's value.
	if _, err := crypto.AgeFile(value); err != nil {
		return Version{}, fmt.Errorf("%w: version %d of item %s has no sealed value", ErrCorrupt, number, want)
	}
	if _, err := crypto.AgeFile(metadata); err != nil {
		return Version{}, fmt.Errorf("%w: version %d of item %s has no sealed metadata", ErrCorrupt, number, want)
	}
	return v, nil
}
