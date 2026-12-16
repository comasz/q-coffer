package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// Version is one version of an item: a sealed value and its sealed metadata.
// Both are sealed messages that the store never opens. The value holds the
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

// CreateItem stores a new item with its first version, in one transaction: all
// of it or none. v.Number must be 1. An id that is already an item is refused
// with ErrExists and nothing is changed.
func (s *Store) CreateItem(ctx context.Context, v Version, lim ItemLimits) error {
	if v.Number != 1 {
		return fmt.Errorf("%w: the first version of an item is number 1", ErrInvalid)
	}
	if err := v.check(lim); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not store the item: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	if _, err := tx.ExecContext(ctx, `INSERT INTO items (id, created_at) VALUES (?, ?)`, v.ItemID[:], v.CreatedAt.Unix()); err != nil {
		if isDuplicate(err) {
			return ErrExists
		}
		return fmt.Errorf("could not store the item: %w", err)
	}
	if err := insertVersion(ctx, tx, v); err != nil {
		return err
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
// refused with ErrConflict; an item that does not exist, with ErrNotFound.
func (s *Store) AddVersion(ctx context.Context, v Version, lim ItemLimits) error {
	if err := v.check(lim); err != nil {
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
	return nil
}

const versionColumns = `item_id, version, value, metadata, created_at`

// Latest returns the newest version of an item, or ErrNotFound.
func (s *Store) Latest(ctx context.Context, id ID) (Version, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+versionColumns+` FROM item_versions WHERE item_id = ? ORDER BY version DESC LIMIT 1`, id[:])
	return scanVersion(row, id)
}

// Version returns one version of an item, or ErrNotFound.
func (s *Store) Version(ctx context.Context, id ID, number int) (Version, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+versionColumns+` FROM item_versions WHERE item_id = ? AND version = ?`, id[:], number)
	return scanVersion(row, id)
}

// Versions returns every version of an item, oldest first, or ErrNotFound. If
// the numbers do not run 1, 2, 3 without a gap the file was changed behind the
// store's back, and the answer is ErrCorrupt.
func (s *Store) Versions(ctx context.Context, id ID) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+versionColumns+` FROM item_versions WHERE item_id = ? ORDER BY version`, id[:])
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

// scanVersion reads one row and checks it again: whatever is in the file, only
// something that looks like what the store wrote leaves it. want is the item
// that was asked for.
func scanVersion(r scanner, want ID) (Version, error) {
	var (
		id, value, metadata []byte
		number              int
		at                  int64
	)
	if err := r.Scan(&id, &number, &value, &metadata, &at); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Version{}, ErrNotFound
		}
		return Version{}, fmt.Errorf("could not read a version: %w", err)
	}
	if len(id) != IDSize || number < 1 {
		return Version{}, fmt.Errorf("%w: a version has a bad id or number", ErrCorrupt)
	}
	v := Version{Number: number, Value: value, Metadata: metadata, CreatedAt: time.Unix(at, 0).UTC()}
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
