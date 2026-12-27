package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// KeyKind says whose public key a stored key is.
type KeyKind int

// The kinds of public key the vault keeps. The numbers are stored: never
// change one, only add.
const (
	KeyOwner      KeyKind = 1 // the owner's signing key and recipient
	KeyRecovery   KeyKind = 2 // the recovery kit's recipient
	KeyBreakGlass KeyKind = 3 // the break-glass recipient
	KeyAgent      KeyKind = 4 // a paired agent
	KeyDevice     KeyKind = 5 // a device the owner added, such as a phone
)

// Valid reports whether k is one of the kinds above.
func (k KeyKind) Valid() bool { return k >= KeyOwner && k <= KeyDevice }

// PublicKey is a public key the vault knows. It holds public material only:
// the types of its fields cannot hold a private key, and the store parses both
// again when it reads them back.
type PublicKey struct {
	ID   ID
	Kind KeyKind
	// Signing is the ML-DSA-65 verifying key, or the zero value if this entry
	// has none.
	Signing crypto.VerifyingKey
	// Recipient is the age hybrid recipient, or the zero value if this entry
	// has none.
	Recipient crypto.Recipient
	AddedAt   time.Time
}

// AddPublicKey stores a public key. The id, and each key, may be stored only
// once: a key that is already known under another id is refused, so one key
// can never hold two roles.
func (s *Store) AddPublicKey(ctx context.Context, k PublicKey) error {
	return insertKey(ctx, s.db, k)
}

// execer is what a database and a transaction have in common.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertKey checks a public key and writes it with db, which is the database or
// a transaction of it.
func insertKey(ctx context.Context, db execer, k PublicKey) error {
	if k.ID.IsZero() {
		return fmt.Errorf("%w: a key needs an id", ErrInvalid)
	}
	if !k.Kind.Valid() {
		return fmt.Errorf("%w: unknown kind of key %d", ErrInvalid, int(k.Kind))
	}
	if k.Signing.IsZero() && k.Recipient.IsZero() {
		return fmt.Errorf("%w: a key entry needs a verifying key or a recipient", ErrInvalid)
	}
	var signing, recipient any // nil stores NULL
	if !k.Signing.IsZero() {
		signing = k.Signing.Bytes()
	}
	if !k.Recipient.IsZero() {
		recipient = []byte(k.Recipient.String())
	}
	_, err := db.ExecContext(ctx,
		`INSERT INTO public_keys (id, kind, verifying_key, recipient, created_at) VALUES (?, ?, ?, ?, ?)`,
		k.ID[:], int(k.Kind), signing, recipient, k.AddedAt.Unix())
	if err != nil {
		if isDuplicate(err) {
			return ErrExists
		}
		return fmt.Errorf("could not store the key: %w", err)
	}
	return nil
}

// PublicKey returns the key stored under id, or ErrNotFound.
//
// The rows are the vault's own and anyone who can write the file can add or
// change one. Never seal a secret to a recipient read here: for the recovery and
// break-glass keys use [Store.TrustedRecipient], which checks the owner's
// signature.
func (s *Store) PublicKey(ctx context.Context, id ID) (PublicKey, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, kind, verifying_key, recipient, created_at FROM public_keys WHERE id = ?`, id[:])
	k, err := scanKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicKey{}, ErrNotFound
	}
	return k, err
}

// PublicKeys returns every stored key of the given kind, oldest first. See
// [Store.PublicKey] for why a recipient read here is not to be sealed to.
func (s *Store) PublicKeys(ctx context.Context, kind KeyKind) ([]PublicKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, kind, verifying_key, recipient, created_at FROM public_keys WHERE kind = ? ORDER BY created_at, id`, int(kind))
	if err != nil {
		return nil, fmt.Errorf("could not read the keys: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []PublicKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the keys: %w", err)
	}
	return out, nil
}

type scanner interface{ Scan(dest ...any) error }

// scanKey reads one row and checks it again: whatever is in the file, only a
// valid public key leaves the store.
func scanKey(r scanner) (PublicKey, error) {
	var (
		id, signing, recipient []byte
		kind                   int
		at                     int64
		k                      PublicKey
	)
	if err := r.Scan(&id, &kind, &signing, &recipient, &at); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PublicKey{}, err
		}
		return PublicKey{}, fmt.Errorf("could not read a key: %w", err)
	}
	if len(id) != IDSize || !KeyKind(kind).Valid() {
		return PublicKey{}, fmt.Errorf("%w: a key has a bad id or kind", ErrCorrupt)
	}
	copy(k.ID[:], id)
	k.Kind = KeyKind(kind)
	k.AddedAt = time.Unix(at, 0).UTC()
	if signing != nil {
		v, err := crypto.ParseVerifyingKey(signing)
		if err != nil {
			return PublicKey{}, fmt.Errorf("%w: key %s has no valid verifying key", ErrCorrupt, k.ID)
		}
		k.Signing = v
	}
	if recipient != nil {
		rc, err := crypto.ParseRecipient(string(recipient))
		if err != nil {
			return PublicKey{}, fmt.Errorf("%w: key %s has no valid recipient", ErrCorrupt, k.ID)
		}
		k.Recipient = rc
	}
	if k.Signing.IsZero() && k.Recipient.IsZero() {
		return PublicKey{}, fmt.Errorf("%w: key %s holds no key", ErrCorrupt, k.ID)
	}
	return k, nil
}

// isDuplicate reports whether err is a violated UNIQUE or PRIMARY KEY rule. A
// failed CHECK is something else: the caller sent a bad record.
func isDuplicate(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || e.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
}
