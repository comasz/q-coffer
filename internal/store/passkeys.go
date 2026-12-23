package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The sizes the WebAuthn standard gives a credential id, and the most a stored
// public key may take (an ML-DSA-87 key, the largest there is, is about 2.6 KB).
const (
	MinCredentialIDLen = 16
	MaxCredentialIDLen = 1023
	MaxPasskeyKeyLen   = 8192
)

// ErrTooManyPasskeys means the vault already holds as many passkeys as it is set
// to keep.
var ErrTooManyPasskeys = errors.New("the vault already holds as many passkeys as it is set to keep: remove one first")

// Passkey is a passkey the owner registered. It holds the public half only: the
// private half never leaves the owner's phone or laptop. It has no name, because
// the vault keeps no names.
type Passkey struct {
	// ID is the vault's own id for it, and Owner the owner key entry that
	// registered it.
	ID, Owner ID
	// CredentialID is what the device calls the passkey, and PublicKey the
	// passkey's public key in the COSE form of the standard. The store checks
	// their sizes; whoever uses the key parses it.
	CredentialID []byte
	PublicKey    []byte
	// SignCount is the device's use counter as of the last login.
	SignCount uint32
	// BackupEligible says the passkey may be copied to the account's other
	// devices, and BackupState that it has been.
	BackupEligible, BackupState bool
	AddedAt                     time.Time
	// LastUsedAt is the time of the last login, and the zero time before the first.
	LastUsedAt time.Time
}

const passkeyColumns = `id, owner, credential_id, public_key, sign_count, flags, created_at, last_used_at` //nolint:gosec // column names, not credentials

const (
	flagBackupEligible = 1
	flagBackupState    = 2
)

func (p Passkey) flags() int {
	var f int
	if p.BackupEligible {
		f |= flagBackupEligible
	}
	if p.BackupState {
		f |= flagBackupState
	}
	return f
}

// AddPasskey stores a passkey that a registration produced. It refuses one that
// is not whole (ErrInvalid), an owner that is not a key entry with a signing key
// of the owner's kind (ErrNotFound if there is none, ErrInvalid for another
// kind), a credential id or an id that is stored already (ErrExists) and, when
// the vault holds max passkeys, any more (ErrTooManyPasskeys). The check of the
// count and the write are one transaction under the write lock, so two writers
// cannot both take the last place. Nothing is stored when it is refused.
func (s *Store) AddPasskey(ctx context.Context, p Passkey, max int) error {
	switch {
	case p.ID.IsZero() || p.Owner.IsZero():
		return fmt.Errorf("%w: a passkey needs an id and an owner", ErrInvalid)
	case len(p.CredentialID) < MinCredentialIDLen || len(p.CredentialID) > MaxCredentialIDLen:
		return fmt.Errorf("%w: a passkey's credential id has %d to %d bytes", ErrInvalid, MinCredentialIDLen, MaxCredentialIDLen)
	case len(p.PublicKey) < 8 || len(p.PublicKey) > MaxPasskeyKeyLen:
		return fmt.Errorf("%w: a passkey's public key has 8 to %d bytes", ErrInvalid, MaxPasskeyKeyLen)
	case p.BackupState && !p.BackupEligible:
		return fmt.Errorf("%w: a passkey that was copied must have been allowed to be", ErrInvalid)
	case p.AddedAt.Unix() < 0 || p.AddedAt.Unix() > 1<<50:
		return fmt.Errorf("%w: the time is out of range", ErrInvalid)
	case !p.LastUsedAt.IsZero():
		return fmt.Errorf("%w: a new passkey has not been used", ErrInvalid)
	case max < 1:
		return fmt.Errorf("%w: the most passkeys must be at least 1", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not store the passkey: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo

	var kind int
	var hasKey bool
	err = tx.QueryRowContext(ctx, `SELECT kind, verifying_key IS NOT NULL FROM public_keys WHERE id = ?`, p.Owner[:]).Scan(&kind, &hasKey)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("could not store the passkey: %w", err)
	case KeyKind(kind) != KeyOwner || !hasKey:
		return fmt.Errorf("%w: only the owner's key can add a passkey", ErrInvalid)
	}
	var have int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys`).Scan(&have); err != nil {
		return fmt.Errorf("could not store the passkey: %w", err)
	}
	if have >= max {
		return ErrTooManyPasskeys
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO passkeys (`+passkeyColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		p.ID[:], p.Owner[:], p.CredentialID, p.PublicKey, int64(p.SignCount), p.flags(), p.AddedAt.Unix())
	if err != nil {
		if isDuplicate(err) {
			return ErrExists
		}
		return fmt.Errorf("could not store the passkey: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not store the passkey: %w", err)
	}
	return nil
}

// Passkey returns the passkey with this id, or ErrNotFound.
func (s *Store) Passkey(ctx context.Context, id ID) (Passkey, error) {
	return scanPasskey(s.db.QueryRowContext(ctx, `SELECT `+passkeyColumns+` FROM passkeys WHERE id = ?`, id[:]))
}

// PasskeyByCredential returns the passkey whose credential id this is, or
// ErrNotFound. It is how a login finds the passkey a device answered with.
func (s *Store) PasskeyByCredential(ctx context.Context, credentialID []byte) (Passkey, error) {
	return scanPasskey(s.db.QueryRowContext(ctx, `SELECT `+passkeyColumns+` FROM passkeys WHERE credential_id = ?`, credentialID))
}

// Passkeys returns every passkey, oldest first.
func (s *Store) Passkeys(ctx context.Context) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+passkeyColumns+` FROM passkeys ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("could not read the passkeys: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the passkeys: %w", err)
	}
	return out, nil
}

// RecordPasskeyUse writes down a login with a passkey: the device's new use
// counter, whether the passkey has been copied to other devices, and the time. The
// counter must be above the stored one (a device that keeps none says 0 every
// time, and then 0 is accepted); otherwise another device may hold a copy of the
// key, or the same answer was sent twice, and nothing is written (ErrConflict).
// The check and the write are one transaction under the write lock, so two
// logins that arrive together cannot both be accepted with the same counter.
// A passkey that is not stored is ErrNotFound.
func (s *Store) RecordPasskeyUse(ctx context.Context, id ID, signCount uint32, backupState bool, at time.Time) error {
	if at.Unix() < 0 || at.Unix() > 1<<50 {
		return fmt.Errorf("%w: the time is out of range", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not write down the login: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	var stored int64
	var flags int
	err = tx.QueryRowContext(ctx, `SELECT sign_count, flags FROM passkeys WHERE id = ?`, id[:]).Scan(&stored, &flags)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("could not write down the login: %w", err)
	}
	rises := int64(signCount) > stored || (signCount == 0 && stored == 0)
	if !rises {
		return ErrConflict
	}
	if backupState && flags&flagBackupEligible == 0 {
		return fmt.Errorf("%w: a passkey that was copied must have been allowed to be", ErrInvalid)
	}
	flags &^= flagBackupState
	if backupState {
		flags |= flagBackupState
	}
	if _, err := tx.ExecContext(ctx, `UPDATE passkeys SET sign_count = ?, flags = ?, last_used_at = ? WHERE id = ?`,
		int64(signCount), flags, at.Unix(), id[:]); err != nil {
		return fmt.Errorf("could not write down the login: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not write down the login: %w", err)
	}
	return nil
}

// RemovePasskey deletes a passkey, or says ErrNotFound if there is none with this
// id. A device that holds the private half can no longer log in with it.
func (s *Store) RemovePasskey(ctx context.Context, id ID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ?`, id[:])
	if err != nil {
		return fmt.Errorf("could not remove the passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err != nil {
			return fmt.Errorf("could not remove the passkey: %w", err)
		}
		return ErrNotFound
	}
	return nil
}

// scanPasskey reads one row and checks it again, whatever is in the file: a row
// that no registration could have made is damaged, never returned.
func scanPasskey(r scanner) (Passkey, error) {
	var (
		id, owner, cred, key []byte
		count, added, used   int64
		flags                int
		p                    Passkey
	)
	if err := r.Scan(&id, &owner, &cred, &key, &count, &flags, &added, &used); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Passkey{}, ErrNotFound
		}
		return Passkey{}, fmt.Errorf("could not read a passkey: %w", err)
	}
	switch {
	case len(id) != IDSize || len(owner) != IDSize:
		return Passkey{}, fmt.Errorf("%w: a passkey has a bad id", ErrCorrupt)
	case len(cred) < MinCredentialIDLen || len(cred) > MaxCredentialIDLen:
		return Passkey{}, fmt.Errorf("%w: a passkey has a credential id of the wrong size", ErrCorrupt)
	case len(key) < 8 || len(key) > MaxPasskeyKeyLen:
		return Passkey{}, fmt.Errorf("%w: a passkey has a public key of the wrong size", ErrCorrupt)
	case count < 0 || count > 1<<32-1:
		return Passkey{}, fmt.Errorf("%w: a passkey has a use counter out of range", ErrCorrupt)
	case flags < 0 || flags > flagBackupEligible|flagBackupState || (flags&flagBackupState != 0 && flags&flagBackupEligible == 0):
		return Passkey{}, fmt.Errorf("%w: a passkey has flags that no passkey has", ErrCorrupt)
	case added < 0 || used < 0:
		return Passkey{}, fmt.Errorf("%w: a passkey has a time before 1970", ErrCorrupt)
	}
	copy(p.ID[:], id)
	copy(p.Owner[:], owner)
	if p.ID.IsZero() || p.Owner.IsZero() {
		return Passkey{}, fmt.Errorf("%w: a passkey has a bad id", ErrCorrupt)
	}
	p.CredentialID = append([]byte(nil), cred...)
	p.PublicKey = append([]byte(nil), key...)
	p.SignCount = uint32(count)
	p.BackupEligible = flags&flagBackupEligible != 0
	p.BackupState = flags&flagBackupState != 0
	p.AddedAt = time.Unix(added, 0).UTC()
	if used != 0 {
		p.LastUsedAt = time.Unix(used, 0).UTC()
	}
	return p, nil
}
