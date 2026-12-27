package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// ErrAlreadySetUp means the vault already has an owner, a recovery or a
// break-glass key. A vault is set up once: a second owner's keys would take the
// place of the first's without anyone having said so.
var ErrAlreadySetUp = errors.New("this vault was set up already: it holds an owner, recovery or break-glass key")

// ShareHolder says who a share of the break-glass key is for. The numbers are
// stored: never change one, only add.
type ShareHolder int

// The holders there are so far.
const (
	// ShareOwner is the owner's share, "D": a sealed message that only the owner's
	// identity opens.
	ShareOwner ShareHolder = 1
	// ShareServer is the server's share, "S": a share in the form Share.Export
	// writes, which the server keeps in the clear because it has to hand it out,
	// sealed for one device, once the owner has approved.
	ShareServer ShareHolder = 2
)

// Setup is everything a new vault is given when the owner sets it up, in one
// piece, so that a vault is never left with some of it: the owner's keys, the
// recovery key's public half, the break-glass key's public half, the owner's
// signatures that those two are the keys to use, and the two shares the
// break-glass private key was split into.
//
// It holds public keys and shares only. The private keys of the owner stay on
// the owner's device, the recovery key goes onto the kit and nowhere else, and
// the whole break-glass key never exists outside the device that made it, for
// the time it takes to split it.
type Setup struct {
	// OwnerID, OwnerSigning and OwnerRecipient are the owner's key entry: the
	// ML-DSA-65 key that signs, and the age recipient that secrets are sealed to.
	OwnerID        ID
	OwnerSigning   crypto.VerifyingKey
	OwnerRecipient crypto.Recipient
	// RecoveryID and RecoveryRecipient are the recovery key's entry. Its private
	// half is on the recovery kit only.
	RecoveryID        ID
	RecoveryRecipient crypto.Recipient
	// BreakGlassID and BreakGlassRecipient are the break-glass key's entry. Its
	// private half was split into the two shares below.
	BreakGlassID        ID
	BreakGlassRecipient crypto.Recipient
	// RecoverySignature and BreakGlassSignature are the owner's signatures on the
	// records that say these two keys are the ones their roles seal to (serial
	// [FirstRecipientSerial], see [crypto.RecipientRecord]). Initialize checks
	// them with OwnerSigning before it writes anything, and keeps them, so that a
	// device can later tell the keys the owner chose from keys that someone who
	// can write the file put in their place.
	RecoverySignature, BreakGlassSignature []byte
	// OwnerShare is the owner's share of that key, sealed to OwnerRecipient.
	OwnerShare []byte
	// ServerShare is the server's share. The store keeps a copy of its bytes and
	// erases its own copy; the caller destroys the share it holds.
	ServerShare *crypto.Share
	// At is when the keys were made.
	At time.Time
}

// check refuses a setup that is not whole, before anything is written.
func (su Setup) check(lim crypto.Limits) error {
	switch {
	case su.OwnerID.IsZero() || su.RecoveryID.IsZero() || su.BreakGlassID.IsZero():
		return fmt.Errorf("%w: every key needs an id", ErrInvalid)
	case su.OwnerID == su.RecoveryID || su.OwnerID == su.BreakGlassID || su.RecoveryID == su.BreakGlassID:
		return fmt.Errorf("%w: the owner, recovery and break-glass keys need ids of their own", ErrInvalid)
	case su.OwnerSigning.IsZero() || su.OwnerRecipient.IsZero():
		return fmt.Errorf("%w: the owner needs a signing key and a recipient", ErrInvalid)
	case su.RecoveryRecipient.IsZero() || su.BreakGlassRecipient.IsZero():
		return fmt.Errorf("%w: the recovery and break-glass keys need a recipient", ErrInvalid)
	case su.OwnerRecipient == su.RecoveryRecipient || su.OwnerRecipient == su.BreakGlassRecipient || su.RecoveryRecipient == su.BreakGlassRecipient:
		return fmt.Errorf("%w: one key cannot hold two roles", ErrInvalid)
	case su.At.Unix() < 0 || su.At.Unix() > 1<<50:
		return fmt.Errorf("%w: the time is out of range", ErrInvalid)
	}
	// The owner's share must be a sealed message, and not the share itself: the
	// store holds no key and cannot open it, but it can refuse what is plainly
	// not sealed (a share, a key, text).
	if err := crypto.CheckSealed(su.OwnerShare, lim); err != nil {
		return fmt.Errorf("%w: the owner's share is not a sealed message", ErrInvalid)
	}
	return su.checkRecipientRecords()
}

// Initialize sets a new vault up: it stores the owner's, the recovery and the
// break-glass public keys, and the two shares of the break-glass key, in one
// transaction under the write lock. Either all of it is stored or none of it is,
// and a vault that holds an owner, a recovery or a break-glass key already is
// refused with [ErrAlreadySetUp], so two setups that race have one winner and
// the loser changes nothing.
//
// lim are the limits a sealed message is held to (the owner's share is one).
func (s *Store) Initialize(ctx context.Context, su Setup, lim crypto.Limits) error {
	if err := su.check(lim); err != nil {
		return err
	}
	server, err := su.ServerShare.Export()
	if err != nil {
		return fmt.Errorf("%w: there is no server share to keep", ErrInvalid)
	}
	defer clear(server)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not set the vault up: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo

	var have int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM public_keys WHERE kind IN (?, ?, ?)`,
		int(KeyOwner), int(KeyRecovery), int(KeyBreakGlass)).Scan(&have); err != nil {
		return fmt.Errorf("could not set the vault up: %w", err)
	}
	if have > 0 {
		return ErrAlreadySetUp
	}
	for _, k := range []PublicKey{
		{ID: su.OwnerID, Kind: KeyOwner, Signing: su.OwnerSigning, Recipient: su.OwnerRecipient, AddedAt: su.At},
		{ID: su.RecoveryID, Kind: KeyRecovery, Recipient: su.RecoveryRecipient, AddedAt: su.At},
		{ID: su.BreakGlassID, Kind: KeyBreakGlass, Recipient: su.BreakGlassRecipient, AddedAt: su.At},
	} {
		if err := insertKey(ctx, tx, k); err != nil {
			return err
		}
	}
	if err := su.insertRecipientRecords(ctx, tx); err != nil {
		return err
	}
	for _, sh := range []struct {
		holder ShareHolder
		bytes  []byte
	}{{ShareOwner, su.OwnerShare}, {ShareServer, server}} {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, ?, ?, ?)`,
			su.BreakGlassID[:], int(sh.holder), sh.bytes, su.At.Unix()); err != nil {
			return fmt.Errorf("could not set the vault up: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not set the vault up: %w", err)
	}
	return nil
}

// BreakGlassShares holds the two shares of one break-glass key. The caller
// destroys Server when done.
type BreakGlassShares struct {
	// Owner is the owner's share, a sealed message only the owner's identity opens.
	Owner []byte
	// Server is the server's share.
	Server *crypto.Share
}

// BreakGlassShares returns the shares kept for the break-glass key with this id:
// ErrNotFound if there is no such key or no shares, and ErrCorrupt if a share is
// missing or is not one the store could have written. Both are checked again on
// every read, as public keys are.
func (s *Store) BreakGlassShares(ctx context.Context, key ID) (out BreakGlassShares, err error) {
	var kind int
	err = s.db.QueryRowContext(ctx, `SELECT kind FROM public_keys WHERE id = ?`, key[:]).Scan(&kind)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && KeyKind(kind) != KeyBreakGlass):
		return BreakGlassShares{}, ErrNotFound
	case err != nil:
		return BreakGlassShares{}, fmt.Errorf("could not read the shares: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT holder, share FROM breakglass_shares WHERE key_id = ? ORDER BY holder`, key[:])
	if err != nil {
		return BreakGlassShares{}, fmt.Errorf("could not read the shares: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	// Whatever way this ends in an error, no share is handed out or left behind.
	defer func() {
		if err != nil {
			out.Server.Destroy()
			out = BreakGlassShares{}
		}
	}()
	for rows.Next() {
		var holder int
		var share []byte
		if err = rows.Scan(&holder, &share); err != nil {
			return out, fmt.Errorf("could not read the shares: %w", err)
		}
		switch ShareHolder(holder) {
		case ShareOwner:
			if _, err = crypto.AgeFile(share); err != nil {
				return out, fmt.Errorf("%w: the owner's share is not a sealed message", ErrCorrupt)
			}
			out.Owner = share
		case ShareServer:
			out.Server, err = crypto.ParseShare(share)
			clear(share)
			if err != nil {
				return out, fmt.Errorf("%w: the server's share is not a share", ErrCorrupt)
			}
		}
		// Another holder is a share this version has no use for: left alone.
	}
	if err = rows.Err(); err != nil {
		return out, fmt.Errorf("could not read the shares: %w", err)
	}
	switch {
	case out.Owner == nil && out.Server == nil:
		err = ErrNotFound
	case out.Owner == nil || out.Server == nil:
		err = fmt.Errorf("%w: a share of the break-glass key is missing", ErrCorrupt)
	}
	return out, err
}
