package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/comasz/q-coffer/internal/crypto"
)

// FirstRecipientSerial is the serial of the record that a setup stores for each
// of the two roles. A key that replaced one of them would take a higher serial.
const FirstRecipientSerial uint64 = 1

// roleKind says which kind of public key the key of a role is stored as. A role
// that is not listed has no key here.
func roleKind(role crypto.RecipientRole) (KeyKind, bool) {
	switch role {
	case crypto.RoleRecovery:
		return KeyRecovery, true
	case crypto.RoleBreakGlass:
		return KeyBreakGlass, true
	default:
		return 0, false
	}
}

// signedRecipient is a record of a setup and the owner's signature on it.
type signedRecipient struct {
	record    crypto.RecipientRecord
	signature []byte
}

// recipientRecords returns the two records that a setup must be signed with, in
// a fixed order: the recovery key's, then the break-glass key's. Each names the
// key entry and the key that the setup stores, so a signature can only be for
// exactly the rows Initialize writes.
func (su Setup) recipientRecords() [2]signedRecipient {
	return [2]signedRecipient{
		{crypto.RecipientRecord{Role: crypto.RoleRecovery, KeyID: su.RecoveryID, Serial: FirstRecipientSerial, Recipient: su.RecoveryRecipient}, su.RecoverySignature},
		{crypto.RecipientRecord{Role: crypto.RoleBreakGlass, KeyID: su.BreakGlassID, Serial: FirstRecipientSerial, Recipient: su.BreakGlassRecipient}, su.BreakGlassSignature},
	}
}

// checkRecipientRecords refuses a setup whose recovery or break-glass key is not
// vouched for by the owner: a missing signature is [ErrUnsigned], one that does
// not match the key, role and entry the setup stores, or that another key made,
// is [ErrBadSignature]. It is checked with the owner's key from this same
// setup, which is the key the vault is being given: a vault never holds a record
// that its own owner key does not verify.
func (su Setup) checkRecipientRecords() error {
	for _, r := range su.recipientRecords() {
		if len(r.signature) == 0 {
			return fmt.Errorf("%w: the %s key has no signature from the owner", ErrUnsigned, r.record.Role)
		}
		// The setup's own checks have already refused a missing id or key, so the
		// record is whole here and any error is about the signature.
		if err := crypto.VerifyRecipientRecord(su.OwnerSigning, r.record, r.signature); err != nil {
			return fmt.Errorf("%w (%w): the %s key", ErrBadSignature, err, r.record.Role)
		}
	}
	return nil
}

// insertRecipientRecords writes the setup's two records with db, which is the
// transaction of Initialize.
func (su Setup) insertRecipientRecords(ctx context.Context, db execer) error {
	for _, r := range su.recipientRecords() {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (?, ?, ?, ?)`,
			int(r.record.Role), int64(r.record.Serial), r.record.KeyID[:], r.signature); err != nil { //nolint:gosec // FirstRecipientSerial is 1
			return fmt.Errorf("could not set the vault up: %w", err)
		}
	}
	return nil
}

// TrustedRecipient is a key that the owner has said a role seals to, read from
// the vault and checked.
type TrustedRecipient struct {
	// Role is the role that was asked for.
	Role crypto.RecipientRole
	// KeyID is the vault's id for the key entry.
	KeyID ID
	// Serial is the serial of the owner's record that names it.
	Serial uint64
	// Recipient is the key. It is the one the record's signature covers.
	Recipient crypto.Recipient
}

// TrustedRecipient returns the key the owner has signed for a role: the one
// that a device seals a secret to for the recovery or the break-glass role. It
// is what the owner's device must use, and never a key it found in the list of
// public keys ([Store.PublicKey], [Store.PublicKeys]), because that list is rows
// that anyone who can write the file can add or change.
//
// owner must be the owner's verifying key from the owner's own key folder, never
// the one in this vault's list: a vault that picked the key that checks its own
// records could make any record check out. The answer is the record with the
// highest serial for the role, rebuilt from the key entry it names and checked
// with the owner's signature; if that record is missing or does not check, the
// answer is an error and never an older record or another key.
//
// The errors: [ErrNotFound] if the vault has no key for the role at all;
// [ErrUnsigned] if it has one and no record of the owner's; [ErrBadSignature] if
// the record does not match the key (the key was swapped, or the record moved or
// changed, or another key signed it); [ErrCorrupt] if a row is not what the store
// writes (the entry is missing, has no recipient, or is of another kind); and
// [ErrInvalid] for a zero owner key or a role that does not exist.
func (s *Store) TrustedRecipient(ctx context.Context, owner crypto.VerifyingKey, role crypto.RecipientRole) (TrustedRecipient, error) {
	kind, ok := roleKind(role)
	if !ok {
		return TrustedRecipient{}, fmt.Errorf("%w: there is no such role", ErrInvalid)
	}
	if owner.IsZero() {
		return TrustedRecipient{}, fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}

	var (
		serial        int64
		keyID, sig    []byte
		keyKind       sql.NullInt64
		recipientText []byte
	)
	// LEFT JOIN: a record whose key entry is gone is a damaged vault, which is
	// different from a role that has no record.
	err := s.db.QueryRowContext(ctx,
		`SELECT r.serial, r.key_id, r.signature, k.kind, k.recipient
		   FROM recipient_records r LEFT JOIN public_keys k ON k.id = r.key_id
		  WHERE r.role = ? ORDER BY r.serial DESC LIMIT 1`, int(role)).
		Scan(&serial, &keyID, &sig, &keyKind, &recipientText)
	if errors.Is(err, sql.ErrNoRows) {
		return TrustedRecipient{}, s.noRecordFor(ctx, role, kind)
	}
	if err != nil {
		return TrustedRecipient{}, fmt.Errorf("could not read the %s key: %w", role, err)
	}

	if serial < 1 || len(keyID) != IDSize {
		return TrustedRecipient{}, fmt.Errorf("%w: the record of the %s key has a bad serial or entry", ErrCorrupt, role)
	}
	if !keyKind.Valid {
		return TrustedRecipient{}, fmt.Errorf("%w: the %s key's entry is not in the vault", ErrCorrupt, role)
	}
	if KeyKind(keyKind.Int64) != kind {
		return TrustedRecipient{}, fmt.Errorf("%w: the entry the %s record names is a key of another kind", ErrCorrupt, role)
	}
	if recipientText == nil {
		return TrustedRecipient{}, fmt.Errorf("%w: the %s key's entry has no recipient", ErrCorrupt, role)
	}
	recipient, err := crypto.ParseRecipient(string(recipientText))
	if err != nil {
		return TrustedRecipient{}, fmt.Errorf("%w: the %s key's entry has no valid recipient", ErrCorrupt, role)
	}

	out := TrustedRecipient{Role: role, Serial: uint64(serial), Recipient: recipient} //nolint:gosec // checked to be 1 or more
	copy(out.KeyID[:], keyID)
	record := crypto.RecipientRecord{Role: role, KeyID: out.KeyID, Serial: out.Serial, Recipient: recipient}
	if err := crypto.VerifyRecipientRecord(owner, record, sig); err != nil {
		if errors.Is(err, crypto.ErrBadRecipientRecord) {
			return TrustedRecipient{}, fmt.Errorf("%w: the record of the %s key is not whole", ErrCorrupt, role)
		}
		return TrustedRecipient{}, fmt.Errorf("%w (%w): the %s key in the vault is not the one the owner signed", ErrBadSignature, err, role)
	}
	return out, nil
}

// noRecordFor is the answer when a role has no record: the vault holds a key of
// that kind that nobody vouched for ([ErrUnsigned]), or it holds none ([ErrNotFound]).
func (s *Store) noRecordFor(ctx context.Context, role crypto.RecipientRole, kind KeyKind) error {
	var have int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM public_keys WHERE kind = ?`, int(kind)).Scan(&have); err != nil {
		return fmt.Errorf("could not read the %s key: %w", role, err)
	}
	if have == 0 {
		return ErrNotFound
	}
	return fmt.Errorf("%w: the vault has a %s key, and the owner has not signed that it is the one to use", ErrUnsigned, role)
}
