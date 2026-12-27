package crypto

import (
	"crypto/sha512"
	"encoding/binary"
)

// RecipientRole says what a public key is for in the owner's own set of keys:
// who else, besides the owner, a secret is sealed to. The numbers are signed:
// never change one, only add.
type RecipientRole uint8

const (
	// RoleRecovery is the recovery key, whose private half is on the printed kit.
	// Every secret is sealed to it, so that the kit opens everything.
	RoleRecovery RecipientRole = iota + 1

	// RoleBreakGlass is the break-glass key, whose private half exists only as
	// shares. Break-glass items are sealed to it and to the recovery key.
	RoleBreakGlass
)

// Valid reports whether r is one of the roles above.
func (r RecipientRole) Valid() bool { return r == RoleRecovery || r == RoleBreakGlass }

// String returns the name of the role, such as "recovery", for messages to the
// owner.
func (r RecipientRole) String() string {
	switch r {
	case RoleRecovery:
		return "recovery"
	case RoleBreakGlass:
		return "break-glass"
	default:
		return "unknown role"
	}
}

// RecipientRecord is what the owner signs to say which public key a role seals
// to. A device that is about to seal a secret reads the recovery key from the
// vault, and the vault is a file that someone else may be able to write: without
// this record, replacing that one key would make every secret sealed afterwards
// open for whoever made the new key. With it, the device checks, with the owner's
// verifying key that it already trusts, that the key it read is the one the owner
// chose, and refuses anything else.
//
// The record names the role, the vault's entry for the key and the key itself
// (through the SHA-512 hash of its text, which is also its fingerprint), so a key
// cannot be moved to another role or another entry, and an entry cannot be given
// another key.
type RecipientRecord struct {
	// Role is what the key is for. It must be a role the list above has.
	Role RecipientRole
	// KeyID is the vault's own id for the key entry (16 random bytes, made by the
	// owner's device). It must not be all zeros.
	KeyID [16]byte
	// Serial is 1 for the first key of a role and goes up with each new key, so a
	// reader that remembers the highest serial it has seen for a role can refuse
	// an older key that is shown again. It must be 1 or more.
	Serial uint64
	// Recipient is the key the role seals to. It must not be the zero value.
	Recipient Recipient
}

// The bytes that are signed. Every field has a fixed size and a fixed place, so
// there is nothing to split wrongly: two records that differ in any field differ
// in the signed bytes.
//
//	offset size  field
//	0      1     the record format (1)
//	1      1     the kind of record (5: a recipient record)
//	2      1     the role
//	3      8     the serial, big endian
//	11     16    the key entry's id
//	27     64    SHA-512 of the recipient's text
//
// The purpose ("q-coffer/v1/recipient") is the context string of the signature,
// not part of these bytes.
const (
	recipientRecordFormat byte = 1
	recipientRecordKind   byte = 5 // item record 1, grant 2, audit entry 3, request 4

	recipientRecordLen = 2 + 1 + 8 + 16 + sha512.Size
)

// fields checks what any record needs, signed or checked.
func (r RecipientRecord) fields() error {
	if !r.Role.Valid() || r.KeyID == ([16]byte{}) || r.Serial < 1 || r.Recipient.IsZero() {
		return ErrBadRecipientRecord
	}
	return nil
}

// encode returns the bytes that are signed for the record.
func (r RecipientRecord) encode() ([]byte, error) {
	if err := r.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, recipientRecordLen)
	out = append(out, recipientRecordFormat, recipientRecordKind, byte(r.Role))
	out = binary.BigEndian.AppendUint64(out, r.Serial)
	out = append(out, r.KeyID[:]...)
	hash := sha512.Sum512([]byte(r.Recipient.String()))
	return append(out, hash[:]...), nil
}

// SignRecipientRecord signs the record for the purpose [PurposeRecipient] and
// returns the signature. It is what the owner's device does when it makes the
// recovery key and the break-glass key at setup, and again if either is ever
// replaced. It refuses a record that is not complete ([ErrBadRecipientRecord]:
// no role or an unknown one, no key id, a serial below 1, no recipient) and a nil
// or destroyed key ([ErrNoKey]); on any error nothing is returned. It is safe for
// concurrent use.
func SignRecipientRecord(key *SigningKey, r RecipientRecord) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	return Sign(key, PurposeRecipient, msg)
}

// VerifyRecipientRecord checks that signature is the owner's signature, made by
// [SignRecipientRecord], on exactly this record: this role, this serial, this
// entry and this very recipient. It returns nil if so and an error otherwise,
// never a partial answer.
//
// owner must be the owner's verifying key from somewhere the caller already
// trusts (the key folder of the owner's own device), never one that came from
// the vault: a vault that can choose the key that checks its records can make
// any record check out. The errors are [ErrBadRecipientRecord] (the record is not
// complete), [ErrNoKey], [ErrMalformedSignature], [ErrUnsupportedFormat] and
// [ErrBadSignature], which is the answer for another recipient, role, entry or
// serial, for a signature made by another key, and for a signature that was made
// for another purpose. Anything but the first two means the key that was read
// from the vault is not to be sealed to.
//
// A valid answer says the owner signed this key for this role at this serial. It
// does not say that it is the newest one: an older record, shown again with its
// own signature, still verifies, and only a caller that remembers the highest
// serial it has seen for the role can notice. It is safe for concurrent use.
func VerifyRecipientRecord(owner VerifyingKey, r RecipientRecord, signature []byte) error {
	msg, err := r.encode()
	if err != nil {
		return err
	}
	return Verify(owner, PurposeRecipient, msg, signature)
}
