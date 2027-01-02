package crypto

import (
	"crypto/sha512"
	"encoding/binary"
)

// AgentKeyIDSize is the size of the vault's id for the entry of an agent's key.
const AgentKeyIDSize = 16

// AgentRecord is what the owner signs when they approve an agent: which keys the
// agent holds, under which entry of the vault's list of keys, when, and its
// sealed label. It is the owner's word that this key and this recipient belong to
// an agent the owner paired.
//
// The vault keeps the agent's two public keys in a list that anyone who can write
// the file can change, and the owner's device is about to seal secrets to the
// recipient in it. Without this record, a key put there would be sealed to like
// any other. With it, the device checks, with the owner's verifying key from its
// own key folder, that the keys it read are the ones the owner approved, and
// refuses anything else, as it does for the recovery key ([RecipientRecord]).
//
// The label is the agent's name as the owner chose it, sealed to the owner and the
// recovery key like the name of a secret, and signed through its SHA-512 hash, so
// that whoever stores the record cannot give an agent another agent's name.
type AgentRecord struct {
	// KeyID is the vault's id for the agent's key entry, which the owner's device
	// chooses (the vault's pairing addresses use the id of the pairing request that
	// the owner approved). It must not be all zeros.
	KeyID [AgentKeyIDSize]byte
	// ApprovedAt is when the owner approved the agent, in seconds since 1970. It
	// must be positive. It is signed, so it cannot be changed, and informational:
	// it decides nothing.
	ApprovedAt int64
	// Signing is the agent's ML-DSA-65 verifying key: the key its requests are
	// checked with, and whose hash names it in a grant ([AgentKeyHash]).
	Signing VerifyingKey
	// Recipient is the agent's age hybrid recipient: what secrets are sealed to so
	// that the agent can open them.
	Recipient Recipient
	// Label is the agent's sealed name, a sealed message as [Seal] makes it.
	Label []byte
}

// The bytes that are signed. Every field has a fixed size and a fixed place, so
// there is nothing to split wrongly: two records that differ in any field differ
// in the signed bytes.
//
//	offset size  field
//	0      1     the record format (1)
//	1      1     the kind of record (8: an approved agent)
//	2      16    the key entry's id
//	18     8     the time of approval, big endian
//	26     64    SHA-512 of the binary form of the agent's verifying key
//	90     64    SHA-512 of the text of the agent's recipient
//	154    64    SHA-512 of the whole sealed label
//
// The purpose ("q-coffer/v1/pairing") is the context string of the signature, not
// part of these bytes.
const (
	agentRecordKind byte = 8

	agentRecordLen = 2 + AgentKeyIDSize + 8 + 3*sha512.Size
)

// fields checks what any record needs, signed or checked.
func (r AgentRecord) fields() error {
	if r.KeyID == ([AgentKeyIDSize]byte{}) || r.ApprovedAt < 1 || r.Signing.IsZero() || r.Recipient.IsZero() || len(r.Label) == 0 {
		return ErrBadAgentRecord
	}
	return nil
}

// encode returns the bytes that are signed for the record.
func (r AgentRecord) encode() ([]byte, error) {
	if err := r.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, agentRecordLen)
	out = append(out, pairingFormat, agentRecordKind)
	out = append(out, r.KeyID[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(r.ApprovedAt)) //nolint:gosec // checked to be 1 or more
	key := sha512.Sum512(r.Signing.Bytes())
	recipient := sha512.Sum512([]byte(r.Recipient.String()))
	label := sha512.Sum512(r.Label)
	out = append(out, key[:]...)
	out = append(out, recipient[:]...)
	return append(out, label[:]...), nil
}

// SignAgentRecord signs the record of an approved agent for the purpose
// [PurposePairing] and returns the signature. It is what the owner's device does
// when the owner approves an agent; the vault and every reader then check it with
// [VerifyAgentRecord] before they trust the agent's keys.
//
// It refuses a record that is not complete ([ErrBadAgentRecord]), a label that is
// not a sealed message as [Seal] makes it ([ErrNotSealed], [ErrUnsupportedFormat]:
// a name that was never sealed must not get a signature), and a nil or destroyed
// key ([ErrNoKey]). On any error nothing is returned. It is safe for concurrent
// use.
func SignAgentRecord(owner *SigningKey, r AgentRecord) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	if _, err := ageFile(r.Label, int64(len(r.Label))); err != nil {
		return nil, err
	}
	return Sign(owner, PurposePairing, msg)
}

// VerifyAgentRecord checks that signature is the owner's signature, made by
// [SignAgentRecord], on exactly this record: this entry, this time, these two
// keys and these very bytes of the sealed label. It returns nil if so and an
// error otherwise, never a partial answer.
//
// owner must be the owner's verifying key from somewhere the caller already
// trusts (the owner's own key folder, or the one the agent was given by the owner
// when it was paired), never one that came from the vault: a vault that can choose
// the key that checks its records can make any record check out. The errors are
// [ErrBadAgentRecord] (the record is not complete), [ErrNoKey],
// [ErrMalformedSignature], [ErrUnsupportedFormat] and [ErrBadSignature], which is
// the answer for another key, recipient, entry, time or label, for a signature
// made by another key, and for a signature that was made for another purpose or
// for a pairing request. Anything but the first two means the agent's keys that
// were read from the vault are not to be used.
//
// A valid answer says the owner approved this agent under this entry. It does not
// say the approval is still in force: a later record that ends it, when revoking
// is built, is a separate matter. It is safe for concurrent use.
func VerifyAgentRecord(owner VerifyingKey, r AgentRecord, signature []byte) error {
	msg, err := r.encode()
	if err != nil {
		return err
	}
	return Verify(owner, PurposePairing, msg, signature)
}
