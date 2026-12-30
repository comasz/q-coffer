package crypto

import (
	"crypto/sha512"
	"encoding/binary"
)

// ItemIDSize is the size of the identifier of an item, in bytes.
const ItemIDSize = 16

// ItemRecord is what the owner signs for one stored version of an item: where
// the version belongs (the item and its number), when it was made, and the
// sealed value and sealed metadata that make it up. The sealed messages are
// signed through their SHA-512 hashes, over every byte of them, the two header
// bytes included, so a signature on a record is a signature on exactly those
// bytes: the encryption alone cannot say that, because anyone who knows a
// public recipient can seal a message to it, and the header is outside the
// encryption.
//
// The metadata is part of the record so that whoever stores a version cannot
// pair a value with another version's name and notes.
type ItemRecord struct {
	// ItemID is the opaque identifier of the item, which the owner's device made
	// at random. It must not be all zeros.
	ItemID [ItemIDSize]byte
	// Number is the number of the version: 1 for the first, then 2, 3 and so on.
	Number int
	// CreatedAt is when the owner made the version, in seconds since 1970. It is
	// signed so that a stored version cannot be made to look older or newer,
	// which a reminder to rotate a secret depends on.
	CreatedAt int64
	// Value and Metadata are sealed messages, as [Seal] makes them.
	Value    []byte
	Metadata []byte
	// Removed says that this version is the owner taking the item away: it is the
	// last version the item will have. It is signed as a kind of record of its own
	// (6, where a live version is 1), so a removal can never be read as a live
	// version and a live version never as a removal, by whoever stores it or shows
	// it: a signature made for one does not check out as the other. A removal holds
	// sealed messages as every version does, because the store keeps one shape, but
	// they hold nothing that a reader should use.
	Removed bool
}

// The bytes that are signed. Every field has a fixed size and a fixed place, so
// there is nothing to split wrongly: two records that differ in any field
// differ in the signed bytes, and no field can lend a byte to its neighbour.
//
//	offset size  field
//	0      1     the record format (1)
//	1      1     the kind of record (1: one version of an item, 6: the owner's removal of it)
//	2      16    the item id
//	18     8     the version number, big endian
//	26     8     the creation time, big endian
//	34     64    SHA-512 of the whole sealed value
//	98     64    SHA-512 of the whole sealed metadata
//
// The purpose ("q-coffer/v1/item") is the context string of the signature, not
// part of these bytes, so a record of another purpose cannot be mistaken for
// this one even if its bytes were the same.
const (
	itemRecordFormat byte = 1
	itemRecordKind   byte = 1 // one version of an item
	// itemRemovalKind is the kind of a version that says the item was removed. The
	// bytes after it are laid out as for a live version, so the one kind byte is the
	// whole difference, and the two never share bytes.
	itemRemovalKind byte = 6

	itemRecordLen = 2 + ItemIDSize + 8 + 8 + 2*sha512.Size
)

// fields checks what any record needs, signed or checked: an item, a version
// number from 1 and a time that is not before 1970.
func (r ItemRecord) fields() error {
	if r.ItemID == ([ItemIDSize]byte{}) || r.Number < 1 || r.CreatedAt < 0 {
		return ErrBadItemRecord
	}
	return nil
}

// encode returns the bytes that are signed for the record.
func (r ItemRecord) encode() ([]byte, error) {
	if err := r.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, itemRecordLen)
	kind := itemRecordKind
	if r.Removed {
		kind = itemRemovalKind
	}
	out = append(out, itemRecordFormat, kind)
	out = append(out, r.ItemID[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(r.Number))    //nolint:gosec // checked to be 1 or more
	out = binary.BigEndian.AppendUint64(out, uint64(r.CreatedAt)) //nolint:gosec // checked to be 0 or more
	value := sha512.Sum512(r.Value)
	metadata := sha512.Sum512(r.Metadata)
	out = append(out, value[:]...)
	return append(out, metadata[:]...), nil
}

// SignItemRecord signs the record of one version of an item for the purpose
// [PurposeItem], and returns the signature. It is what the owner's device does
// when it adds an item or rotates one; the vault and every reader then check it
// with [VerifyItemRecord] before they use the version.
//
// It refuses a record that has no item id, a number below 1 or a negative time
// ([ErrBadItemRecord]), a value or metadata that is not a sealed message as
// [Seal] makes it ([ErrNotSealed], [ErrUnsupportedFormat]: a name or a secret
// that was never sealed must not get a signature), and a nil or destroyed key
// ([ErrNoKey]). Size limits are not applied here: they belong to the store that
// keeps the message. On any error nothing is returned. A record with Removed set
// is signed the same way and is the owner's removal of the item, as a kind of
// record of its own. It is safe for concurrent use.
func SignItemRecord(key *SigningKey, r ItemRecord) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	for _, sealed := range [][]byte{r.Value, r.Metadata} {
		if _, err := ageFile(sealed, int64(len(sealed))); err != nil {
			return nil, err
		}
	}
	return Sign(key, PurposeItem, msg)
}

// VerifyItemRecord checks that signature is the owner's signature, made by
// [SignItemRecord], on exactly this record: this item, this version number, this
// time, and these very bytes of the sealed value and the sealed metadata. It
// returns nil if so and an error otherwise, never a partial answer.
//
// key must be the owner's verifying key from somewhere the caller already
// trusts (the one kept when the vault was made), never one that came with the
// data. The errors are [ErrBadItemRecord] (no item id, a number below 1 or a
// negative time), [ErrNoKey], [ErrMalformedSignature], [ErrUnsupportedFormat]
// and [ErrBadSignature], which is the answer for a value or a name that was
// changed or moved to another item or version, for a signature made by another
// key, and for a signature that was made for another purpose. All of these
// except the first two mean the stored version is not to be trusted.
//
// A valid answer says the owner signed this version. It does not say that it is
// the newest one: showing an older version again, with its own signature, still
// verifies, and only a caller that knows the number it expects can notice (the
// number is in the record for that). A removal and a live version never check
// out as each other, because the kind of record is under the signature. The
// sealed messages are not looked into: a value that is not sealed cannot have a
// signature, because the signing function refuses to make one. It is safe for
// concurrent use.
func VerifyItemRecord(key VerifyingKey, r ItemRecord, signature []byte) error {
	msg, err := r.encode()
	if err != nil {
		return err
	}
	return Verify(key, PurposeItem, msg, signature)
}

// ItemDigestSize is the size of an [ItemDigest], in bytes.
const ItemDigestSize = sha512.Size

// ItemDigest names one version of an item, the way a device remembers it: it is
// the SHA-512 hash of a fixed label and the bytes that the owner signs for the
// version, so it covers the item, the number, the time and every byte of the
// sealed value and metadata. See [ItemRecordDigest].
type ItemDigest [ItemDigestSize]byte

// itemDigestDomain is the label in front of the bytes of an [ItemDigest], so that
// the hash means one thing only and no other hash of these bytes can stand in for
// it.
const itemDigestDomain = "q-coffer/v1/item-seen\x00"

// ItemRecordDigest returns the digest of a version of an item: SHA-512 of a fixed
// label and the signed bytes of the record, the signature left out. A device
// that checked a version with [VerifyItemRecord] keeps it, with the number, to
// know the version again: the same number with another digest is another
// version, which the owner signed twice or the vault made up, and a signature is
// not in it so that signing the same record twice gives one digest.
//
// It refuses a record without an item id, with a number below 1 or a negative
// time ([ErrBadItemRecord]). It does not look into the sealed messages and it
// does not check a signature: call it on what [VerifyItemRecord] accepted. It is
// safe for concurrent use.
func ItemRecordDigest(r ItemRecord) (ItemDigest, error) {
	msg, err := r.encode()
	if err != nil {
		return ItemDigest{}, err
	}
	h := sha512.New()
	h.Write([]byte(itemDigestDomain))
	h.Write(msg)
	var out ItemDigest
	h.Sum(out[:0])
	return out, nil
}
