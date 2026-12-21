package crypto

import (
	"crypto/sha512"
	"encoding/binary"
	"math"
)

// AuditHashSize is the size of an audit hash, in bytes: SHA-512.
const AuditHashSize = sha512.Size

// AuditHash is the link of the audit chain: the SHA-512 hash of a whole entry,
// signature included (see [AuditEntryHash]). The zero value is the "hash" that
// the first entry points back to.
type AuditHash [AuditHashSize]byte

// IsZero reports whether the hash is all zeros.
func (h AuditHash) IsZero() bool { return h == AuditHash{} }

// ActorKind says what kind of party did what an audit entry records.
type ActorKind uint8

// The kinds of actor. The numbers are signed: never change one, only add.
const (
	// ActorOwner is the owner, on one of their devices.
	ActorOwner ActorKind = 1
	// ActorAgent is a paired agent.
	ActorAgent ActorKind = 2
	// ActorDevice is a device the owner added, such as a phone, acting for the
	// owner's approvals.
	ActorDevice ActorKind = 3
	// ActorServer is the vault itself: something it did without anybody asking,
	// such as a waiting period that ran out.
	ActorServer ActorKind = 4
)

// AuditIDSize is the size of an actor or item id in an audit entry, in bytes.
const AuditIDSize = 16

// AuditEntry is one line of the audit log, as the server signs it. It says who
// did what to which item, with what result, and it names the entry before it by
// hash, so the entries form a chain that cannot be reordered, cut in the middle
// or changed without the signatures and links showing it.
//
// An entry never holds a name, a note or a value: an item is its random id, and
// the only text it can carry is a host name or a program name of the kind a
// grant may hold ([ValidGrantHost], [ValidGrantCommand]), which the server sees
// anyway because it checks them. The server's signing key signs entries; the
// vocabulary of actions and results is the audit package's, and this type only
// requires that they are filled in.
type AuditEntry struct {
	// Seq is the number of the entry: 1 for the first, then 2, 3 and so on, with
	// no gaps. It is inside the signed bytes, so an entry cannot be moved.
	Seq uint64
	// Time is when the server made the entry, in seconds since 1970. It is the
	// server's word: a signature proves who said it, not that the clock was right.
	Time int64
	// ActorKind and Actor say who acted. Actor is the id of the actor's key
	// entry, and must be all zeros for [ActorServer] and not zero for any other
	// kind, so that every actor has one spelling and a record that was never
	// filled in is refused.
	ActorKind ActorKind
	Actor     [AuditIDSize]byte
	// Action says what happened and Result how it ended. Both are numbers from
	// the audit package's list, and neither may be 0, which is what an entry
	// that was never filled in holds.
	Action uint16
	Result uint8
	// Item is the item the action was about, or all zeros if it was about none.
	Item [AuditIDSize]byte
	// Request is the SHA-512 hash of the signed request that caused the entry,
	// which the server keeps beside it, or all zeros if no request did. The hash
	// ties the entry to that exact request.
	Request [AuditHashSize]byte
	// Prev is the hash of the entry before this one, from [AuditEntryHash]: all
	// zeros for entry 1, and never all zeros for any other.
	Prev AuditHash
	// Host and Command are the host an agent's request went to and the program it
	// ran, if any. Each is empty or valid as in a grant.
	Host    string
	Command string
}

// The bytes that are signed. All fields but the last two have a fixed size and
// place, and each of the last two is written after its own length, so two
// entries that differ in any field differ in the signed bytes and no field can
// lend a byte to its neighbour.
//
//	offset size  field
//	0      1     the format (1)
//	1      1     the kind of record (3: one entry of the audit log)
//	2      8     the sequence number, big endian
//	10     8     the time, big endian
//	18     1     the kind of actor
//	19     16    the actor
//	35     2     the action, big endian
//	37     1     the result
//	38     16    the item, or zeros
//	54     64    the request hash, or zeros
//	118    64    the hash of the entry before
//	182    1+n   the host: its length, then its bytes
//	       1+m   the command: its length, then its bytes
//
// The purpose ("q-coffer/v1/audit") is the context string of the signature.
const (
	auditFormat byte = 1
	auditKind   byte = 3 // the item record is kind 1 and the grant kind 2

	auditFixedLen = 2 + 8 + 8 + 1 + AuditIDSize + 2 + 1 + AuditIDSize + 2*AuditHashSize
)

// auditLinkDomain starts every hash that links entries. It keeps that hash from
// ever being the same as another SHA-512 hash that q-coffer makes (the hashes in
// an item record, say) of the same bytes.
const auditLinkDomain = "q-coffer/v1/audit-link\x00"

// fields checks what any entry needs, signed or checked.
func (e AuditEntry) fields() error {
	switch {
	case e.Seq < 1 || e.Seq > math.MaxInt64 || e.Time < 0:
		return ErrBadAuditEntry
	case e.Action == 0 || e.Result == 0:
		return ErrBadAuditEntry
	case e.ActorKind < ActorOwner || e.ActorKind > ActorServer:
		return ErrBadAuditEntry
	case (e.ActorKind == ActorServer) != (e.Actor == [AuditIDSize]byte{}):
		return ErrBadAuditEntry
	case (e.Seq == 1) != e.Prev.IsZero():
		// The first entry points at nothing, and every other at the one before.
		return ErrBadAuditEntry
	case e.Host != "" && !validGrantHost(e.Host):
		return ErrBadAuditEntry
	case e.Command != "" && !validGrantCommand(e.Command):
		return ErrBadAuditEntry
	}
	return nil
}

// encode returns the bytes that are signed for the entry.
func (e AuditEntry) encode() ([]byte, error) {
	if err := e.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, auditFixedLen+2+len(e.Host)+len(e.Command))
	out = append(out, auditFormat, auditKind)
	out = binary.BigEndian.AppendUint64(out, e.Seq)
	out = binary.BigEndian.AppendUint64(out, uint64(e.Time)) //nolint:gosec // checked to be 0 or more
	out = append(out, byte(e.ActorKind))
	out = append(out, e.Actor[:]...)
	out = binary.BigEndian.AppendUint16(out, e.Action)
	out = append(out, e.Result)
	out = append(out, e.Item[:]...)
	out = append(out, e.Request[:]...)
	out = append(out, e.Prev[:]...)
	for _, s := range []string{e.Host, e.Command} {
		out = append(out, byte(len(s))) //nolint:gosec // at most 255, checked
		out = append(out, s...)
	}
	return out, nil
}

// SignAuditEntry signs one entry of the audit log for the purpose
// [PurposeAudit] and returns the signature. It is what the server does with
// the key it made on its first start. It refuses an entry that is not complete
// or not well formed ([ErrBadAuditEntry]: see [AuditEntry]) and a nil or
// destroyed key ([ErrNoKey]); on any error nothing is returned. It does not
// know the entry before this one, so whether Prev is right is the caller's to
// check. It is safe for concurrent use.
func SignAuditEntry(key *SigningKey, e AuditEntry) ([]byte, error) {
	msg, err := e.encode()
	if err != nil {
		return nil, err
	}
	return Sign(key, PurposeAudit, msg)
}

// VerifyAuditEntry checks that signature is the server's signature on exactly
// this entry. It returns nil if so and an error otherwise, never a partial
// answer.
//
// server must be the server's verifying key from somewhere the caller already
// trusts, never one that came with the log. The errors are [ErrBadAuditEntry]
// (the entry is not complete), [ErrNoKey], [ErrMalformedSignature],
// [ErrUnsupportedFormat] and [ErrBadSignature], which is the answer for any
// changed field, for a signature of another key and for one made for another
// purpose. The signature is not looked at beyond that: whether Seq and Prev fit
// the entries around this one is for whoever walks the chain, and it is what
// the audit package does. It is safe for concurrent use.
func VerifyAuditEntry(server VerifyingKey, e AuditEntry, signature []byte) error {
	msg, err := e.encode()
	if err != nil {
		return err
	}
	return Verify(server, PurposeAudit, msg, signature)
}

// AuditEntryHash returns the hash that the next entry carries as its Prev: the
// SHA-512 of a fixed label, the signed bytes of the entry and its signature. The
// signature is inside the hash, so a later entry also fixes the exact signature
// of the one before it, and the hash cannot be recomputed for a different but
// equally valid signature of the same entry.
//
// It does not check the signature (use [VerifyAuditEntry] for that); it refuses
// an entry that is not complete ([ErrBadAuditEntry]) and a signature that is not
// the shape of one ([ErrMalformedSignature], [ErrUnsupportedFormat]), so that
// a cut or padded signature cannot give a hash. It is safe for concurrent use.
func AuditEntryHash(e AuditEntry, signature []byte) (AuditHash, error) {
	msg, err := e.encode()
	if err != nil {
		return AuditHash{}, err
	}
	if _, err := openSignature(signature); err != nil {
		return AuditHash{}, err
	}
	h := sha512.New()
	h.Write([]byte(auditLinkDomain))
	h.Write(msg)
	h.Write(signature)
	var out AuditHash
	h.Sum(out[:0])
	return out, nil
}
