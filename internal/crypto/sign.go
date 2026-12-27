package crypto

import (
	"crypto"
	"crypto/mldsa"
	"io"
)

// Purpose says what a signature is for. Every signature is made for one purpose
// and checked for one purpose, and a signature made for one never checks out for
// another, even for the same data and the same key.
//
// The purpose is a context string inside the signature scheme itself (ML-DSA
// takes one natively, and it is part of what is signed), written
// "q-coffer/v1/" followed by the name below. Callers pick a Purpose, never a
// string, so a new purpose needs a change here and in the crypto spec, where
// it can be reviewed. The zero Purpose is not valid, so forgetting to choose one
// is an error and never a signature for no purpose at all.
//
// The purpose of a signature must always come from the code that is checking
// it, never from the signature or the data being checked.
type Purpose uint8

const (
	// PurposeGrant is for a grant: the owner's permission for an agent to use a
	// secret ("q-coffer/v1/grant").
	PurposeGrant Purpose = iota + 1

	// PurposeRequest is for one request to the vault, signed by the agent or
	// device that makes it ("q-coffer/v1/request").
	PurposeRequest

	// PurposeAudit is for one entry of the audit log, signed by the server
	// ("q-coffer/v1/audit").
	PurposeAudit

	// PurposePairing is for pairing a new agent or device ("q-coffer/v1/pairing").
	PurposePairing

	// PurposeRelease is for the approval that releases a share of a break-glass
	// key ("q-coffer/v1/release").
	PurposeRelease

	// PurposeItem is for one stored version of a secret, signed by the owner, so
	// that a reader knows where a sealed value belongs and who put it there
	// ("q-coffer/v1/item").
	PurposeItem

	// PurposeRecipient is for the owner's statement of which public key a role
	// seals to: the recovery key or the break-glass key ("q-coffer/v1/recipient").
	// It is what lets a device that is about to seal a secret know that the key it
	// read from the vault is the one the owner chose.
	PurposeRecipient
)

// contextPrefix starts every context string. Its version is the format version.
const contextPrefix = "q-coffer/v1/"

// purposeNames holds the name of each purpose. A hole is a purpose that does
// not exist, and context turns it away.
var purposeNames = [...]string{
	PurposeGrant:   "grant",
	PurposeRequest: "request",
	PurposeAudit:   "audit",
	PurposePairing: "pairing",
	PurposeRelease: "release",
	PurposeItem:    "item",

	PurposeRecipient: "recipient",
}

// context returns the ML-DSA context string for the purpose, and false for a
// value that is not a purpose.
func (p Purpose) context() (string, bool) {
	if int(p) < len(purposeNames) && purposeNames[p] != "" {
		return contextPrefix + purposeNames[p], true
	}
	return "", false
}

// String returns the name of the purpose, such as "grant".
func (p Purpose) String() string {
	if int(p) < len(purposeNames) && purposeNames[p] != "" {
		return purposeNames[p]
	}
	return "unknown purpose"
}

// Sign signs message with key for the given purpose, and returns the signature:
// the format version, the algorithm and the ML-DSA-65 signature, 3311 bytes in
// all. Only [Verify], with the matching [VerifyingKey] and the same purpose,
// accepts it.
//
// Sign refuses a purpose that does not exist ([ErrBadPurpose]), a nil, empty or
// destroyed key ([ErrNoKey]) and an empty message ([ErrEmptyMessage]; that is
// nearly always a record that was never filled in, and its signature would be
// good for every other empty record of the same purpose). On any error nothing
// is returned.
//
// Every call uses fresh randomness (the "hedged" variant of FIPS 204), so
// signing the same message twice gives two different, equally valid signatures.
// Before a signature is returned it is checked against the key's public half,
// so a signature that a fault or a bug damaged is never handed out
// ([ErrSignFailed]).
//
// A signature says that the holder of the key signed these exact bytes for this
// purpose. It says nothing about when, and nothing stops it being presented
// again later. What is signed must therefore carry what makes it fresh and
// unique (a time, a nonce, a sequence number), and must be written so that two
// different records can never have the same bytes. Sign does not look inside
// message and does not change it, and it sets no limit on its size, because what
// is signed is a short record that q-coffer builds itself: a large thing is
// signed through its SHA-512 hash.
//
// Sign is safe for concurrent use.
func Sign(key *SigningKey, purpose Purpose, message []byte) ([]byte, error) {
	context, ok := purpose.context()
	if !ok {
		return nil, ErrBadPurpose
	}
	priv := key.loadKey()
	if priv == nil {
		return nil, ErrNoKey
	}
	if len(message) == 0 {
		return nil, ErrEmptyMessage
	}
	return sign(priv, priv.PublicKey(), context, message)
}

// rawSigner is what sign needs from a private key: the method of crypto.Signer
// that *mldsa.PrivateKey has. A test passes a signer that misbehaves, to prove
// that a bad signature is caught.
type rawSigner interface {
	Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error)
}

// sign is Sign once the purpose, the key and the message are known to be good.
func sign(signer rawSigner, pub *mldsa.PublicKey, context string, message []byte) ([]byte, error) {
	opts := &mldsa.Options{Context: context}
	// The reader is ignored: the library takes its randomness from the operating
	// system's generator.
	raw, err := signer.Sign(nil, message, opts)
	if err != nil {
		// The library's own message is dropped, as everywhere in this package.
		return nil, ErrSignFailed
	}
	if len(raw) != mldsa.MLDSA65SignatureSize || mldsa.Verify(pub, message, raw, opts) != nil {
		return nil, ErrSignFailed
	}
	out := make([]byte, 0, signatureLen)
	out = append(out, formatV1, algMLDSA65)
	return append(out, raw...), nil
}

// Verify checks that signature is a signature that [Sign] made over message for
// the given purpose with the signing key that key belongs to. It returns nil if
// it is, and an error, never a partial answer, if it is not.
//
// The errors say what went wrong, in plain language, and never contain any of
// the data:
//
//   - [ErrBadPurpose]: the purpose does not exist (a mistake of the caller).
//   - [ErrNoKey]: key is the zero value.
//   - [ErrEmptyMessage]: message is empty.
//   - [ErrMalformedSignature]: signature is empty, cut short or has something
//     added.
//   - [ErrUnsupportedFormat]: signature starts with a format version or an
//     algorithm that this version of q-coffer does not know.
//   - [ErrBadSignature]: everything else that is wrong: the signature was
//     damaged, was made by another key or for another purpose, or message was
//     changed. Treat the signed record as forged or damaged.
//
// key must come from somewhere the caller already trusts, and purpose from the
// code that is checking, never from signature or message. A valid signature
// proves that the holder of the key signed those bytes for that purpose, and
// nothing about when: freshness is for the signed data to carry, and for the
// caller to check.
//
// Verify does not change its arguments and is safe for concurrent use.
func Verify(key VerifyingKey, purpose Purpose, message, signature []byte) error {
	context, ok := purpose.context()
	if !ok {
		return ErrBadPurpose
	}
	pub, err := key.publicKey()
	if err != nil {
		return err
	}
	if len(message) == 0 {
		return ErrEmptyMessage
	}
	raw, err := openSignature(signature)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pub, message, raw, &mldsa.Options{Context: context}); err != nil {
		return ErrBadSignature
	}
	return nil
}

// openSignature checks the header and the size of a signature and returns the
// ML-DSA signature inside it, which shares memory with signature.
func openSignature(signature []byte) ([]byte, error) {
	// Every key is an ML-DSA-65 key (ParseVerifyingKey refuses all others), so
	// one comparison with the one known algorithm covers "this signature was made
	// with the key's algorithm" as well. A second algorithm must make that
	// comparison with the key's own.
	if err := checkHeader(signature, algMLDSA65, ErrMalformedSignature); err != nil {
		return nil, err
	}
	if len(signature) != signatureLen {
		return nil, ErrMalformedSignature
	}
	return signature[headerLen:], nil
}
