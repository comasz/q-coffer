// Package crypto is the only package that touches cryptography: seal, open,
// sign, verify, split, combine and identities.
//
// # Identities and recipients
//
// An [Identity] is a private key and a [Recipient] is its public half. Both
// are age hybrid post-quantum keys (ML-KEM-768 combined with X25519, the age
// recipient type "mlkem768x25519"), written in the standard age text formats
// so that the age tool can use them too:
//
//	age1pq1...             public key (recipient)
//	AGE-SECRET-KEY-PQ-1... private key (identity)
//
// These are the only key types q-coffer accepts. Classic X25519 keys, SSH
// keys and plugin or hardware-token keys are refused wherever a key is read,
// with an error that says why. This package has no classical-only key type, so
// nothing built on it can encrypt to one.
//
// Parsing is strict. A key must be exactly its canonical text, with no spaces,
// no capitals where there are none in the canonical form and nothing added or
// missing; an identity file may also hold blank lines and # comments, as
// age-keygen writes them. An error never contains the text that was being
// read, because that text may be a private key, and an [Identity] never turns
// into text by accident: printing it, logging it or encoding it as JSON, TOML
// or XML gives a placeholder or an error.
//
// A recipient whose X25519 half is a point of small order is well-formed text
// and can be read, but encrypting to it fails, so the hybrid can never quietly
// be only as strong as ML-KEM.
package crypto
