package crypto

import "errors"

// Errors returned when a key is read or used. They are written for the owner.
// None of them ever contains the text that was being read, which may be a
// private key, and the parsers return these values themselves, never an error
// from a library that might quote its input.
var (
	// ErrClassicKey means the key is a classic X25519 age key. q-coffer refuses
	// it because a quantum computer could break it.
	ErrClassicKey = errors.New("this is a classic X25519 key, which is not quantum-safe, so q-coffer refuses it; use a hybrid post-quantum key (public keys start with age1pq1, private keys with AGE-SECRET-KEY-PQ-1)")

	// ErrUnsupportedKey means the key is another kind that q-coffer does not
	// accept, such as an SSH key or a plugin or hardware-token key.
	ErrUnsupportedKey = errors.New("this kind of key is not supported; q-coffer accepts only hybrid post-quantum age keys (public keys start with age1pq1, private keys with AGE-SECRET-KEY-PQ-1)")

	// ErrPrivateKeyGiven means a private key was given where a public key is
	// expected.
	ErrPrivateKeyGiven = errors.New("this is a private key, but a public key (age1pq1...) was expected; never share or paste a private key")

	// ErrMalformedKey means the text is not a valid hybrid post-quantum key.
	ErrMalformedKey = errors.New("this is not a valid hybrid post-quantum key; copy it again, complete and exactly as shown, with nothing added")

	// ErrNoIdentity means the text holds no private key.
	ErrNoIdentity = errors.New("no private key (AGE-SECRET-KEY-PQ-1...) was found")

	// ErrMultipleIdentities means the text holds more than one private key.
	ErrMultipleIdentities = errors.New("more than one private key was found; give one key at a time")

	// ErrNoKey means an identity or recipient is empty, or the identity was
	// destroyed.
	ErrNoKey = errors.New("there is no key here: it is empty, or it was destroyed")
)
