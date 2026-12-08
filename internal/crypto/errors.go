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

// Errors returned by Seal and Open. Like the ones above they are constants, so
// none of them can contain the data that was being sealed or opened: the age
// library quotes the start of its input in some of its messages, which could
// be a secret that was passed in the wrong place, so its errors are never
// passed on.
var (
	// ErrBadLimits means the [Limits] are not set or are not valid.
	ErrBadLimits = errors.New("the size limits are not valid: the largest message must be greater than zero, and the number of recipients must be between 1 and 1024")

	// ErrTooLarge means a message is larger than the limit allows.
	ErrTooLarge = errors.New("the data is larger than the limit allows")

	// ErrNoRecipients means nobody was named to read what is sealed.
	ErrNoRecipients = errors.New("nobody was named to read this: give at least one recipient")

	// ErrTooManyRecipients means a message is, or would be, sealed for more
	// recipients than the limit allows.
	ErrTooManyRecipients = errors.New("the data is meant for more recipients than the limit allows")

	// ErrUnusableRecipient means a recipient's public key cannot be encrypted
	// to, so nothing was sealed. It is well-formed, but its X25519 half is a
	// point that would make the hybrid no stronger than ML-KEM alone.
	ErrUnusableRecipient = errors.New("a recipient's public key cannot be used for encryption, so nothing was sealed")

	// ErrSealFailed means sealing failed for a reason that should not happen.
	ErrSealFailed = errors.New("the data could not be sealed")

	// ErrNotSealed means the data does not look like something q-coffer sealed.
	ErrNotSealed = errors.New("this is not data sealed by q-coffer, or it is badly damaged")

	// ErrWrongKey means the data is sealed, but not for this key. It is also
	// what a damaged part of the header meant for this key looks like, because
	// sealed data does not say who it is for.
	ErrWrongKey = errors.New("this key cannot open this data: it was sealed for other keys")

	// ErrCorrupt means the data was damaged or changed after it was sealed, so
	// nothing was opened and nothing was released.
	ErrCorrupt = errors.New("the sealed data is damaged or was changed, so it was not opened")

	// ErrUnsupportedSealed means the data is also meant for a kind of key that
	// q-coffer does not accept, such as a classic X25519 key, a passphrase or an
	// SSH key. A file like that is not quantum-safe, so it is refused.
	ErrUnsupportedSealed = errors.New("this data is also meant for a kind of key that is not quantum-safe or not supported, so q-coffer refuses to open it")
)
