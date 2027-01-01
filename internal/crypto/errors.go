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

	// ErrNoKey means an identity, recipient, signing key or verifying key is
	// empty, or the identity or signing key was destroyed.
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

	// ErrBadRandomSize means RandomBytes was asked for no bytes or for more than
	// it gives. It is a mistake in the program that asked.
	ErrBadRandomSize = errors.New("random bytes can only be made in sizes from 1 to 1024; this is a mistake in the program that asked")

	// ErrRandomFailed means the operating system gave no random bytes.
	ErrRandomFailed = errors.New("the computer could not make random numbers, so nothing was made")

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

// Errors returned by the signing functions and the signing key parsers. Like
// the ones above they are constants, so none of them can contain the data that
// was being signed, checked or parsed, which may be a private key.
var (
	// ErrBadPurpose means a signature was to be made or checked for a purpose
	// that does not exist. It is a mistake in the program that asked, never a
	// problem with the data: every signature is made and checked for one of the
	// listed purposes, and there is no default.
	ErrBadPurpose = errors.New("the purpose of this signature is missing or unknown; this is a mistake in the program that asked, not in your data")

	// ErrEmptyMessage means there was nothing to sign or to check.
	ErrEmptyMessage = errors.New("there is nothing to sign or check: the data is empty")

	// ErrMalformedSigningKey means the bytes are not a valid signing key (the
	// private key).
	ErrMalformedSigningKey = errors.New("this is not a valid q-coffer signing key: it is damaged, cut short or not a key; if it came from a backup, try another copy")

	// ErrMalformedVerifyingKey means the bytes or text are not a valid verifying
	// key (the public key).
	ErrMalformedVerifyingKey = errors.New("this is not a valid q-coffer verifying key; copy it again, complete and exactly as shown, with nothing added")

	// ErrUnsupportedFormat means a key or signature starts with a format version
	// or algorithm that this version of q-coffer does not know. It is refused,
	// never guessed at.
	ErrUnsupportedFormat = errors.New("this was made in a format, or with an algorithm, that this version of q-coffer does not know, so it is refused; update q-coffer, and if that does not help the data is damaged")

	// ErrMalformedSignature means the data is not a q-coffer signature: it is
	// empty, cut short or has something added.
	ErrMalformedSignature = errors.New("this is not a q-coffer signature: it is empty, cut short or has something added")

	// ErrBadSignature means the signature does not match. It is damaged, it was
	// made by another key or for another purpose, or the data it covers was
	// changed. Nothing says which, and nothing needs to: it is not to be trusted.
	ErrBadSignature = errors.New("the signature does not match: it is damaged, was made by another key or for another purpose, or the data it covers was changed")

	// ErrBadItemRecord means the record of an item version is not complete: it
	// has no item id, its version number is below 1 or its time is before 1970.
	ErrBadItemRecord = errors.New("this item version is not complete: it needs an item id, a version number from 1 and a time; if it was read from storage, the stored record is damaged")

	// ErrBadRecipientRecord means a recipient record is not complete: it names no
	// role or one that does not exist, no key entry, a serial below 1, or no key.
	ErrBadRecipientRecord = errors.New("this record of a recovery or break-glass key is not complete: it needs a role, a key entry, a serial from 1 and the key; if it was read from storage, the stored record is damaged")

	// ErrBadGrant means a grant is not complete or not well formed: it names no
	// item or agent, has a serial below 1, has an expiry that is not after the
	// time it was issued (or an expiry together with "no expiry"), or lists a
	// host or a command that is not written the one way q-coffer accepts, or
	// lists them out of order or twice. If it was read from storage, the stored
	// grant is damaged.
	ErrBadGrant = errors.New("this grant is not complete or not written correctly: it needs an agent, an item, a serial from 1, an expiry after the time it was issued (or no expiry), and hosts and commands that are plain, lower-case names in order; if it was read from storage, the stored grant is damaged")

	// ErrGrantExpired means the grant is genuine but its time is over.
	ErrGrantExpired = errors.New("this grant has expired: the owner has to give the agent access again")

	// ErrGrantNotYetValid means the grant says it was issued later than the
	// clock allows for, which a grant from a device with a clock far ahead, or a
	// forged one, would.
	ErrGrantNotYetValid = errors.New("this grant is dated in the future: check the clock on this machine and on the owner's device")

	// ErrBadAuditEntry means an entry of the audit log is not complete or not
	// well formed: its number is below 1, or its time is negative, or it has no
	// action or result, or its actor is missing (or, for the server, named), or
	// its link to the entry before it is missing (or, for the first entry, not
	// empty), or its host or program is not a plain name.
	ErrBadAuditEntry = errors.New("this audit entry is not complete or not written correctly: it needs a number from 1, a time, an actor, an action, a result and a link to the entry before it (the first entry has none), and a host or program that is a plain, lower-case name; if it was read from storage, the stored entry is damaged")

	// ErrBadRequest means a request to sign or check is not complete or not
	// written correctly: it names no signer, has no time or nonce, uses a method
	// the API does not have, or has a host or a target that is not plain ASCII of
	// the kind a request has.
	ErrBadRequest = errors.New("this request is not complete or not written correctly: it needs the id of the key that signs it, a time, a random nonce, a method the vault has, the vault's address and a path that starts with a slash")

	// ErrRequestStale means the request is genuine but its time is too far from
	// the clock: it is old (which a replayed request is) or the two clocks differ.
	ErrRequestStale = errors.New("this request is dated too far from this computer's clock: check the clock on both machines, or the request is an old one that was sent again")

	// ErrBadPairingRequest means an agent's request to be paired is not complete
	// or not written correctly: it has no time or nonce, no key, or a label that is
	// not plain text of 1 to 64 bytes; or it was to be signed with a key other than
	// the one it names.
	ErrBadPairingRequest = errors.New("this pairing request is not complete or not written correctly: it needs a time, a random nonce, the agent's two public keys and a plain-text label of 1 to 64 bytes, and it must be signed by the key it names")

	// ErrPairingStale means the pairing request is genuine but its time is too far
	// from the clock.
	ErrPairingStale = errors.New("this pairing request is dated too far from this computer's clock: check the clock on both machines, or the request is an old one that was sent again")

	// ErrBadCodeLength means a pairing code was asked for with a number of digits
	// that is not allowed. It is a mistake in the program, or in a setting that
	// should have been checked.
	ErrBadCodeLength = errors.New("a pairing code has 6 to 12 digits; this is a mistake in the program that asked, or in the setting pairing.code_digits")

	// ErrBadAgentRecord means the owner's record of an approved agent is not
	// complete: it names no key entry, has no time, lacks one of the agent's keys
	// or has no label. If it was read from storage, the stored record is damaged.
	ErrBadAgentRecord = errors.New("this record of an approved agent is not complete: it needs a key entry, a time, the agent's two public keys and its sealed label; if it was read from storage, the stored record is damaged")

	// ErrSignFailed means signing failed for a reason that should not happen,
	// and nothing was produced. This includes a signature that did not check out
	// when it was tried before being handed over.
	ErrSignFailed = errors.New("the data could not be signed")
)

// Errors returned by Split, Combine and the share parser. Like the ones above
// they are constants, so none of them can contain the secret or a share, and
// they are written for the owner.
var (
	// ErrBadSplit means Split was asked for something it does not do: a secret
	// shorter than any key, or a number of shares that makes no sense. It is a
	// mistake in the program that asked, never a problem with the data.
	ErrBadSplit = errors.New("the secret cannot be split this way: it must be at least 16 bytes long, at least 2 shares must be needed to recover it, no more than are made, and at most 16 may be made; this is a mistake in the program that asked, not in your data")

	// ErrMalformedShare means the data is not a q-coffer share: it is empty, cut
	// short, too long or damaged.
	ErrMalformedShare = errors.New("this is not a q-coffer share: it is empty, cut short, too long or damaged; if it came from a backup, try another copy")

	// ErrNoShare means a share is empty or was destroyed.
	ErrNoShare = errors.New("there is no share here: it is empty, or it was destroyed")

	// ErrNotEnoughShares means fewer shares were given than the secret needs.
	ErrNotEnoughShares = errors.New("more shares are needed to recover the secret than were given")

	// ErrMismatchedShares means the shares do not belong together: they are from
	// different splits (a secret that was split again leaves old shares behind),
	// or their sizes or thresholds differ.
	ErrMismatchedShares = errors.New("these shares do not belong together: they come from different splits, or their sizes differ")

	// ErrDuplicateShare means one share was given more than once. A share counts
	// once, however often it is handed over.
	ErrDuplicateShare = errors.New("the same share was given more than once; each share counts only once")

	// ErrInconsistentShares means that more shares than needed were given and
	// they do not all lead to the same secret, so at least one was changed or
	// damaged. Nothing says which.
	ErrInconsistentShares = errors.New("the shares do not agree with each other: at least one of them was changed or damaged, so nothing was recovered")

	// ErrSplitFailed means splitting failed for a reason that should not happen,
	// and nothing was made. This includes shares that did not give the secret back
	// when they were tried before being handed over.
	ErrSplitFailed = errors.New("the secret could not be split")

	// ErrCombineFailed means combining failed for a reason that should not
	// happen, and nothing was recovered.
	ErrCombineFailed = errors.New("the shares could not be combined")
)
