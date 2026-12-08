package crypto

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"

	"filippo.io/age"
)

// Sizes of the age text formats for hybrid post-quantum keys. They follow from
// the format (a 1216-byte public key, a 32-byte private seed, a bech32 checksum
// of 6 characters), so a key of any other length cannot be valid. A test
// compares them with what the age library produces, so a change in the format
// is noticed when the library is upgraded.
const (
	recipientPrefix = "age1pq1"
	recipientLen    = 1959

	identityPrefix = "AGE-SECRET-KEY-PQ-1"
	identityLen    = 77

	// classicRecipientLen is the length of a classic X25519 recipient. It is
	// only used to pick the clearest refusal message.
	classicRecipientLen = 62
)

// Recipient is the public half of an [Identity]: a hybrid post-quantum age
// public key that a secret can be encrypted to. Its text form is
// "age1pq1...", 1959 characters long.
//
// A Recipient can only be made by [ParseRecipient], by decoding text, or from
// an [Identity], and it is always a valid hybrid key in canonical form. The
// zero value is empty and holds no key. Recipients can be compared with ==
// and used as map keys.
type Recipient struct {
	text string
}

// ParseRecipient reads a recipient from its canonical text form. It accepts
// exactly what [Recipient.String] produces: no surrounding spaces or line
// breaks, no capital letters, nothing added or missing. Callers that read
// people's input trim it first.
//
// Everything else is refused: classic X25519 recipients ([ErrClassicKey]),
// SSH, plugin and hardware-token recipients ([ErrUnsupportedKey]), private keys
// ([ErrPrivateKeyGiven]) and anything damaged or invalid ([ErrMalformedKey]).
// The returned error never contains s.
func ParseRecipient(s string) (Recipient, error) {
	// Checking the length first keeps a huge input from costing anything.
	if len(s) != recipientLen || !strings.HasPrefix(s, recipientPrefix) {
		return Recipient{}, refuseRecipient(s)
	}
	key, err := age.ParseHybridRecipient(s)
	if err != nil {
		// The library's message quotes the whole input, so it is dropped.
		return Recipient{}, ErrMalformedKey
	}
	// Accept only the canonical encoding, so that one key has one text.
	if key.String() != s {
		return Recipient{}, ErrMalformedKey
	}
	return Recipient{text: s}, nil
}

// refuseRecipient picks the error for text that is not a hybrid recipient. It
// looks only at the shape of the text, never at key material. Surrounding
// spaces and line breaks are ignored here, and only here, so that a classic
// key copied with a trailing newline is still named as classic. Acceptance
// stays strict.
func refuseRecipient(s string) error {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, recipientPrefix):
		return ErrMalformedKey // the right kind of key, but cut short or padded
	case strings.HasPrefix(s, "AGE-SECRET-KEY-"), strings.HasPrefix(s, "AGE-PLUGIN-"):
		return ErrPrivateKeyGiven
	case isClassicRecipientShape(s):
		return ErrClassicKey
	case strings.HasPrefix(s, "age1"), strings.HasPrefix(s, "ssh-"):
		return ErrUnsupportedKey
	default:
		return ErrMalformedKey
	}
}

// isClassicRecipientShape reports whether s looks like a classic X25519
// recipient: "age1" and 58 more characters, with no further "1" because that
// digit is not in the alphabet of the encoding.
func isClassicRecipientShape(s string) bool {
	return len(s) == classicRecipientLen &&
		strings.HasPrefix(s, "age1") &&
		!strings.Contains(s[len("age1"):], "1")
}

// String returns the canonical text form, "age1pq1...", or "" for the zero
// value.
func (r Recipient) String() string { return r.text }

// IsZero reports whether r is the empty zero value.
func (r Recipient) IsZero() bool { return r.text == "" }

// Fingerprint returns the SHA-512 hash of the canonical text form as lowercase
// hex, or "" for the zero value. It identifies a key without showing it, and it
// can be reproduced with standard tools:
//
//	printf %s "$RECIPIENT" | shasum -a 512
func (r Recipient) Fingerprint() string {
	if r.text == "" {
		return ""
	}
	sum := sha512.Sum512([]byte(r.text))
	return hex.EncodeToString(sum[:])
}

// MarshalText implements encoding.TextMarshaler. It refuses the zero value, so
// an empty recipient can never be stored by mistake.
func (r Recipient) MarshalText() ([]byte, error) {
	if r.text == "" {
		return nil, ErrNoKey
	}
	return []byte(r.text), nil
}

// UnmarshalText implements encoding.TextUnmarshaler with the strict rules of
// [ParseRecipient], so a recipient decoded from JSON, TOML or any other format
// is checked the same way as one typed in. On error r is left unchanged.
func (r *Recipient) UnmarshalText(text []byte) error {
	parsed, err := ParseRecipient(string(text))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}
