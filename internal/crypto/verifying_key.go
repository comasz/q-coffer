package crypto

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
)

// The binary formats of keys and signatures start with two bytes: the format
// version and the algorithm. Both are checked before anything else, and a
// reader refuses every pair it does not know ([ErrUnsupportedFormat]), so a new
// algorithm can be added later without old data being misread. The context
// strings of [Purpose] carry the same version ("q-coffer/v1/...").
const (
	// formatV1 is the only format version there is.
	formatV1 byte = 1

	// algMLDSA65 names ML-DSA-65 (FIPS 204), the only algorithm there is.
	algMLDSA65 byte = 1

	headerLen = 2

	// signatureLen is the size of a signature: the header and the ML-DSA-65
	// signature itself.
	signatureLen = headerLen + mldsa.MLDSA65SignatureSize

	// verifyingKeyLen is the size of a verifying key: the header and the
	// ML-DSA-65 public key.
	verifyingKeyLen = headerLen + mldsa.MLDSA65PublicKeySize

	// signingKeyLen is the size of an exported signing key: the header and the
	// 32-byte seed that the key is made from.
	signingKeyLen = headerLen + mldsa.PrivateKeySize
)

// keyText is how a verifying key is written as text: the URL-safe alphabet of
// RFC 4648 without padding, so the text can sit in a URL, a file name, JSON or
// TOML without any escaping.
var keyText = base64.RawURLEncoding

// verifyingKeyTextLen is the length of the text of a verifying key.
var verifyingKeyTextLen = keyText.EncodedLen(verifyingKeyLen)

// VerifyingKey is the public half of a [SigningKey]: an ML-DSA-65 public key
// that signatures are checked against.
//
// A VerifyingKey can only be made by [ParseVerifyingKey],
// [ParseVerifyingKeyText], by decoding text, or from a [SigningKey], and it is
// always a key in canonical form. The zero value is empty and holds no key.
// VerifyingKeys can be compared with == and used as map keys.
//
// A key to check against must come from somewhere the caller already trusts,
// such as the owner's key stored when the vault was set up. It must never come
// from the signature or from the data being checked: a signature made by any
// key at all checks out against that key's own public half.
type VerifyingKey struct {
	enc string // formatV1, algMLDSA65, then the 1952-byte public key
}

// ParseVerifyingKey reads a verifying key from its binary form, as
// [VerifyingKey.Bytes] writes it: the format version, the algorithm and the
// public key, 1954 bytes in all. It does not keep data.
//
// It refuses a version or algorithm it does not know ([ErrUnsupportedFormat])
// and anything of the wrong size ([ErrMalformedVerifyingKey]). The returned
// error never contains data.
func ParseVerifyingKey(data []byte) (VerifyingKey, error) {
	if len(data) < headerLen {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	// The header comes first, so a key that a newer q-coffer wrote, which may well
	// have another size, is reported as one that is not known and not as damaged.
	if data[0] != formatV1 || data[1] != algMLDSA65 {
		return VerifyingKey{}, ErrUnsupportedFormat
	}
	if len(data) != verifyingKeyLen {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), data[headerLen:]); err != nil {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	return VerifyingKey{enc: string(data)}, nil
}

// ParseVerifyingKeyText reads a verifying key from its canonical text, as
// [VerifyingKey.String] writes it. It accepts exactly that: no surrounding
// spaces or line breaks, no padding, nothing added or missing, so that one key
// has one text. Callers that read people's input trim it first.
//
// Anything else gives [ErrMalformedVerifyingKey] or [ErrUnsupportedFormat]. The
// returned error never contains s.
func ParseVerifyingKeyText(s string) (VerifyingKey, error) {
	// Checking the length first keeps a huge input from costing anything, and
	// tells a key from the wrong kind of text (a recipient, say) by its size.
	if len(s) != verifyingKeyTextLen {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	data, err := keyText.DecodeString(s)
	if err != nil {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	// The decoder skips line breaks and accepts spare bits in the last character,
	// so the text is only taken if it is exactly what the key is written as.
	if keyText.EncodeToString(data) != s {
		return VerifyingKey{}, ErrMalformedVerifyingKey
	}
	return ParseVerifyingKey(data)
}

// publicKey returns the key in the form the standard library checks signatures
// with. Making it costs a hash of the key; the matrix that verifying needs is
// computed by the library when it is used.
func (k VerifyingKey) publicKey() (*mldsa.PublicKey, error) {
	if k.enc == "" {
		return nil, ErrNoKey
	}
	// A VerifyingKey can only come from the functions above, so this cannot fail.
	// It is checked anyway, because a key must never be used unchecked.
	if len(k.enc) != verifyingKeyLen || k.enc[0] != formatV1 || k.enc[1] != algMLDSA65 {
		return nil, ErrMalformedVerifyingKey
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), []byte(k.enc[headerLen:]))
	if err != nil {
		return nil, ErrMalformedVerifyingKey
	}
	return pub, nil
}

// Bytes returns the binary form of the key, 1954 bytes: the format version, the
// algorithm and the public key. It is what [ParseVerifyingKey] reads, and what a
// database stores. Each call returns a new slice. The zero value gives nil.
func (k VerifyingKey) Bytes() []byte {
	if k.enc == "" {
		return nil
	}
	return []byte(k.enc)
}

// String returns the canonical text form of the key, 2606 characters, or "" for
// the zero value. It is what [ParseVerifyingKeyText] reads.
func (k VerifyingKey) String() string {
	if k.enc == "" {
		return ""
	}
	return keyText.EncodeToString([]byte(k.enc))
}

// IsZero reports whether k is the empty zero value.
func (k VerifyingKey) IsZero() bool { return k.enc == "" }

// Fingerprint returns the SHA-512 hash of the canonical text form as lowercase
// hex, or "" for the zero value. It identifies a key without showing it, and it
// can be reproduced with standard tools:
//
//	printf %s "$KEY" | shasum -a 512
func (k VerifyingKey) Fingerprint() string {
	if k.enc == "" {
		return ""
	}
	sum := sha512.Sum512([]byte(k.String()))
	return hex.EncodeToString(sum[:])
}

// MarshalText implements encoding.TextMarshaler, so that a key in JSON, TOML or
// any other text format is written as its canonical text. It refuses the zero
// value, so an empty key can never be stored by mistake.
func (k VerifyingKey) MarshalText() ([]byte, error) {
	if k.enc == "" {
		return nil, ErrNoKey
	}
	return []byte(k.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler with the strict rules of
// [ParseVerifyingKeyText], so a key decoded from JSON, TOML or any other format
// is checked the same way as one typed in. On error k is left unchanged.
func (k *VerifyingKey) UnmarshalText(text []byte) error {
	parsed, err := ParseVerifyingKeyText(string(text))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}
