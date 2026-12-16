package crypto

import "crypto/rand"

// MaxRandomBytes is the most that [RandomBytes] gives in one call. Nothing in
// q-coffer needs more: it makes identifiers and nonces, not keys, and every key
// comes from the library that owns it.
const MaxRandomBytes = 1024

// RandomBytes returns n bytes from the operating system's random number
// generator (crypto/rand), for identifiers and nonces. It is here because
// nothing outside this package may import a random source: a program that wants
// an identifier asks for it instead of reaching for math/rand. It is not for
// keys: [NewIdentity] and [NewSigningKey] make their own. n must be from 1 to
// [MaxRandomBytes] ([ErrBadRandomSize]); [ErrRandomFailed] if the system has none. The caller owns the returned slice.
func RandomBytes(n int) ([]byte, error) {
	if n < 1 || n > MaxRandomBytes {
		return nil, ErrBadRandomSize
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on the platforms we build for; if it ever
		// does, it is better to make nothing than to make something weak.
		return nil, ErrRandomFailed
	}
	return b, nil
}
