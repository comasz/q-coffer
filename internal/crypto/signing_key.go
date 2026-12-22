package crypto

import (
	"crypto/mldsa"
	"encoding"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
)

// SigningKey is an ML-DSA-65 private key, the secret half of a [VerifyingKey].
// It makes the signatures that [Sign] returns.
//
// Like an [Identity], a SigningKey never converts itself to text by accident.
// Printing it with fmt, logging it with log/slog and encoding it as JSON, TOML or
// any other text format all give a short placeholder or an error, never the key.
// The only way to get the key out is [SigningKey.Export], which is meant for
// storing it in the keychain, or for moving it between the owner's devices
// inside a sealed message.
//
// The zero SigningKey holds no key. A SigningKey is safe for concurrent use and
// must not be copied after first use.
type SigningKey struct {
	key atomic.Pointer[mldsa.PrivateKey] // nil once destroyed
	pub VerifyingKey                     // public half, safe to keep and to show
}

var (
	_ fmt.Stringer           = (*SigningKey)(nil)
	_ fmt.Formatter          = (*SigningKey)(nil)
	_ slog.LogValuer         = (*SigningKey)(nil)
	_ encoding.TextMarshaler = (*SigningKey)(nil)
)

// SigningKeySize is the size of an exported signing key in bytes: the format
// version, the algorithm and the 32-byte seed.
const SigningKeySize = signingKeyLen

// NewSigningKey generates a new signing key from the operating system's random
// number generator.
func NewSigningKey() (*SigningKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("could not generate a signing key: %w", err)
	}
	return newSigningKey(key), nil
}

func newSigningKey(key *mldsa.PrivateKey) *SigningKey {
	enc := make([]byte, 0, verifyingKeyLen)
	enc = append(enc, formatV1, algMLDSA65)
	enc = append(enc, key.PublicKey().Bytes()...)
	k := &SigningKey{pub: VerifyingKey{enc: string(enc)}}
	k.key.Store(key)
	return k
}

// ParseSigningKey reads a signing key from the form [SigningKey.Export] writes:
// the format version, the algorithm and the 32-byte seed the key is made from,
// 34 bytes in all. The public half is always derived from the seed, so the two
// can never disagree.
//
// It refuses a version or algorithm it does not know ([ErrUnsupportedFormat]),
// anything of the wrong size, and the all-zero seed ([ErrMalformedSigningKey]).
// The zero seed is a valid key that anybody can compute, so seeing one means a
// buffer was read before it was filled in. The returned error never contains
// data.
//
// ParseSigningKey does not keep data, so the caller may erase it afterwards.
func ParseSigningKey(data []byte) (*SigningKey, error) {
	if err := checkHeader(data, algMLDSA65, ErrMalformedSigningKey); err != nil {
		return nil, err
	}
	if len(data) != signingKeyLen {
		return nil, ErrMalformedSigningKey
	}
	seed := data[headerLen:]
	if isAllZero(seed) {
		return nil, ErrMalformedSigningKey
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, ErrMalformedSigningKey
	}
	return newSigningKey(key), nil
}

// isAllZero reports whether every byte of b is zero, looking at all of them
// whatever they are, so that how long it takes says nothing about a seed.
func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// VerifyingKey returns the public half of the signing key. It stays available
// after [SigningKey.Destroy], because it is not secret.
func (k *SigningKey) VerifyingKey() VerifyingKey {
	if k == nil {
		return VerifyingKey{}
	}
	return k.pub
}

// Export returns the private key in its binary form: the format version, the
// algorithm and the 32-byte seed, 34 bytes in all. The caller owns the returned
// slice, must keep it secret, and should erase it with clear when done. Each
// call returns a new slice.
//
// Store it only inside something that detects damage, such as the keychain's
// wrapper or a sealed message. A seed that was changed is still a valid key, just
// another one, and nothing in the 34 bytes can tell.
//
// It returns [ErrNoKey] if the key was destroyed.
func (k *SigningKey) Export() ([]byte, error) {
	key := k.loadKey()
	if key == nil {
		return nil, ErrNoKey
	}
	seed := key.Bytes()
	defer clear(seed)
	out := make([]byte, 0, signingKeyLen)
	out = append(out, formatV1, algMLDSA65)
	return append(out, seed...), nil
}

// Destroy ends all use of the key: from now on [Sign] and [SigningKey.Export]
// fail with [ErrNoKey], and the key is released. It is safe to call more than
// once and from several goroutines.
//
// This is a best-effort measure. Go cannot erase the copies of a key held inside
// the standard library's key objects, so Destroy stops the key being used rather
// than guaranteeing it is gone from memory.
func (k *SigningKey) Destroy() {
	if k != nil {
		k.key.Store(nil)
	}
}

func (k *SigningKey) loadKey() *mldsa.PrivateKey {
	if k == nil {
		return nil
	}
	return k.key.Load()
}

// String returns a placeholder that names the key by a short fingerprint of its
// public half. It never contains the key.
func (k *SigningKey) String() string {
	if k.loadKey() == nil {
		return "[q-coffer signing key: destroyed]"
	}
	return "[q-coffer signing key " + k.pub.Fingerprint()[:16] + "]"
}

// Format implements fmt.Formatter so that every verb, %v, %+v, %#v, %s, %q, %x
// and the rest, prints the same placeholder as [SigningKey.String].
func (k *SigningKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, k.String())
}

// LogValue implements slog.LogValuer, so logging a SigningKey records only the
// placeholder.
func (k *SigningKey) LogValue() slog.Value {
	return slog.StringValue(k.String())
}

// MarshalText implements encoding.TextMarshaler by always failing, so that a
// SigningKey inside a value passed to encoding/json, TOML, YAML or XML stops the
// encoding with an error instead of being silently dropped or written out.
func (k *SigningKey) MarshalText() ([]byte, error) {
	return nil, errNotText
}
