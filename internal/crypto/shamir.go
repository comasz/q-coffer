package crypto

import (
	"errors"

	"github.com/openbao/openbao/sdk/v2/helper/shamir"
)

// shareTagLen is how much longer each of the library's shares is than the secret
// it divides: the one byte of x coordinate at the end.
const shareTagLen = shamir.ShareOverhead

// sharer is the secret sharing library as the rest of this package uses it. It
// has two methods, with the library's own signatures, so that [Split] and
// [Combine] can be tested against a library that misbehaves, in the way sign
// takes a signer: a test passes one that returns damaged, repeated or too few
// shares, or that panics, to prove that none of it is ever handed out.
//
// A share here is the library's own: as many bytes as the secret, one value for
// each byte of it, then one more byte, the share's x coordinate, which is never
// zero and differs from share to share. The package's own [Share] puts a header
// in front of it.
type sharer interface {
	// Split divides secret into parts shares, any threshold of which give it
	// back. parts and threshold are each at least 2, parts is not less than
	// threshold, and neither is more than 255.
	Split(secret []byte, parts, threshold int) ([][]byte, error)

	// Combine gives back what Split divided. It cannot tell how many shares were
	// needed, so given fewer than that it answers with a wrong secret and no
	// error, and it does not know a damaged share from a good one.
	Combine(parts [][]byte) ([]byte, error)
}

// shamirGF256 is Shamir's secret sharing over GF(2^8) as OpenBao's helper/shamir
// package implements it (MPL-2.0). It is the code of HashiCorp's Vault, which
// splits its unseal keys with it, in the form that has no lookup tables indexed
// by secret values, since those made Vault open to cache-timing attacks
// (CVE-2023-25000). It is the only implementation: nothing here divides a secret
// by itself, because secret sharing is cryptography and q-coffer does not write
// its own.
//
// Shamir sharing is information-theoretically secure, so a quantum computer
// gains nothing against it: any set of shares below the threshold is exactly as
// likely to belong to one secret as to any other of the same size.
type shamirGF256 struct{}

// errLibraryStopped is what a panic inside the library is turned into. The
// library panics only on inputs that the checks in this package keep from it, so
// this is defence in depth: a program that signs, seals and splits for people
// should fail with an error, not crash, whatever it is given.
var errLibraryStopped = errors.New("the secret sharing library stopped unexpectedly")

func (shamirGF256) Split(secret []byte, parts, threshold int) ([][]byte, error) {
	return guard(func() ([][]byte, error) { return shamir.Split(secret, parts, threshold) })
}

func (shamirGF256) Combine(parts [][]byte) ([]byte, error) {
	return guard(func() ([]byte, error) { return shamir.Combine(parts) })
}

// guard calls f and turns a panic inside it into [errLibraryStopped], with
// nothing returned. The panic value is dropped: it could hold anything the
// library was looking at.
func guard[T any](f func() (T, error)) (out T, err error) {
	defer func() {
		if recover() != nil {
			var none T
			out, err = none, errLibraryStopped
		}
	}()
	return f()
}

// wipeAll erases every slice in parts. It is best effort, as everything here
// that wipes: Go may have made other copies.
func wipeAll(parts [][]byte) {
	for _, p := range parts {
		clear(p)
	}
}
