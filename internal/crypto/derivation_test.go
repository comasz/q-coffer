package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// seedIdentityText returns the text of the private key that has the given 32-byte
// seed. Test keys are built when the test runs, so no key text is stored in the
// source.
func seedIdentityText(seed []byte) string {
	return strings.ToUpper(bech32Encode("age-secret-key-pq-", seed))
}

// mustHex decodes a hexadecimal string that is part of the test itself.
func mustHex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatalf("bad hex in the test: %v", err)
	}
	return b
}

// zeroSeedFingerprint is the fingerprint of the public key that belongs to the
// private key whose seed is 32 zero bytes. It must never change: a stored private
// key has to keep giving the public key it was first used with, or the data
// encrypted to it could no longer be found or opened. When it was written, the
// same value came out of this package, of "age-keygen -y" (given a key file made
// with a separately written encoder) and of Go's crypto/hpke. All three follow
// the same specification and share a code lineage, so this guards against
// change; it is not a proof that the key schedule is right. If a library upgrade
// changes it, this test fails first, and the upgrade must not be taken until the
// change is understood.
const zeroSeedFingerprint = "3f30041ddbff3dd64c04871e4f7bc58cec4ed25c03fb357b458425abc8cfad9e297fe360c52b944408d07047233e90c8d59001a08f21ee5af5efa15e125e1b81"

func TestKeyDerivationIsPinned(t *testing.T) {
	id, err := ParseIdentity([]byte(seedIdentityText(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	if got := id.Recipient().Fingerprint(); got != zeroSeedFingerprint {
		t.Fatalf("the public key for the all-zero seed changed:\n got %s\nwant %s", got, zeroSeedFingerprint)
	}
}

// The public key that q-coffer reports for a private key must be the one the Go
// standard library derives from the same seed with its own hybrid KEM
// (X-Wing, ML-KEM-768 with X25519). The age library's version is a port of that
// code, so this catches drift and wiring mistakes, such as a seed read in the
// wrong order, rather than being an independent derivation.
func TestKeyDerivationAgreesWithTheStandardLibrary(t *testing.T) {
	seeds := [][]byte{make([]byte, 32), bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0x5a}, 32)}
	for range 5 {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, seed)
	}

	kem := hpke.MLKEM768X25519()
	for _, seed := range seeds {
		id, err := ParseIdentity([]byte(seedIdentityText(seed)))
		if err != nil {
			t.Fatal(err)
		}
		priv, err := kem.NewPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		want := bech32Encode("age1pq", priv.PublicKey().Bytes())
		if id.Recipient().String() != want {
			t.Fatal("the public key differs from the one Go's crypto/hpke derives from the same seed")
		}
	}
}

// encryptTo encrypts a short fake secret to the recipient with the age library,
// and returns what was written and the first error, if any.
func encryptTo(t *testing.T, r Recipient) ([]byte, error) {
	t.Helper()
	target, err := age.ParseHybridRecipient(r.String())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, target)
	if err != nil {
		return out.Bytes(), err
	}
	if _, err := io.WriteString(w, "test-value-not-a-real-secret"); err != nil {
		return out.Bytes(), err
	}
	return out.Bytes(), w.Close()
}

// A public key is only as good as its X25519 half, and the hybrid is only safe
// if both halves count. A recipient whose X25519 half is a point of small order
// is well-formed text, but nothing may be encrypted to it: the result would be
// only as strong as ML-KEM alone, with no X25519 behind it. The age library
// refuses at the time of encrypting; this test pins that, so a library upgrade
// that stops refusing is noticed, and the seal function has to keep passing the
// error on.
func TestRecipientWithASmallOrderX25519HalfCannotBeEncryptedTo(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	withHalf := func(x25519 []byte) string {
		return bech32Encode("age1pq", append(bytes.Clone(dk.EncapsulationKey().Bytes()), x25519...))
	}

	// The control: the same ML-KEM half with a genuine X25519 half is accepted and
	// can be encrypted to. This proves the test builds real keys, so the refusals
	// below are about the X25519 half and nothing else.
	t.Run("control", func(t *testing.T) {
		genuine, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseRecipient(withHalf(genuine.PublicKey().Bytes()))
		if err != nil {
			t.Fatalf("a genuine key was refused: %v", err)
		}
		if _, err := encryptTo(t, r); err != nil {
			t.Fatalf("encrypting to a genuine key failed: %v", err)
		}
	})

	// The points of small order on Curve25519, including the encodings that are
	// not reduced modulo 2^255-19 (the list is the well-known one that libsodium
	// also uses).
	le := func(first byte) []byte { // first, then thirty bytes of 0xff, then 0x7f
		b := bytes.Repeat([]byte{0xff}, 32)
		b[0], b[31] = first, 0x7f
		return b
	}
	one := make([]byte, 32)
	one[0] = 1
	smallOrderPoints := map[string][]byte{
		"u = 0":               make([]byte, 32),
		"u = 1":               one,
		"order 8, first":      mustHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
		"order 8, second":     mustHex(t, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
		"u = p - 1":           le(0xec),
		"u = p (not reduced)": le(0xed),
		"u = p + 1 (not red)": le(0xee),
	}
	for name, point := range smallOrderPoints {
		t.Run(name, func(t *testing.T) {
			r, err := ParseRecipient(withHalf(point))
			if err != nil {
				t.Log("refused when read") // just as good as refusing later
				return
			}
			out, err := encryptTo(t, r)
			if err == nil {
				t.Fatal("encrypting to a recipient with a small-order X25519 half succeeded")
			}
			t.Log("refused when encrypting")
			if bytes.Contains(out, []byte("test-value-not-a-real-secret")) {
				t.Fatal("the plaintext was written out")
			}
		})
	}
}
