package crypto

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"testing"
)

// Known answers for signing keys and signatures.
//
// When these were written, the public key made from the seed 0, 1, 2 ... 31, and
// the fourteen signatures below (seven purposes, two messages), came out identical
// from code bases that have nothing in common: Go's crypto/mldsa (which this
// package uses), OpenSSL 4.1.0 (C) and, for the first twelve (every purpose but
// "recipient", which was added later), @noble/post-quantum 0.8.0 (pure
// JavaScript). The two "recipient" signatures were compared between Go and
// OpenSSL only, the same way, with the item signature as a control. The
// signatures are the deterministic variant of FIPS 204, so that they can be
// compared byte for byte, and each was made with the context string
// "q-coffer/v1/" and the name of the purpose, spelled out by hand in the other
// programs, not taken from this package. What is pinned here is the SHA-512 hash
// of each, to keep the file small.
//
// To reproduce them with OpenSSL 3.5 or newer, make the key with
//
//	openssl genpkey -algorithm ML-DSA-65 -out key.pem \
//	    -pkeyopt hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//
// sign each message with
//
//	openssl pkeyutl -sign -inkey key.pem -rawin -in message.bin -out sig.bin \
//	    -pkeyopt context-string:q-coffer/v1/grant -pkeyopt deterministic:1
//
// and hash sig.bin with SHA-512. In @noble/post-quantum, ml_dsa65.keygen(seed) and
// ml_dsa65.sign(message, secretKey, {context, extraEntropy: false}) give the same
// bytes. The short message is the text in vectorMessages, and the long one is
// patterned(1000) from helpers_test.go: byte i is (7i + i/251 + 3) modulo 256.
//
// So these vectors prove that q-coffer's contexts are the ones in the spec, that
// its keys are the standard ones for their seeds, and that what other programs
// produce for these inputs is accepted. They are also a guard against change: if
// a library upgrade alters any of them, a test here fails first, and the upgrade
// must not be taken until the change is understood. interop_sign_test.go repeats
// the exercise with the OpenSSL tool when it is installed, for signatures made
// with fresh randomness.

// These are hashes of public values: of the public half of the key that the
// published seed 0, 1, 2 ... 31 makes, and of its text. None of them is a secret,
// and the names avoid the word "key" so that secret scanners do not mistake the
// hex for one.
const (
	// vectorPublicHalfDigest is the SHA-512 hash of the 1952-byte ML-DSA-65 public
	// key of the seed 0, 1, 2 ... 31.
	vectorPublicHalfDigest = "8186cdc54ea990cf735ced474bf04b6dd2b9d0a6add8aef83aa9af12c62d26396901bf65729a8e6c05183fb46776c2c135e48001465af8209eb1c7348a5635a2"

	// vectorPublicHalfTextDigest is the fingerprint of the same public half: the
	// SHA-512 hash of its 2606-character text. It pins the text form.
	vectorPublicHalfTextDigest = "ff3e6b1d5497c7bbd88e4f7984288df26c970dcd260ad0f47c40edb129e0cd3aa12d0a1598068c3cf2578f7656d52c9f28a8620d76ec7d22f6bf104c1ab80126"
)

// vectorMessages are the two messages that were signed: a short record, and 1000
// bytes of patterned data, which is more than seven blocks of the hash function.
func vectorMessages() map[string][]byte {
	return map[string][]byte{
		"short": []byte("test-message-not-a-real-record"),
		"long":  patterned(1000),
	}
}

// vectorSignatureDigests are the SHA-512 hashes of the deterministic signatures.
var vectorSignatureDigests = map[string]map[Purpose]string{
	"short": {
		PurposeGrant:   "192cb82e7401d83b00133a57a6635770a8f136e43e813697b6ecc040ec0cdc941742e2e07ebb1778b3807d378a01500240e4ecd16a77d42ce05aae0a57b91560",
		PurposeRequest: "f80b2144b2531fb5d97cc1632186753c0db5076cd12cd5a6d6657aab4a56493a28dad62d03b602aefdd3a6e8ffc8a88de094fbbfa503bf58c493cee222643c3b",
		PurposeAudit:   "8a1e82670e5781a63a7137eff61ae1c54bca04876572f5e401ead67bee6cc721257665ce26a160936f0477d6fd6d587ee2fecfecf1717a7405f61aecadd1f8f2",
		PurposePairing: "875a7c65a4b49392c2477cba8e01e4c01c9247f872518a8cac834e4a3806b1ddc0fd0c9e514e3faf719c5dd964475ccc5d89958c8c0bb828738d39622eff5003",
		PurposeRelease: "2ebc84f088da85402d6170718aa490c8d39755174d268c8069822aa72ba7fa8c6b926d48a54fde4883f3dac6f5bec86371937488bcf69656e0ab1468c502b3cc",
		PurposeItem:    "8776d514b40662681347daa8cf4d9b58028f2c307e4d7780096365023463d78ee2b6e79652a31726632a01d513b8b61dca9a446d0162bff01509398e56137546",

		PurposeRecipient: "093e9e8c22d759c638a424205712ee40449e95aa57111fa8e594c55b0aac08ecf152c693707482b08da186bb6c03f55ed0b97456e462ccc2750719cd3807fc6e",
	},
	"long": {
		PurposeGrant:   "1c3149edc02237f6dca7696cc24d9663a660d31b22fdc8a08ee6e664d858059b5078e2e182a5b3ab24becee61aeba3bab0de6e6530417f7ab3eddc0760e93b35",
		PurposeRequest: "3514bf0ab517eea50ef7a189ad154c43fc3840e20ff9fa809664702122540a64983acbe694c7c764b78d6dba79406f68703e710d3d8f1b7a6a37960b2bd06801",
		PurposeAudit:   "d9228e125d0847b1a9a535703cfec57fb338cd8d788a53f57b125b9877407e2fcd5b2b3016b3d3ddccc36fd4e6ac4cfc2c2ee2f0456dd071b9d58cf4df491b63",
		PurposePairing: "93fd4d247908a86f2c8e4954b8b4c2103874461a790521ad9694d0eb8bb5d97f180454d2cbc5de11c4c625a311cd6c89fb7d425a0233722743237040b3a5a216",
		PurposeRelease: "ee954c596a88f6ae70fea7c024df5b9b8dfba181c609f3eb9b0adaf0b63a84285860d36a9205c02ffbe2f062b36d4400117e7cf8ae805d4cfe620e0288c6dee2",
		PurposeItem:    "24dc86f1750d915b40885649256fd7797a9c009584ba74a28f5558a7bdbfa1c38000b12b4a392465fbc561475c890be91695f3c1f314504dcf0506252288c27c",

		PurposeRecipient: "0a07f96e241331d8c286e07bb0010b73a31e3c75816fc94d15446b9f6faeb57a27aed0019277ab8c118a15d5d01ec990e33c71a2d64c6f26ae4ea6d45d5cc0f6",
	},
}

func sha512Hex(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

func TestSigningKeyDerivationIsPinned(t *testing.T) {
	key := seedKey(t, countingSeed())
	pub := key.VerifyingKey()

	if got := sha512Hex(pub.Bytes()[headerLen:]); got != vectorPublicHalfDigest {
		t.Fatalf("the public key of the seed 0..31 changed:\n got %s\nwant %s", got, vectorPublicHalfDigest)
	}
	if got := pub.Fingerprint(); got != vectorPublicHalfTextDigest {
		t.Fatalf("the fingerprint (the text form) of the key of the seed 0..31 changed:\n got %s\nwant %s", got, vectorPublicHalfTextDigest)
	}
}

// What the code's own table of contexts gives, signed deterministically, is what
// the two other programs gave for the contexts they were told by hand. The
// signatures are then fed to Verify, so what other programs produce is accepted
// for its purpose and for no other.
func TestDeterministicSignaturesMatchTheOtherImplementations(t *testing.T) {
	seed := countingSeed()
	raw, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := seedKey(t, seed).VerifyingKey()

	for name, message := range vectorMessages() {
		for _, purpose := range allPurposes {
			context, ok := purpose.context()
			if !ok {
				t.Fatalf("%s has no context", purpose)
			}
			signature, err := raw.SignDeterministic(message, &mldsa.Options{Context: context})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := sha512Hex(signature), vectorSignatureDigests[name][purpose]; got != want {
				t.Fatalf("the signature for %s over the %s message changed:\n got %s\nwant %s", purpose, name, got, want)
			}

			envelope := append([]byte{formatV1, algMLDSA65}, signature...)
			for _, other := range allPurposes {
				err := Verify(pub, other, message, envelope)
				if other == purpose && err != nil {
					t.Fatalf("a signature that the other programs agree on was refused for %s: %v", purpose, err)
				}
				if other != purpose {
					wantError(t, "that signature checked for "+other.String(), err, ErrBadSignature)
				}
			}

			// The signing step of Sign, with the deterministic variant swapped in,
			// writes the same bytes behind its header.
			own, err := sign(deterministicSigner{raw}, raw.PublicKey(), context, message)
			if err != nil {
				t.Fatal(err)
			}
			if string(own) != string(envelope) {
				t.Fatalf("sign wrote something other than the header and the signature for %s", purpose)
			}
		}
	}

	// The seven purposes give seven different signatures of the same message.
	seen := map[string]Purpose{}
	for purpose, digest := range vectorSignatureDigests["short"] {
		if other, dup := seen[digest]; dup {
			t.Fatalf("%s and %s have the same signature", purpose, other)
		}
		seen[digest] = purpose
	}
}

// deterministicSigner signs with the deterministic variant of FIPS 204, so that a
// signature can be compared with a known answer.
type deterministicSigner struct{ key *mldsa.PrivateKey }

func (d deterministicSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.key.SignDeterministic(message, opts)
}
