package crypto

// Every binary object that q-coffer stores or sends starts with two bytes: the
// format version and the algorithm. A sealed message, a signature, a signing key,
// a verifying key and a share all do. They are checked before anything else,
// before the length too, and a reader refuses every pair it does not know
// ([ErrUnsupportedFormat]), so that a later version can add an algorithm, or
// change a format, without old readers misreading what it wrote, and without a
// longer or shorter object of a later format being reported as damaged.
//
// The algorithm byte is scoped to the kind of object: for a signature it names the
// signature scheme, for a share the way a secret was divided, for a sealed message
// the way it was encrypted. The same number can therefore mean different things in
// different kinds, and a reader of one kind knows only its own. The context
// strings of [Purpose] carry the same version ("q-coffer/v1/...").
//
// The two bytes are not authenticated by the object itself, because they sit
// outside what the algorithm protects: whoever stores an object can change them.
// With one algorithm of each kind that can only make the object unreadable. When a
// second one is added, a reader must still make sure the algorithm byte agrees with
// what the object's body or its key says (see openSignature), or a changed byte
// could make a reader apply the weaker of two algorithms. Whatever needs to know
// that an object is the one that was stored covers all of its bytes, these two
// included, with a signature or a hash.
const (
	// formatV1 is the only format version there is.
	formatV1 byte = 1

	// headerLen is the size of the header: the version and the algorithm.
	headerLen = 2
)

// The algorithm of each kind of object. There is only one of each so far.
const (
	// algMLDSA65 names ML-DSA-65 (FIPS 204), the only signature algorithm there
	// is. It is the algorithm of signatures, signing keys and verifying keys.
	algMLDSA65 byte = 1

	// algShamirGF256 names Shamir's secret sharing over GF(2^8), the only way
	// there is to divide a secret. It is the algorithm of shares.
	algShamirGF256 byte = 1

	// algAgeHybrid names an age v1 file whose recipients are all hybrid
	// post-quantum ones (ML-KEM-768 with X25519) and whose message is encrypted
	// with ChaCha20-Poly1305, the only way there is to seal a message. It is the
	// algorithm of sealed messages.
	algAgeHybrid byte = 1
)

// checkHeader checks the two bytes at the start of b: that the format version is
// the one this reader knows and the algorithm is alg, the only one it knows for
// this kind of object. It looks at nothing else, so a caller calls it before it
// looks at the length or at any other field.
//
// It returns short if there are not even two bytes, which cannot be an object of
// any format, and [ErrUnsupportedFormat] for every other pair.
func checkHeader(b []byte, alg byte, short error) error {
	if len(b) < headerLen {
		return short
	}
	if b[0] != formatV1 || b[1] != alg {
		return ErrUnsupportedFormat
	}
	return nil
}
