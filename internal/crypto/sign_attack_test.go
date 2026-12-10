package crypto

import (
	"bytes"
	"crypto/mldsa"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// These tests play the part of someone who wants a signature to count where it
// should not: for another purpose, for another message, for another key, in
// another format. Every one of them must be refused, and each test has a control
// that shows the genuine case is accepted, so a refusal is about the attack and
// nothing else.

// forEachParallel calls f(0), f(1) ... f(n-1) on all the CPUs and fails the test
// with the first problem any call reports. f returns a description of what went
// wrong, or "" when its check passed; a description is a string and not an error
// because the thing that went wrong is often that an error did not come. The
// checks are independent and each one costs a signature verification, so
// spreading them keeps exhaustive tests short.
func forEachParallel(t *testing.T, n int, f func(i int) (problem string)) {
	t.Helper()
	var (
		wg   sync.WaitGroup
		next atomic.Int64
	)
	problems := make(chan string, runtime.GOMAXPROCS(0))
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				if problem := f(i); problem != "" {
					select {
					case problems <- problem:
					default:
					}
					return
				}
			}
		})
	}
	wg.Wait()
	close(problems)
	if problem := <-problems; problem != "" {
		t.Fatal(problem)
	}
}

// scheme is a way to sign and to check, so that the same replay test can be run
// on the real one and on a broken one.
type scheme struct {
	sign   func(p Purpose, message []byte) []byte
	accept func(p Purpose, message, signature []byte) bool
}

// replays lists every case where a signature made for one purpose was accepted
// for another one.
func replays(s scheme, messages [][]byte) []string {
	var found []string
	for _, from := range allPurposes {
		for _, message := range messages {
			sig := s.sign(from, message)
			if !s.accept(from, message, sig) {
				found = append(found, fmt.Sprintf("the genuine signature for %s was refused", from))
			}
			for _, to := range allPurposes {
				if to != from && s.accept(to, message, sig) {
					found = append(found, fmt.Sprintf("signed for %s, accepted for %s", from, to))
				}
			}
		}
	}
	return found
}

// A signature made for one purpose is never good for another one, whatever the
// message, even when the message is built to look like the other purpose's
// context string.
func TestCrossPurposeReplayIsRefused(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()

	// Plain messages, and ones built from a purpose's context string: the string
	// as the whole message, and in front of a record.
	messages := [][]byte{
		signedRecord, []byte(fakeSecret), {0},
		[]byte(purposeContexts[PurposeItem]),
		append([]byte(purposeContexts[PurposeGrant]), signedRecord...),
	}

	genuine := scheme{
		sign: func(p Purpose, m []byte) []byte { return mustSign(t, key, p, m) },
		accept: func(p Purpose, m, sig []byte) bool {
			return Verify(pub, p, m, sig) == nil
		},
	}
	if found := replays(genuine, messages); len(found) > 0 {
		t.Fatalf("%d replays across purposes, for example: %s", len(found), found[0])
	}

	// The control. A scheme with the same key and message but no purpose in it
	// accepts every replay, and the same check finds all of them. So the check
	// above does catch a replay when there is one, and its silence means
	// something.
	raw, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mustExport(t, key)[headerLen:])
	if err != nil {
		t.Fatal(err)
	}
	rawPub := raw.PublicKey()
	noPurpose := scheme{
		sign: func(_ Purpose, m []byte) []byte {
			sig, err := raw.Sign(nil, m, &mldsa.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return sig
		},
		accept: func(_ Purpose, m, sig []byte) bool { return mldsa.Verify(rawPub, m, sig, nil) == nil },
	}
	want := len(messages) * len(allPurposes) * (len(allPurposes) - 1)
	if found := replays(noPurpose, messages); len(found) != want {
		t.Fatalf("the control found %d replays, want %d: the check cannot see a replay", len(found), want)
	}
}

// The parts of an ML-DSA-65 signature (FIPS 204): the hash that commits to the
// message, the response, and the hints. With the two header bytes they are the
// whole envelope.
const (
	sigChallengeLen = 48               // lambda / 4, for ML-DSA-65
	sigResponseLen  = 5 * 256 * 20 / 8 // 5 polynomials of 256 coefficients of 20 bits
	sigHintLen      = 55 + 6           // omega + k
)

// ML-DSA signatures cannot be made to look different and still be good: any
// change at all must make one fail. The bits of the header, of the hash and of
// the hints are all changed in turn, one at a time. The response is 3200 bytes,
// too many to try every bit in a test that runs every time, so every byte of it
// has one bit changed, a different one from byte to byte.
func TestEveryChangedBitOfASignatureIsRefused(t *testing.T) {
	if headerLen+sigChallengeLen+sigResponseLen+sigHintLen != signatureLen {
		t.Fatal("the parts of a signature do not add up to its size")
	}
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	sig := mustSign(t, key, PurposeItem, signedRecord)
	if err := Verify(pub, PurposeItem, signedRecord, sig); err != nil {
		t.Fatalf("the control: %v", err)
	}

	type change struct{ byteIndex, bit int }
	var changes []change
	responseStart := headerLen + sigChallengeLen
	hintStart := responseStart + sigResponseLen
	for i := range sig {
		if i >= responseStart && i < hintStart {
			changes = append(changes, change{i, i % 8})
			continue
		}
		for bit := range 8 {
			changes = append(changes, change{i, bit})
		}
	}

	forEachParallel(t, len(changes), func(i int) string {
		c := changes[i]
		want := ErrBadSignature
		if c.byteIndex < headerLen {
			want = ErrUnsupportedFormat // a changed version or algorithm is one that is not known
		}
		if err := Verify(pub, PurposeItem, signedRecord, flipBit(sig, c.byteIndex, c.bit)); err != want { //nolint:errorlint // sentinel returned as is
			return fmt.Sprintf("bit %d of byte %d changed: got %v, want %v", c.bit, c.byteIndex, err, want)
		}
		return ""
	})
}

// The same for the message: no change to it is good, however small or however
// it is made.
func TestEveryChangeToTheMessageIsRefused(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	// Long enough that, with what the signature scheme puts in front of it, it
	// fills more than one block of the hash function that reads it (136 bytes).
	message := patterned(100)
	sig := mustSign(t, key, PurposeRequest, message)
	if err := Verify(pub, PurposeRequest, message, sig); err != nil {
		t.Fatalf("the control: %v", err)
	}

	forEachParallel(t, len(message)*8, func(i int) string {
		if err := Verify(pub, PurposeRequest, flipBit(message, i/8, i%8), sig); err != ErrBadSignature { //nolint:errorlint // sentinel returned as is
			return fmt.Sprintf("bit %d of the message changed: got %v", i, err)
		}
		return ""
	})

	swapped := bytes.Clone(message)
	swapped[10], swapped[11] = swapped[11], swapped[10]
	for name, changed := range map[string][]byte{
		"the first byte dropped": message[1:],
		"the last byte dropped":  message[:len(message)-1],
		"a byte added":           append(bytes.Clone(message), 0),
		"a byte put in front":    append([]byte{0}, message...),
		"the message twice":      append(bytes.Clone(message), message...),
		"two bytes swapped":      swapped,
		"the same length, zeros": make([]byte, len(message)),
		"the first half":         message[:len(message)/2],
		"the second half":        message[len(message)/2:],
	} {
		wantError(t, name, Verify(pub, PurposeRequest, changed, sig), ErrBadSignature)
	}
}

// A signature that is cut short, or has anything added, is refused before any
// signature maths: it is not a signature.
func TestEveryCutAndPaddedSignatureIsRefused(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	sig := mustSign(t, key, PurposeAudit, signedRecord)

	for n := range len(sig) {
		wantError(t, fmt.Sprintf("the first %d bytes", n), Verify(pub, PurposeAudit, signedRecord, sig[:n]), ErrMalformedSignature)
	}
	for n := 1; n <= 64; n++ {
		padded := append(bytes.Clone(sig), make([]byte, n)...)
		wantError(t, fmt.Sprintf("%d zero bytes added", n), Verify(pub, PurposeAudit, signedRecord, padded), ErrMalformedSignature)
	}
	wantError(t, "the signature twice", Verify(pub, PurposeAudit, signedRecord, append(bytes.Clone(sig), sig...)), ErrMalformedSignature)
	// Without its header the first two bytes are whatever the signature starts
	// with. Almost always that is a header that is not known; once in 65,536 times
	// it is the right one, and then the signature is too short.
	raw := Verify(pub, PurposeAudit, signedRecord, sig[headerLen:])
	if raw != ErrUnsupportedFormat && raw != ErrMalformedSignature { //nolint:errorlint // sentinels returned as is
		t.Fatalf("the raw signature without a header: got %v", raw)
	}
	for b := range 256 {
		front := append([]byte{byte(b)}, sig...) //nolint:gosec // b is 0 to 255
		err := Verify(pub, PurposeAudit, signedRecord, front)
		if err != ErrMalformedSignature && err != ErrUnsupportedFormat { //nolint:errorlint // sentinels returned as is
			t.Fatalf("byte %d put in front: got %v", b, err)
		}
	}
}

func TestASignatureIsOnlyGoodForItsKey(t *testing.T) {
	a, b := newTestSigningKey(t), newTestSigningKey(t)
	for _, purpose := range allPurposes {
		sig := mustSign(t, a, purpose, signedRecord)
		if err := Verify(a.VerifyingKey(), purpose, signedRecord, sig); err != nil {
			t.Fatalf("the control: %v", err)
		}
		wantError(t, "another key, "+purpose.String(), Verify(b.VerifyingKey(), purpose, signedRecord, sig), ErrBadSignature)
	}

	// Not even a key that is one bit away: every byte of the public key is changed
	// in turn (a different bit each time), and each result is a key that is read
	// without complaint and that the signature does not match.
	base := seedKey(t, countingSeed())
	sig := mustSign(t, base, PurposeGrant, signedRecord)
	good := base.VerifyingKey().Bytes()
	var positions []int // the first and last 32 bytes, and every 7th byte between
	for i := headerLen; i < len(good); i++ {
		if i < headerLen+32 || i >= len(good)-32 || i%7 == 0 {
			positions = append(positions, i)
		}
	}
	forEachParallel(t, len(positions), func(i int) string {
		at := positions[i]
		near, err := ParseVerifyingKey(flipBit(good, at, at%8))
		if err != nil {
			return fmt.Sprintf("a key with byte %d changed was refused when read: %v", at, err)
		}
		if err := Verify(near, PurposeGrant, signedRecord, sig); err != ErrBadSignature { //nolint:errorlint // sentinel returned as is
			return fmt.Sprintf("a key with byte %d changed: got %v", at, err)
		}
		return ""
	})
}

// Signatures that someone made with the right key, for the right message, but
// with the wrong context string, are refused for every purpose. Only the exact
// context of a purpose is accepted, and only for that purpose.
func TestSignaturesMadeWithOtherContextsAreRefused(t *testing.T) {
	seed := countingSeed()
	key := seedKey(t, seed)
	raw, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}

	contexts := []string{
		"", // no context at all, which is how most programs use ML-DSA
		"Q-COFFER/V1/GRANT", "q-coffer/v1/grant\x00", "q-coffer/v1/grant ", " q-coffer/v1/grant",
		"q-coffer/v2/grant", "q-coffer/v0/grant", "q-coffer/grant", "q-coffer/v1/grants", "q-coffer/v1/gran",
		"q-coffer/v1/", "q-coffer/v1", "q-coffer", "grant", "q-coffer/v1/grant/q-coffer/v1/grant",
		"q-coffer/v1/grant\n", "q-coffer\\v1\\grant", strings.Repeat("a", 255),
	}
	for _, context := range purposeContexts {
		contexts = append(contexts, context) // the controls
	}

	for _, context := range contexts {
		sig, err := raw.Sign(nil, signedRecord, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		envelope := append([]byte{formatV1, algMLDSA65}, sig...)
		for _, purpose := range allPurposes {
			err := Verify(key.VerifyingKey(), purpose, signedRecord, envelope)
			if context == purposeContexts[purpose] {
				if err != nil {
					t.Fatalf("a signature made with %q was refused for %s: %v", context, purpose, err)
				}
				continue
			}
			wantError(t, fmt.Sprintf("a signature made with context %q, checked for %s", context, purpose), err, ErrBadSignature)
		}
	}
}

// The version and the algorithm are the first two bytes of everything, and every
// pair other than the one that is known is refused, never guessed at, whatever
// follows.
func TestEveryOtherVersionAndAlgorithmIsRefused(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	sig := mustSign(t, key, PurposeGrant, signedRecord)
	publicBytes := pub.Bytes()
	signingBytes := mustExport(t, key)

	for version := range 256 {
		for algorithm := range 256 {
			if version == 1 && algorithm == 1 {
				continue
			}
			publicBytes[0], publicBytes[1] = byte(version), byte(algorithm)            //nolint:gosec // 0 to 255
			signingBytes[0], signingBytes[1] = byte(version), byte(algorithm)          //nolint:gosec // 0 to 255
			if _, err := ParseVerifyingKey(publicBytes); err != ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
				t.Fatalf("a verifying key with version %d and algorithm %d: got %v", version, algorithm, err)
			}
			if _, err := ParseSigningKey(signingBytes); err != ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
				t.Fatalf("a signing key with version %d and algorithm %d: got %v", version, algorithm, err)
			}
			// Checking a signature builds the key first, which costs a hash, so there
			// the pairs that differ from the right one in the version or the algorithm
			// alone are tried, and the diagonal, and the top row.
			if version == 1 || algorithm == 1 || version == algorithm || version == 255 {
				sig[0], sig[1] = byte(version), byte(algorithm)                                       //nolint:gosec // 0 to 255
				if err := Verify(pub, PurposeGrant, signedRecord, sig); err != ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
					t.Fatalf("a signature with version %d and algorithm %d: got %v", version, algorithm, err)
				}
			}
		}
	}
	// The control: with the right header, all three are good again.
	sig[0], sig[1] = 1, 1
	publicBytes[0], publicBytes[1] = 1, 1
	signingBytes[0], signingBytes[1] = 1, 1
	if err := Verify(pub, PurposeGrant, signedRecord, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVerifyingKey(publicBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSigningKey(signingBytes); err != nil {
		t.Fatal(err)
	}
}

// The other ML-DSA parameter sets are never accepted, however well their
// signatures and keys are formed: q-coffer is ML-DSA-65 and nothing else.
func TestOtherMLDSAParameterSetsAreRefused(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			other, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			context := purposeContexts[PurposeGrant]
			sig, err := other.Sign(nil, signedRecord, &mldsa.Options{Context: context})
			if err != nil || len(sig) != params.SignatureSize() {
				t.Fatalf("the control signature: %v", err)
			}
			// Genuine for its own key, with a header that says it is ours.
			wantError(t, "a signature", Verify(pub, PurposeGrant, signedRecord, append([]byte{1, 1}, sig...)), ErrMalformedSignature)
			if err := Verify(pub, PurposeGrant, signedRecord, sig); err != ErrUnsupportedFormat && err != ErrMalformedSignature { //nolint:errorlint // sentinels returned as is
				t.Fatalf("a signature without a header: got %v", err)
			}

			_, err = ParseVerifyingKey(append([]byte{1, 1}, other.PublicKey().Bytes()...))
			wantError(t, "a verifying key", err, ErrMalformedVerifyingKey)
		})
	}
}

// Checking is read-only: nothing it is given is changed, and nothing is kept.
func TestSigningAndCheckingNeverChangeTheirInput(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	exported := mustExport(t, key)
	publicText := pub.String()

	message := patterned(500)
	messageCopy := bytes.Clone(message)
	sig := mustSign(t, key, PurposeRelease, message)
	sigCopy := bytes.Clone(sig)
	for range 3 {
		_ = Verify(pub, PurposeRelease, message, sig)
		_ = Verify(pub, PurposeItem, message, sig) // refused, and still read-only
		_ = Verify(pub, PurposeRelease, message[:len(message)-1], sig[:len(sig)-1])
	}
	if !bytes.Equal(message, messageCopy) || !bytes.Equal(sig, sigCopy) {
		t.Fatal("signing or checking changed what it was given")
	}
	if !bytes.Equal(mustExport(t, key), exported) || pub.String() != publicText {
		t.Fatal("signing or checking changed a key")
	}

	// The signature that Sign returns is its own slice: changing it later cannot
	// reach back into anything.
	first := mustSign(t, key, PurposeRelease, message)
	clear(first)
	if err := Verify(pub, PurposeRelease, message, mustSign(t, key, PurposeRelease, message)); err != nil {
		t.Fatalf("erasing one signature broke the next: %v", err)
	}
}
