package crypto

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// A sealed message is the two-byte header of every q-coffer object, then an age
// file. These tests are about the header: what it says, that it is read first,
// and that nothing but the one pair it can be is ever read.

// sealedBodies are things that can follow a header, each with the limits to open
// them under. Whatever follows, the header decides first.
func sealedBodies(tb testing.TB, id *Identity) map[string]struct {
	body []byte
	lim  Limits
} {
	tb.Helper()
	good := mustAgeFile(tb, mustSeal(tb, []byte(fakeSecret), id.Recipient()))
	small := Limits{MaxPlaintext: 5, MaxRecipients: 1}
	return map[string]struct {
		body []byte
		lim  Limits
	}{
		"an age file":                      {good, testLimits},
		"nothing":                          {nil, testLimits},
		"one byte":                         {[]byte{0}, testLimits},
		"only the first line":              {[]byte(sealIntro), testLimits},
		"text":                             {[]byte(fakeSecret), testLimits},
		"zeros":                            {make([]byte, 300), testLimits},
		"more than the limits would allow": {bytes.Repeat([]byte("x"), int(small.maxSealedSize())+1000), small},
	}
}

func TestASealedMessageStartsWithTheHeaderTheSpecGives(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())

	// The numbers as the spec writes them: version 1, algorithm 1.
	if sealed[0] != 1 || sealed[1] != 1 {
		t.Fatalf("a sealed message starts with %d, %d", sealed[0], sealed[1])
	}
	inside, err := AgeFile(sealed)
	if err != nil {
		t.Fatalf("AgeFile: %v", err)
	}
	if !bytes.Equal(inside, sealed[2:]) {
		t.Fatal("what AgeFile returns is not what follows the header")
	}
	if !bytes.HasPrefix(inside, []byte("age-encryption.org/v1\n")) {
		t.Fatal("what follows the header does not start like an age file")
	}
	// The header is the only thing added to what the age library writes: the size
	// is the age file's size, plus two.
	if len(sealed) != len(inside)+2 {
		t.Fatalf("a sealed message is %d bytes and its age file %d", len(sealed), len(inside))
	}
	if got := mustOpen(t, sealed, id); string(got) != fakeSecret {
		t.Fatal("the message did not come back")
	}
}

// Every pair of bytes other than 1, 1 is a format or an algorithm that this
// version does not know, and is refused as that, whatever follows: not as damaged,
// not as too large, not as not sealed, and with nothing returned. A later version
// may well write a different kind of file after its header, so a reader that
// looked at the rest first would call it damaged.
func TestEveryOtherHeaderIsRefusedWhateverFollows(t *testing.T) {
	id := newTestIdentity(t)
	for name, tc := range sealedBodies(t, id) {
		t.Run(name, func(t *testing.T) {
			data := append([]byte{0, 0}, tc.body...)
			refused := 0
			for version := range 256 {
				for algorithm := range 256 {
					data[0], data[1] = byte(version), byte(algorithm)
					got, err := Open(data, id, tc.lim)
					file, fileErr := AgeFile(data)
					if version == 1 && algorithm == 1 {
						// The control: with the one pair there is, the header is not
						// what is refused.
						if err == ErrUnsupportedFormat || fileErr == ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
							t.Fatal("the header that is known was refused as not known")
						}
						continue
					}
					if err != ErrUnsupportedFormat || got != nil { //nolint:errorlint // sentinel returned as is
						t.Fatalf("Open with the header %d, %d: got %v", version, algorithm, err)
					}
					if fileErr != ErrUnsupportedFormat || file != nil { //nolint:errorlint // sentinel returned as is
						t.Fatalf("AgeFile with the header %d, %d: got %v", version, algorithm, fileErr)
					}
					refused++
				}
			}
			if refused != 256*256-1 {
				t.Fatalf("%d headers were refused, want %d", refused, 256*256-1)
			}
		})
	}
}

// Fewer than two bytes cannot be the start of anything, so they are not a sealed
// message of an unknown format but no sealed message at all.
func TestTooShortToHaveAHeader(t *testing.T) {
	id := newTestIdentity(t)
	for name, data := range map[string][]byte{
		"nil": nil, "empty": {}, "a zero": {0}, "the version only": {1}, "any other byte": {255},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Open(data, id, testLimits); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("Open: got %v", err)
			}
			if got, err := AgeFile(data); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("AgeFile: got %v", err)
			}
		})
	}
}

// With the header that is known, what follows must be an age file. Something else
// is not a sealed message, and says so; an age file that is cut short, or changed,
// is damaged, and the age library finds that.
func TestAGoodHeaderMustBeFollowedByAnAgeFile(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())
	inside := mustAgeFile(t, sealed)

	for name, data := range map[string][]byte{
		"nothing after it":            {1, 1},
		"text":                        append([]byte{1, 1}, fakeSecret...),
		"the first line, cut":         append([]byte{1, 1}, sealIntro[:len(sealIntro)-1]...),
		"the first line of another":   append([]byte{1, 1}, "age-encryption.org/v2\n"...),
		"the first line in capitals":  append([]byte{1, 1}, strings.ToUpper(sealIntro)...),
		"a space before it":           append([]byte{1, 1, ' '}, inside...),
		"a new line before it":        append([]byte{1, 1, '\n'}, inside...),
		"the header twice":            append([]byte{1, 1}, sealed...),
		"the header twice, and a bit": append([]byte{1, 1, 1, 1}, inside...),
		"a signature header":          append([]byte{1, 1}, make([]byte, 3309)...),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Open(data, id, testLimits); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("Open: got %v", err)
			}
			if got, err := AgeFile(data); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("AgeFile: got %v", err)
			}
		})
	}

	// An age file with no header at all is what the age tool writes. It starts with
	// "a", which is a version that does not exist, so it is a format that is not
	// known and not a message of this one; it has to be put in its envelope first.
	if got, err := Open(inside, id, testLimits); err != ErrUnsupportedFormat || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("an age file without the header: got %v", err)
	}
	if got := mustOpen(t, enveloped(inside), id); string(got) != fakeSecret {
		t.Fatal("an age file with the header added was not opened")
	}

	// A message whose age file is cut short is damaged, not "not sealed".
	if got, err := Open(sealed[:len(sealed)-1], id, testLimits); err != ErrCorrupt || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a message cut short: got %v", err)
	}
	// But AgeFile does not look any further than the first line.
	if file, err := AgeFile(sealed[:len(sealed)-1]); err != nil || len(file) != len(inside)-1 {
		t.Fatalf("AgeFile of a message cut short: %d bytes, %v", len(file), err)
	}
}

// AgeFile only takes the header off. It gives the owner's export what the age tool
// reads, and it must not become a way to make something up or to hold on to data.
func TestAgeFileOnlyTakesTheHeaderOff(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, patterned(3*chunkSize+5), id.Recipient())
	before := bytes.Clone(sealed)

	file, err := AgeFile(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sealed, before) {
		t.Fatal("AgeFile changed what it was given")
	}
	if !bytes.Equal(file, sealed[headerLen:]) {
		t.Fatal("AgeFile returned something else than what follows the header")
	}
	// The result is the caller's own, and shares nothing with the message.
	clear(file)
	if !bytes.Equal(sealed, before) {
		t.Fatal("the result of AgeFile shares memory with the message")
	}
	again, err := AgeFile(sealed)
	if err != nil || !bytes.Equal(again, sealed[headerLen:]) {
		t.Fatal("a second call gave something else")
	}

	// It does not decrypt, so it needs no key and no limits, and it is no check
	// that Open would accept the message: a message with a wrong stanza passes.
	broken := bytes.Replace(sealed, []byte(hybridStanzaType), []byte("X25519"), 1)
	if _, err := Open(broken, id, testLimits); err == nil {
		t.Fatal("Open accepted a message with a stanza of another type")
	}
	if _, err := AgeFile(broken); err != nil {
		t.Fatalf("AgeFile looked at more than the header and the first line: %v", err)
	}

	// There is no limit on size either. What is large is for Open to refuse.
	large, err := Seal(make([]byte, 5<<20), []Recipient{id.Recipient()}, Limits{MaxPlaintext: 8 << 20, MaxRecipients: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AgeFile(large); err != nil {
		t.Fatalf("AgeFile of a large message: %v", err)
	}
	if _, err := Open(large, id, Limits{MaxPlaintext: 1 << 20, MaxRecipients: 1}); err != ErrTooLarge { //nolint:errorlint // sentinel returned as is
		t.Fatalf("Open of a large message: got %v", err)
	}
}

// Errors from AgeFile are constants like the others, so what was given to it by
// mistake, which may be a secret, is never repeated.
func TestAgeFileNeverRepeatsWhatItWasGiven(t *testing.T) {
	private := exportString(t, newTestIdentity(t))
	for name, tc := range map[string]struct {
		data   []byte
		marker string
	}{
		"a password":      {[]byte("test-value-not-a-real-secret-hunter2-hunter2"), "hunter2"},
		"a private key":   {[]byte(private), private[keyTypePrefixLen : keyTypePrefixLen+16]},
		"behind a header": {append([]byte{1, 1}, "test-value-not-a-real-secret-hunter2"...), "hunter2"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := AgeFile(tc.data)
			if err == nil {
				t.Fatal("AgeFile accepted something that is not a sealed message")
			}
			requireSealError(t, err)
			if strings.Contains(err.Error(), tc.marker) {
				t.Fatal("the error repeats part of what was given")
			}
		})
	}
}

// The header does not say what kind of object follows. Signatures, keys, shares
// and sealed messages all start with 1, 1, because the algorithm byte is scoped to
// the kind, and are told apart by where they come from and how long they are. This
// pins that limit, so that nobody comes to rely on the header to say what an
// object is: a reader always knows the kind from the place it read it from.
func TestTheHeaderDoesNotNameTheKindOfObject(t *testing.T) {
	id := newTestIdentity(t)

	// With one recipient and less than a chunk, a sealed message is as long as the
	// empty one plus the message, so a message of any size is made with one Seal.
	sealedOfSize := func(size int) []byte {
		t.Helper()
		sealed := mustSeal(t, patterned(size-len(mustSeal(t, nil, id.Recipient()))), id.Recipient())
		if len(sealed) != size {
			t.Fatalf("a message meant to be %d bytes is %d", size, len(sealed))
		}
		return sealed
	}

	// A sealed message that is exactly as long as a verifying key is read as one.
	// Any bytes of the right length are a public key, as far as the library can
	// tell, so this is not something the parser could refuse. A verifying key
	// comes from a store that is trusted, never from data that anyone can send.
	if _, err := ParseVerifyingKey(sealedOfSize(verifyingKeyLen)); err != nil {
		t.Fatalf("a message of the size of a key is no longer read as one (good, but this test and the spec must change): %v", err)
	}

	// What does not happen: such a thing is never accepted as proof of anything. A
	// message of the size of a signature checks out for nothing.
	asSignature := sealedOfSize(signatureLen)
	key := newTestSigningKey(t)
	for _, purpose := range allPurposes {
		if err := Verify(key.VerifyingKey(), purpose, signedRecord, asSignature); err != ErrBadSignature { //nolint:errorlint // sentinel returned as is
			t.Fatalf("a sealed message as a signature: got %v", err)
		}
	}
}

// Nothing else that q-coffer writes is a sealed message, and a sealed message is
// nothing else, although they share a header. Each reader checks the rest of its
// object, so none of them takes another's for its own.
func TestSealedMessagesAndOtherObjectsAreNotTakenForEachOther(t *testing.T) {
	id := newTestIdentity(t)
	signing := newTestSigningKey(t)
	shares, err := Split(patterned(32), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	share, err := shares[0].Export()
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := signing.Export()
	if err != nil {
		t.Fatal(err)
	}
	others := map[string][]byte{
		"a signature":     mustSign(t, signing, PurposeItem, signedRecord),
		"a verifying key": signing.VerifyingKey().Bytes(),
		"a signing key":   signingKey,
		"a share":         share,
	}
	for name, object := range others {
		t.Run(name+" is not a sealed message", func(t *testing.T) {
			if got, err := Open(object, id, testLimits); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("Open: got %v", err)
			}
			if got, err := AgeFile(object); err != ErrNotSealed || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("AgeFile: got %v", err)
			}
		})
	}

	// And the other way, with a sealed message of every size that could matter.
	for _, n := range []int{0, 1, 16, 29, 293, 1000, 1650, chunkSize} {
		t.Run(fmt.Sprintf("a sealed message of %d bytes is nothing else", n), func(t *testing.T) {
			sealed := mustSeal(t, patterned(n), id.Recipient())
			if _, err := ParseShare(sealed); err == nil {
				t.Fatal("read as a share")
			}
			if _, err := ParseSigningKey(sealed); err == nil {
				t.Fatal("read as a signing key")
			}
			if err := Verify(signing.VerifyingKey(), PurposeItem, signedRecord, sealed); err == nil {
				t.Fatal("accepted as a signature")
			}
		})
	}
}

// The most that Open will look at is the size of the whole message, the two header
// bytes included. The bound has room to spare for the age header, so a count that
// left the header out would not show in any message that is really sealed: this
// builds a message exactly as long as the bound, and one byte more.
func TestTheSizeBoundIsThatOfTheWholeMessage(t *testing.T) {
	id := newTestIdentity(t)
	lim := Limits{MaxPlaintext: 5, MaxRecipients: 1}
	// Worked out by hand, not taken from the code that is tested: the header of the
	// message (2), the room for an age header (1024 and 2048 for each recipient), a
	// tag for each chunk of the message (16) and the message itself (5).
	const bound = 2 + 1024 + 2048 + 16 + 5
	if got := lim.maxSealedSize(); got != bound {
		t.Fatalf("the bound is %d, want %d", got, bound)
	}

	at := enveloped(append([]byte(sealIntro), make([]byte, bound-headerLen-len(sealIntro))...))
	if len(at) != bound {
		t.Fatalf("the test built %d bytes, want the bound of %d", len(at), bound)
	}
	// At the bound it is looked at, and found to be damaged: it is only the start
	// of an age file.
	if got, err := Open(at, id, lim); err != ErrCorrupt || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a message as large as the bound: got %v", err)
	}
	// One byte more is not looked at.
	if got, err := Open(append(bytes.Clone(at), 0), id, lim); err != ErrTooLarge || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a message one byte over the bound: got %v", err)
	}
}
