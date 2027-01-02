package crypto

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// purposeContexts are the context strings as the crypto spec writes them. They
// are spelled out here, apart from the table in sign.go, so that changing either
// one is noticed.
var purposeContexts = map[Purpose]string{
	PurposeGrant:   "q-coffer/v1/grant",
	PurposeRequest: "q-coffer/v1/request",
	PurposeAudit:   "q-coffer/v1/audit",
	PurposePairing: "q-coffer/v1/pairing",
	PurposeRelease: "q-coffer/v1/release",
	PurposeItem:    "q-coffer/v1/item",

	PurposeRecipient: "q-coffer/v1/recipient",
}

// allPurposes lists the purposes in a fixed order.
var allPurposes = []Purpose{PurposeGrant, PurposeRequest, PurposeAudit, PurposePairing, PurposeRelease, PurposeItem, PurposeRecipient}

// signErrors are all the errors the signing functions and the signing key
// parsers can return. Like the others they are constants, so none can hold any of
// the data.
var signErrors = []error{
	ErrBadPurpose, ErrEmptyMessage, ErrMalformedSigningKey, ErrMalformedVerifyingKey,
	ErrUnsupportedFormat, ErrMalformedSignature, ErrBadSignature, ErrSignFailed, ErrNoKey,
}

// requireSignError fails unless err is exactly one of signErrors. It compares the
// values and does not use errors.Is, because a wrapped error could carry extra
// text, and extra text is what must never happen.
func requireSignError(tb testing.TB, err error) {
	tb.Helper()
	if !slices.Contains(signErrors, err) {
		tb.Fatalf("error is not one of the package's own error values: %T", err)
	}
}

// wantError fails unless got is exactly the constant want. An error that comes
// back must also be one of signErrors, which keeps that list complete.
func wantError(tb testing.TB, what string, got, want error) {
	tb.Helper()
	if got != want { //nolint:errorlint // the constant itself must come back, never a wrapped one
		tb.Fatalf("%s: got %v, want %v", what, got, want)
	}
	if got != nil {
		requireSignError(tb, got)
	}
}

func newTestSigningKey(tb testing.TB) *SigningKey {
	tb.Helper()
	k, err := NewSigningKey()
	if err != nil {
		tb.Fatalf("NewSigningKey: %v", err)
	}
	return k
}

// countingSeed is the seed 0, 1, 2 ... 31 that the pinned vectors use.
func countingSeed() []byte {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return seed
}

// seedKey returns the signing key made from the seed, as ParseSigningKey reads it.
func seedKey(tb testing.TB, seed []byte) *SigningKey {
	tb.Helper()
	k, err := ParseSigningKey(append([]byte{formatV1, algMLDSA65}, seed...))
	if err != nil {
		tb.Fatalf("ParseSigningKey: %v", err)
	}
	return k
}

func mustSign(tb testing.TB, key *SigningKey, purpose Purpose, message []byte) []byte {
	tb.Helper()
	sig, err := Sign(key, purpose, message)
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}
	return sig
}

// eachPurposeValue calls f with every value a Purpose can hold, 0 to 255.
func eachPurposeValue(f func(p Purpose)) {
	for v := 0; v <= 255; v++ {
		f(Purpose(v)) //nolint:gosec // v is 0 to 255
	}
}

// signedRecord is the kind of message the tests sign: obviously fake.
var signedRecord = []byte("test-record-not-a-real-grant: agent=test-agent item=test-item")

func TestSignAndVerifyRoundTrip(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()

	messages := map[string][]byte{
		"one byte":         {0},
		"a record":         signedRecord,
		"the fake secret":  []byte(fakeSecret),
		"4 KiB":            patterned(4096),
		"over a chunk":     patterned(chunkSize + 1),
		"a megabyte":       patterned(1 << 20),
		"all 0xff":         bytes.Repeat([]byte{0xff}, 300),
		"looks like a key": []byte(pub.String()),
	}
	for name, message := range messages {
		for _, purpose := range allPurposes {
			t.Run(fmt.Sprintf("%s/%s", name, purpose), func(t *testing.T) {
				before := bytes.Clone(message)
				sig := mustSign(t, key, purpose, message)
				if len(sig) != signatureLen {
					t.Fatalf("the signature has %d bytes, want %d", len(sig), signatureLen)
				}
				if sig[0] != 1 || sig[1] != 1 {
					t.Fatalf("the header is %d, %d, want version 1 and algorithm 1", sig[0], sig[1])
				}
				copied := bytes.Clone(sig)
				if err := Verify(pub, purpose, message, sig); err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if !bytes.Equal(message, before) || !bytes.Equal(sig, copied) {
					t.Fatal("signing or checking changed its input")
				}
			})
		}
	}
}

// Every call uses fresh randomness (the hedged variant of FIPS 204), so no two
// signatures are alike, and every one checks out.
func TestSignaturesAreHedged(t *testing.T) {
	key := newTestSigningKey(t)
	seen := map[string]bool{}
	for range 20 {
		sig := mustSign(t, key, PurposeAudit, signedRecord)
		if seen[string(sig)] {
			t.Fatal("two signatures of the same message are identical: signing is not hedged")
		}
		seen[string(sig)] = true
		if err := Verify(key.VerifyingKey(), PurposeAudit, signedRecord, sig); err != nil {
			t.Fatal(err)
		}
	}
}

// The signature inside the envelope is a plain FIPS 204 signature made with the
// context string of the spec. Checking it with the standard library directly, and
// with the wrong strings, ties the table in the code to the spec.
func TestSignatureInsideTheEnvelopeIsAPlainMLDSASignature(t *testing.T) {
	key := newTestSigningKey(t)
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key.VerifyingKey().Bytes()[headerLen:])
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range allPurposes {
		raw := mustSign(t, key, purpose, signedRecord)[headerLen:]
		for other, context := range purposeContexts {
			err := mldsa.Verify(pub, signedRecord, raw, &mldsa.Options{Context: context})
			if (other == purpose) != (err == nil) {
				t.Fatalf("a signature for %s: checked with the context of %s gave %v", purpose, other, err)
			}
		}
		if mldsa.Verify(pub, signedRecord, raw, nil) == nil {
			t.Fatalf("a signature for %s also checks out with no context at all", purpose)
		}
	}
}

func TestPurposeContextsAreTheSpecsStrings(t *testing.T) {
	wellFormed := regexp.MustCompile(`^q-coffer/v1/[a-z]+$`)
	if len(allPurposes) != len(purposeContexts) {
		t.Fatal("the test's own lists disagree")
	}
	seen := map[string]Purpose{}
	for _, p := range allPurposes {
		got, ok := p.context()
		if !ok || got != purposeContexts[p] {
			t.Fatalf("the context of %s is %q (%v), want %q", p, got, ok, purposeContexts[p])
		}
		if want := strings.TrimPrefix(got, "q-coffer/v1/"); p.String() != want {
			t.Fatalf("the name of %q is %q", got, p.String())
		}
		if other, dup := seen[got]; dup {
			t.Fatalf("%s and %s have the same context %q", p, other, got)
		}
		seen[got] = p
		if !wellFormed.MatchString(got) || len(got) > 255 {
			t.Fatalf("the context %q is not of the form q-coffer/v1/name, or is too long", got)
		}
	}
	// No context is the start of another one. ML-DSA writes the length of the
	// context before it, so a prefix would not confuse it, but anything that ever
	// joins contexts with other text would be safe from a collision.
	for a := range seen {
		for b := range seen {
			if a != b && strings.HasPrefix(b, a) {
				t.Fatalf("the context %q is the start of %q", a, b)
			}
		}
	}
}

// There is no purpose but the listed ones: every other value of the type is
// refused, by both functions, whatever else is right.
func TestOnlyTheListedPurposesExist(t *testing.T) {
	key := newTestSigningKey(t)
	sig := mustSign(t, key, PurposeGrant, signedRecord)

	known := 0
	eachPurposeValue(func(p Purpose) {
		if _, ok := p.context(); ok {
			known++
			if !slices.Contains(allPurposes, p) {
				t.Errorf("purpose value %d is not in the spec's list but has a context", p)
			}
			return
		}
		if p.String() != "unknown purpose" {
			t.Errorf("value %d is named %q", p, p.String())
		}
		if got, err := Sign(key, p, signedRecord); err != ErrBadPurpose || got != nil { //nolint:errorlint // sentinel returned as is
			t.Errorf("Sign with purpose %d: got %v", p, err)
		}
		if err := Verify(key.VerifyingKey(), p, signedRecord, sig); err != ErrBadPurpose { //nolint:errorlint // sentinel returned as is
			t.Errorf("Verify with purpose %d: got %v", p, err)
		}
	})
	if known != len(allPurposes) {
		t.Fatalf("the code knows %d purposes, the spec lists %d", known, len(allPurposes))
	}
	if _, ok := Purpose(0).context(); ok {
		t.Fatal("the zero Purpose must not be a purpose")
	}
}

func TestSignRefusals(t *testing.T) {
	good := newTestSigningKey(t)
	destroyed := newTestSigningKey(t)
	destroyed.Destroy()

	for name, c := range map[string]struct {
		key     *SigningKey
		purpose Purpose
		message []byte
		want    error
	}{
		"a nil key":             {nil, PurposeGrant, signedRecord, ErrNoKey},
		"a zero key":            {new(SigningKey), PurposeGrant, signedRecord, ErrNoKey},
		"a destroyed key":       {destroyed, PurposeGrant, signedRecord, ErrNoKey},
		"no purpose":            {good, 0, signedRecord, ErrBadPurpose},
		"a purpose that is not": {good, Purpose(200), signedRecord, ErrBadPurpose},
		"a nil message":         {good, PurposeGrant, nil, ErrEmptyMessage},
		"an empty message":      {good, PurposeGrant, []byte{}, ErrEmptyMessage},
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := Sign(c.key, c.purpose, c.message)
			wantError(t, "Sign", err, c.want)
			if sig != nil {
				t.Fatal("a signature was returned although signing was refused")
			}
		})
	}
}

func TestVerifyRefusals(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	sig := mustSign(t, key, PurposeGrant, signedRecord)

	for name, c := range map[string]struct {
		key       VerifyingKey
		purpose   Purpose
		message   []byte
		signature []byte
		want      error
	}{
		"control":                      {pub, PurposeGrant, signedRecord, sig, nil},
		"a zero key":                   {VerifyingKey{}, PurposeGrant, signedRecord, sig, ErrNoKey},
		"no purpose":                   {pub, 0, signedRecord, sig, ErrBadPurpose},
		"a nil message":                {pub, PurposeGrant, nil, sig, ErrEmptyMessage},
		"an empty message":             {pub, PurposeGrant, []byte{}, sig, ErrEmptyMessage},
		"a nil signature":              {pub, PurposeGrant, signedRecord, nil, ErrMalformedSignature},
		"an empty signature":           {pub, PurposeGrant, signedRecord, []byte{}, ErrMalformedSignature},
		"one byte":                     {pub, PurposeGrant, signedRecord, sig[:1], ErrMalformedSignature},
		"the header only":              {pub, PurposeGrant, signedRecord, sig[:2], ErrMalformedSignature},
		"the message as the signature": {pub, PurposeGrant, signedRecord, signedRecord, ErrUnsupportedFormat},
		"the key as the signature":     {pub, PurposeGrant, signedRecord, pub.Bytes(), ErrMalformedSignature},
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, "Verify", Verify(c.key, c.purpose, c.message, c.signature), c.want)
		})
	}
}

// A VerifyingKey can only be made by the parsers, so one with the wrong size or
// the wrong header cannot exist outside this package. Verify refuses it anyway,
// because a key must never be used unchecked, and it must not panic on one.
func TestVerifyRefusesAKeyThatDidNotComeFromTheParsers(t *testing.T) {
	key := newTestSigningKey(t)
	sig := mustSign(t, key, PurposeGrant, signedRecord)
	good := key.VerifyingKey().Bytes()

	// The control: the same bytes, whole and with their header, are the key.
	if err := Verify(VerifyingKey{enc: string(good)}, PurposeGrant, signedRecord, sig); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, enc := range map[string][]byte{
		"one byte":           {1},
		"the header only":    {1, 1},
		"one byte short":     good[:len(good)-1],
		"one byte long":      append(bytes.Clone(good), 0),
		"the raw public key": good[headerLen:],
		// With the right size, only the header says it is not a key of this format.
		"version 0":   append([]byte{0}, good[1:]...),
		"version 2":   append([]byte{2}, good[1:]...),
		"algorithm 0": append([]byte{1, 0}, good[2:]...),
		"algorithm 2": append([]byte{1, 2}, good[2:]...),
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, "Verify", Verify(VerifyingKey{enc: string(enc)}, PurposeGrant, signedRecord, sig), ErrMalformedVerifyingKey)
		})
	}
}

func TestSigningKeyExportAndParse(t *testing.T) {
	seed := countingSeed()
	key := seedKey(t, seed)

	exported, err := key.Export()
	if err != nil {
		t.Fatal(err)
	}
	if len(exported) != 34 || exported[0] != 1 || exported[1] != 1 || !bytes.Equal(exported[2:], seed) {
		t.Fatalf("an exported key is the header and the seed, got %d bytes starting %v", len(exported), exported[:2])
	}

	// The key that comes back is the same key: the same public half, and what it
	// signs checks out against the first one's.
	again, err := ParseSigningKey(exported)
	if err != nil {
		t.Fatal(err)
	}
	if again.VerifyingKey() != key.VerifyingKey() {
		t.Fatal("a key read back has another public half")
	}
	if err := Verify(key.VerifyingKey(), PurposeItem, signedRecord, mustSign(t, again, PurposeItem, signedRecord)); err != nil {
		t.Fatal(err)
	}

	// Each export is a new slice, so a caller who erases or changes one does not
	// touch the key or another export.
	first, _ := key.Export()
	clear(first)
	second, err := key.Export()
	if err != nil || !bytes.Equal(second, exported) {
		t.Fatal("erasing an export changed what the key exports next")
	}

	// A key does not hold on to the buffer it was read from.
	buffer := bytes.Clone(exported)
	fromBuffer, err := ParseSigningKey(buffer)
	if err != nil {
		t.Fatal(err)
	}
	clear(buffer)
	if back, _ := fromBuffer.Export(); !bytes.Equal(back, exported) {
		t.Fatal("erasing the buffer a key was read from changed the key")
	}
}

func TestParseSigningKeyRefusals(t *testing.T) {
	withHeader := func(version, algorithm byte, n int) []byte {
		b := []byte{version, algorithm}
		for i := range n {
			b = append(b, byte(i+1)) // never all zero
		}
		return b
	}
	key := newTestSigningKey(t)
	identityText := exportString(t, newTestIdentity(t))

	for name, c := range map[string]struct {
		data []byte
		want error
	}{
		"nil":                         {nil, ErrMalformedSigningKey},
		"empty":                       {[]byte{}, ErrMalformedSigningKey},
		"one byte":                    {[]byte{1}, ErrMalformedSigningKey},
		"the header only":             {[]byte{1, 1}, ErrMalformedSigningKey},
		"a seed one byte short":       {withHeader(1, 1, 31), ErrMalformedSigningKey},
		"a seed one byte long":        {withHeader(1, 1, 33), ErrMalformedSigningKey},
		"the all-zero seed":           {append([]byte{1, 1}, make([]byte, 32)...), ErrMalformedSigningKey},
		"version 0":                   {withHeader(0, 1, 32), ErrUnsupportedFormat},
		"version 2":                   {withHeader(2, 1, 32), ErrUnsupportedFormat},
		"algorithm 0":                 {withHeader(1, 0, 32), ErrUnsupportedFormat},
		"algorithm 2":                 {withHeader(1, 2, 32), ErrUnsupportedFormat},
		"a later format of any size":  {withHeader(2, 1, 64), ErrUnsupportedFormat},
		"a verifying key":             {key.VerifyingKey().Bytes(), ErrMalformedSigningKey},
		"a signature":                 {mustSign(t, key, PurposeGrant, signedRecord), ErrMalformedSigningKey},
		"the text of an age identity": {[]byte(identityText), ErrUnsupportedFormat},
		"the text of a verifying key": {[]byte(key.VerifyingKey().String()), ErrUnsupportedFormat},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseSigningKey(c.data)
			wantError(t, "ParseSigningKey", err, c.want)
			if got != nil {
				t.Fatal("a refused key must be nil")
			}
		})
	}

	// The check for the all-zero seed looks at every byte: a seed that is zero
	// except for one byte, wherever it is, is a key.
	for i := range 32 {
		seed := make([]byte, 32)
		seed[i] = 1
		if _, err := ParseSigningKey(append([]byte{1, 1}, seed...)); err != nil {
			t.Fatalf("a seed with only byte %d set was refused: %v", i, err)
		}
	}
}

func TestVerifyingKeyBytesAndText(t *testing.T) {
	key := seedKey(t, countingSeed())
	pub := key.VerifyingKey()

	data := pub.Bytes()
	if len(data) != 1954 || data[0] != 1 || data[1] != 1 {
		t.Fatalf("the binary form has %d bytes starting %v", len(data), data[:2])
	}
	text := pub.String()
	decoded, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || !bytes.Equal(decoded, data) || len(text) != 2606 {
		t.Fatalf("the text is not the unpadded URL-safe base64 of the binary form (%d characters): %v", len(text), err)
	}
	if want := sha512.Sum512([]byte(text)); pub.Fingerprint() != hex.EncodeToString(want[:]) {
		t.Fatal("the fingerprint is not the SHA-512 hash of the text")
	}

	for name, parse := range map[string]func() (VerifyingKey, error){
		"binary": func() (VerifyingKey, error) { return ParseVerifyingKey(data) },
		"text":   func() (VerifyingKey, error) { return ParseVerifyingKeyText(text) },
	} {
		got, err := parse()
		if err != nil || got != pub {
			t.Fatalf("%s form did not read back as the same key: %v", name, err)
		}
	}

	// Bytes is a copy, and reading a key does not keep the slice.
	data[5] ^= 0xff
	if bytes.Equal(pub.Bytes(), data) {
		t.Fatal("changing the slice from Bytes changed the key")
	}
	data[5] ^= 0xff
	read, _ := ParseVerifyingKey(data)
	clear(data)
	if read != pub {
		t.Fatal("erasing the slice a key was read from changed the key")
	}

	// Keys can be compared and used as map keys. Different keys differ.
	other := newTestSigningKey(t).VerifyingKey()
	if other == pub || other.Fingerprint() == pub.Fingerprint() || other.String() == pub.String() {
		t.Fatal("two different keys look the same")
	}
	byKey := map[VerifyingKey]string{pub: "owner", other: "agent"}
	if byKey[read] != "owner" {
		t.Fatal("a key read back is not found in a map by the original")
	}

	var zero VerifyingKey
	if !zero.IsZero() || zero.String() != "" || zero.Fingerprint() != "" || zero.Bytes() != nil || pub.IsZero() {
		t.Fatal("the zero key is not empty, or a real key is")
	}
}

func TestParseVerifyingKeyRefusals(t *testing.T) {
	// A fixed key, so that the bytes the cases start with are the same every run.
	key := seedKey(t, countingSeed())
	pub := key.VerifyingKey()
	good := pub.Bytes()
	withHeader := func(version, algorithm byte, n int) []byte {
		return append([]byte{version, algorithm}, make([]byte, n)...)
	}

	t.Run("binary", func(t *testing.T) {
		for name, c := range map[string]struct {
			data []byte
			want error
		}{
			"nil":                        {nil, ErrMalformedVerifyingKey},
			"empty":                      {[]byte{}, ErrMalformedVerifyingKey},
			"one byte":                   {[]byte{1}, ErrMalformedVerifyingKey},
			"the header only":            {[]byte{1, 1}, ErrMalformedVerifyingKey},
			"one byte short":             {good[:len(good)-1], ErrMalformedVerifyingKey},
			"one byte long":              {append(bytes.Clone(good), 0), ErrMalformedVerifyingKey},
			"the raw key without header": {good[headerLen:], ErrUnsupportedFormat},
			"version 0":                  {withHeader(0, 1, 1952), ErrUnsupportedFormat},
			"version 2":                  {withHeader(2, 1, 1952), ErrUnsupportedFormat},
			"algorithm 0":                {withHeader(1, 0, 1952), ErrUnsupportedFormat},
			"algorithm 2":                {withHeader(1, 2, 1952), ErrUnsupportedFormat},
			"a later format of any size": {withHeader(2, 1, 3000), ErrUnsupportedFormat},
			"an ML-DSA-44 key":           {withHeader(1, 1, mldsa.MLDSA44PublicKeySize), ErrMalformedVerifyingKey},
			"an ML-DSA-87 key":           {withHeader(1, 1, mldsa.MLDSA87PublicKeySize), ErrMalformedVerifyingKey},
			"a signing key":              {mustExport(t, key), ErrMalformedVerifyingKey},
			"a signature":                {mustSign(t, key, PurposeGrant, signedRecord), ErrMalformedVerifyingKey},
		} {
			t.Run(name, func(t *testing.T) {
				got, err := ParseVerifyingKey(c.data)
				wantError(t, "ParseVerifyingKey", err, c.want)
				if !got.IsZero() {
					t.Fatal("a refused key must be the zero value")
				}
			})
		}
	})

	t.Run("text", func(t *testing.T) {
		text := pub.String()
		lastIndex := strings.IndexByte(base64Alphabet, text[len(text)-1])
		if lastIndex%16 != 0 {
			t.Fatalf("the last character %q is not canonical: its spare bits are set", text[len(text)-1])
		}
		// The same bytes with a different last character: the spare bits are not
		// zero. The standard decoder takes it; q-coffer must not, because then one
		// key would have sixteen texts.
		spareBits := text[:len(text)-1] + string(base64Alphabet[lastIndex+1])

		_, identity := classicKeys(t)
		recipient := newTestIdentity(t).Recipient().String()
		for name, c := range map[string]struct {
			text string
			want error
		}{
			"empty":                    {"", ErrMalformedVerifyingKey},
			"one character short":      {text[:len(text)-1], ErrMalformedVerifyingKey},
			"one character long":       {text + "A", ErrMalformedVerifyingKey},
			"a space in front":         {" " + text[1:], ErrMalformedVerifyingKey},
			"a line break at the end":  {text[:len(text)-1] + "\n", ErrMalformedVerifyingKey},
			"a line break and a space": {text + "\n ", ErrMalformedVerifyingKey},
			"a plus sign":              {text[:100] + "+" + text[101:], ErrMalformedVerifyingKey},
			"a slash":                  {text[:100] + "/" + text[101:], ErrMalformedVerifyingKey},
			"padding":                  {text[:len(text)-2] + "==", ErrMalformedVerifyingKey},
			"spare bits that are set":  {spareBits, ErrMalformedVerifyingKey},
			"all A, so a zero header":  {strings.Repeat("A", len(text)), ErrUnsupportedFormat},
			// The size is checked first, so text of any other size is not a key, whatever
			// it decodes to: this is clean base64 with the header of a later format, and
			// it is still just not a key. A recipient is the same, but its decoding
			// depends on the random key, so this one is the fixed case.
			"another size, a later format": {base64.RawURLEncoding.EncodeToString(append([]byte{2, 1}, make([]byte, 1000)...)), ErrMalformedVerifyingKey},
			"a recipient":                  {recipient, ErrMalformedVerifyingKey},
			"a classic private key":        {identity, ErrMalformedVerifyingKey},
			"a signing key":                {base64.RawURLEncoding.EncodeToString(mustExport(t, key)), ErrMalformedVerifyingKey},
		} {
			t.Run(name, func(t *testing.T) {
				got, err := ParseVerifyingKeyText(c.text)
				wantError(t, "ParseVerifyingKeyText", err, c.want)
				if !got.IsZero() {
					t.Fatal("a refused key must be the zero value")
				}
			})
		}
	})
}

// The key parsers read data that comes from outside, so input of the wrong size
// is refused at once, before anything is decoded or copied: an enormous input
// must cost nothing. The count of allocations is exact, so this is not a timing
// test.
func TestKeyParsersRefuseHugeInputWithoutWork(t *testing.T) {
	hugeText := strings.Repeat("A", 4<<20)
	hugeBytes := make([]byte, 4<<20)
	hugeBytes[0], hugeBytes[1] = formatV1, algMLDSA65 // a right header, so only the size is wrong

	for name, parse := range map[string]func() error{
		"verifying key text":  func() error { _, err := ParseVerifyingKeyText(hugeText); return err },
		"verifying key bytes": func() error { _, err := ParseVerifyingKey(hugeBytes); return err },
		"signing key bytes":   func() error { _, err := ParseSigningKey(hugeBytes); return err },
	} {
		if err := parse(); err == nil {
			t.Fatalf("%s: an input of 4 MiB was accepted", name)
		}
		if allocs := testing.AllocsPerRun(5, func() { _ = parse() }); allocs != 0 {
			t.Errorf("%s: refusing an input of 4 MiB took %v allocations, want none", name, allocs)
		}
	}
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func mustExport(tb testing.TB, key *SigningKey) []byte {
	tb.Helper()
	b, err := key.Export()
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// A key in JSON or TOML is written as its text and read back with the strict
// parser, so a config file or an API answer cannot smuggle in a damaged key. The
// zero key is refused rather than written as an empty string.
func TestVerifyingKeyInStructuredText(t *testing.T) {
	type holder struct {
		Owner VerifyingKey            `json:"owner" toml:"owner"`
		Named map[string]VerifyingKey `json:"named" toml:"named"`
	}
	owner := newTestSigningKey(t).VerifyingKey()
	agent := newTestSigningKey(t).VerifyingKey()
	in := holder{Owner: owner, Named: map[string]VerifyingKey{"agent": agent}}

	t.Run("json", func(t *testing.T) {
		out, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), `"owner":"`+owner.String()+`"`) {
			t.Fatal("the key is not written as its text")
		}
		var back holder
		if err := json.Unmarshal(out, &back); err != nil || back.Owner != owner || back.Named["agent"] != agent {
			t.Fatalf("the keys did not come back: %v", err)
		}
		byKey, err := json.Marshal(map[VerifyingKey]int{owner: 1})
		if err != nil || !strings.Contains(string(byKey), owner.String()) {
			t.Fatalf("a key as a map key: %v", err)
		}
	})
	t.Run("toml", func(t *testing.T) {
		out, err := toml.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var back holder
		if err := toml.Unmarshal(out, &back); err != nil || back.Owner != owner || back.Named["agent"] != agent {
			t.Fatalf("the keys did not come back: %v", err)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		if _, err := (VerifyingKey{}).MarshalText(); err != ErrNoKey { //nolint:errorlint // sentinel returned as is
			t.Fatalf("the zero key was written: %v", err)
		}
		if _, err := json.Marshal(holder{}); err == nil {
			t.Fatal("JSON wrote a holder with an empty key")
		}
		for name, doc := range map[string]string{
			"an empty string": `{"owner":""}`,
			"a damaged key":   `{"owner":"` + owner.String()[1:] + `"}`,
			"a number":        `{"owner":5}`,
			"padding":         `{"owner":"` + owner.String() + `="}`,
			"a private key":   `{"owner":"` + base64.RawURLEncoding.EncodeToString(mustExport(t, newTestSigningKey(t))) + `"}`,
		} {
			back := holder{Owner: owner}
			if err := json.Unmarshal([]byte(doc), &back); err == nil {
				t.Fatalf("JSON accepted %s as a key", name)
			}
			if back.Owner != owner {
				t.Fatalf("a refused %s changed the key that was there", name)
			}
		}
	})
}

func TestSigningKeysAreDistinctAndReproducible(t *testing.T) {
	a, b := newTestSigningKey(t), newTestSigningKey(t)
	if a.VerifyingKey() == b.VerifyingKey() {
		t.Fatal("two new keys have the same public half")
	}
	seed := countingSeed()
	first, second := seedKey(t, seed).VerifyingKey(), seedKey(t, seed).VerifyingKey()
	if first != second {
		t.Fatal("the same seed gave two different keys")
	}
	other := bytes.Clone(seed)
	other[31] ^= 1
	if seedKey(t, seed).VerifyingKey() == seedKey(t, other).VerifyingKey() {
		t.Fatal("two seeds that differ in one bit gave the same key")
	}
	// What a key signs does not contain the seed, or the public key's secret half.
	exported := mustExport(t, a)
	sig := mustSign(t, a, PurposeRequest, signedRecord)
	for i := 2; i+8 <= len(exported); i++ {
		if bytes.Contains(sig, exported[i:i+8]) {
			t.Fatal("a signature contains part of the seed")
		}
	}
}

func TestDestroyedSigningKeysCannotSign(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()
	sig := mustSign(t, key, PurposeGrant, signedRecord)

	key.Destroy()
	key.Destroy() // safe to repeat
	(*SigningKey)(nil).Destroy()

	if got, err := Sign(key, PurposeGrant, signedRecord); err != ErrNoKey || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("after Destroy, Sign: got %v", err)
	}
	if got, err := key.Export(); err != ErrNoKey || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("after Destroy, Export: got %v", err)
	}
	// The public half stays: it is not secret, and what the key signed before is
	// still good.
	if key.VerifyingKey() != pub {
		t.Fatal("the public half changed after Destroy")
	}
	if err := Verify(pub, PurposeGrant, signedRecord, sig); err != nil {
		t.Fatalf("a signature made before Destroy no longer checks out: %v", err)
	}
	if !strings.Contains(key.String(), "destroyed") {
		t.Fatalf("a destroyed key calls itself %q", key.String())
	}
	if (*SigningKey)(nil).VerifyingKey() != (VerifyingKey{}) {
		t.Fatal("a nil key has a public half")
	}
}

// Destroying a key while others are signing with it must be safe, and every
// signing gets either a good signature or the answer that the key is gone.
func TestDestroyingASigningKeyWhileItIsInUseIsSafe(t *testing.T) {
	key := newTestSigningKey(t)
	pub := key.VerifyingKey()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 8 {
		wg.Go(func() {
			for range 20 {
				sig, err := Sign(key, PurposeAudit, signedRecord)
				switch {
				case err == nil && Verify(pub, PurposeAudit, signedRecord, sig) == nil:
				case err == ErrNoKey && sig == nil: //nolint:errorlint // sentinel returned as is
				default:
					errs <- fmt.Errorf("got %d bytes and: %w", len(sig), err)
					return
				}
			}
		})
	}
	wg.Go(key.Destroy)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestSignAndVerifyAreSafeForConcurrentUse(t *testing.T) {
	keys := []*SigningKey{newTestSigningKey(t), newTestSigningKey(t), newTestSigningKey(t)}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 8 {
		wg.Go(func() {
			for i := range 6 {
				key := keys[(g+i)%len(keys)]
				purpose := allPurposes[(g+i)%len(allPurposes)]
				message := patterned(100 + g*13 + i)
				sig, err := Sign(key, purpose, message)
				if err != nil {
					errs <- fmt.Errorf("sign: %w", err)
					return
				}
				if err := Verify(key.VerifyingKey(), purpose, message, sig); err != nil {
					errs <- fmt.Errorf("verify: %w", err)
					return
				}
				if err := Verify(keys[(g+i+1)%len(keys)].VerifyingKey(), purpose, message, sig); err != ErrBadSignature { //nolint:errorlint // sentinel returned as is
					errs <- fmt.Errorf("another key accepted the signature: %w", err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// fakeSigner stands in for the private key, to make signing misbehave.
type fakeSigner func(message []byte, opts crypto.SignerOpts) ([]byte, error)

func (f fakeSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return f(message, opts)
}

// Signing checks its own work. Whatever the signing step hands back, a signature
// that does not check out for this key, this purpose and this message is never
// returned: not a short one, not a changed one, not one for something else.
func TestSignCatchesABadSignatureBeforeHandingItOut(t *testing.T) {
	raw, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), countingSeed())
	if err != nil {
		t.Fatal(err)
	}
	pub := raw.PublicKey()
	stranger, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const context = "q-coffer/v1/grant"
	message := signedRecord

	made := func(k *mldsa.PrivateKey, m []byte, c string) []byte {
		sig, err := k.SignDeterministic(m, &mldsa.Options{Context: c})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	genuine := made(raw, message, context)

	// The control: a signer that does its job passes, so the refusals below are
	// about the signatures and nothing else.
	t.Run("control", func(t *testing.T) {
		sig, err := sign(fakeSigner(func([]byte, crypto.SignerOpts) ([]byte, error) { return genuine, nil }), pub, context, message)
		if err != nil || len(sig) != signatureLen {
			t.Fatalf("a genuine signature was refused: %v", err)
		}
		if err := Verify(VerifyingKey{enc: string(append([]byte{1, 1}, pub.Bytes()...))}, PurposeGrant, message, sig); err != nil {
			t.Fatal(err)
		}
	})

	for name, bad := range map[string]func([]byte, crypto.SignerOpts) ([]byte, error){
		"an error":                  func([]byte, crypto.SignerOpts) ([]byte, error) { return nil, errors.New("fault") },
		"an error with a signature": func([]byte, crypto.SignerOpts) ([]byte, error) { return genuine, errors.New("fault") },
		"nothing":                   func([]byte, crypto.SignerOpts) ([]byte, error) { return nil, nil },
		"one byte short":            func([]byte, crypto.SignerOpts) ([]byte, error) { return genuine[:len(genuine)-1], nil },
		"one byte long":             func([]byte, crypto.SignerOpts) ([]byte, error) { return append(bytes.Clone(genuine), 0), nil },
		"all zeros":                 func([]byte, crypto.SignerOpts) ([]byte, error) { return make([]byte, len(genuine)), nil },
		"one bit changed":           func([]byte, crypto.SignerOpts) ([]byte, error) { return flipBit(genuine, 1000, 3), nil },
		"the last bit changed":      func([]byte, crypto.SignerOpts) ([]byte, error) { return flipBit(genuine, len(genuine)-1, 7), nil },
		"a signature of another thing": func([]byte, crypto.SignerOpts) ([]byte, error) {
			return made(raw, []byte("test-other-record"), context), nil
		},
		"a signature for another purpose": func([]byte, crypto.SignerOpts) ([]byte, error) {
			return made(raw, message, "q-coffer/v1/item"), nil
		},
		"a signature for no purpose": func([]byte, crypto.SignerOpts) ([]byte, error) { return made(raw, message, ""), nil },
		"a signature by another key": func([]byte, crypto.SignerOpts) ([]byte, error) { return made(stranger, message, context), nil },
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := sign(fakeSigner(bad), pub, context, message)
			wantError(t, "sign", err, ErrSignFailed)
			if sig != nil {
				t.Fatal("a signature was returned although it did not check out")
			}
		})
	}

	// The signing step is asked for exactly what the caller asked for.
	t.Run("what the signer is asked", func(t *testing.T) {
		var gotMessage []byte
		var gotContext string
		_, err := sign(fakeSigner(func(m []byte, opts crypto.SignerOpts) ([]byte, error) {
			gotMessage = m
			if o, ok := opts.(*mldsa.Options); ok {
				gotContext = o.Context
			}
			return genuine, nil
		}), pub, context, message)
		if err != nil || !bytes.Equal(gotMessage, message) || gotContext != context {
			t.Fatalf("the signer was asked for %q in context %q (%v)", gotMessage, gotContext, err)
		}
	})
}

// The sizes are part of the format. They are fixed by FIPS 204 for ML-DSA-65.
func TestFormatSizes(t *testing.T) {
	for name, c := range map[string]struct{ got, want int }{
		"a signature":             {signatureLen, 3311},
		"a verifying key":         {verifyingKeyLen, 1954},
		"its exported size":       {VerifyingKeySize, 1954},
		"a signing key":           {signingKeyLen, 34},
		"a verifying key's text":  {verifyingKeyTextLen, 2606},
		"the ML-DSA-65 signature": {mldsa.MLDSA65().SignatureSize(), 3309},
		"the ML-DSA-65 key":       {mldsa.MLDSA65().PublicKeySize(), 1952},
		"the seed":                {mldsa.PrivateKeySize, 32},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d bytes, want %d", name, c.got, c.want)
		}
	}
	if formatV1 != 1 || algMLDSA65 != 1 || headerLen != 2 || contextPrefix != "q-coffer/v1/" {
		t.Error("a constant of the format changed")
	}
}

// The spec lists the context strings, and what it lists is what the code uses.
func TestTheSpecListsTheContextsThatTheCodeUses(t *testing.T) {
	spec := string(readFile(t, filepath.Join("..", "..", "docs", "01-crypto-spec.md")))
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile("`(q-coffer/v[0-9]+/[a-z]+)`").FindAllStringSubmatch(spec, -1) {
		listed[m[1]] = true
	}
	for _, context := range purposeContexts {
		if !listed[context] {
			t.Errorf("the code signs with %q, but docs/01-crypto-spec.md does not list it", context)
		}
		delete(listed, context)
	}
	for context := range listed {
		t.Errorf("docs/01-crypto-spec.md lists %q, but the code has no such purpose", context)
	}
}
