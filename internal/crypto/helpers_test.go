package crypto

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
)

// newTestIdentity returns a freshly generated identity. Keys in tests are
// always generated at test time, never written into the source.
func newTestIdentity(tb testing.TB) *Identity {
	tb.Helper()
	id, err := NewIdentity()
	if err != nil {
		tb.Fatalf("NewIdentity: %v", err)
	}
	return id
}

// classicKeys returns a real, valid classic X25519 recipient and identity in
// their age text forms, to prove that valid classic keys are refused and not
// only garbage.
func classicKeys(tb testing.TB) (recipient, identity string) {
	tb.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		tb.Fatalf("GenerateX25519Identity: %v", err)
	}
	return id.Recipient().String(), id.String()
}

// exportString returns the private key text of id, for tests that look for it
// in output.
func exportString(tb testing.TB, id *Identity) string {
	tb.Helper()
	b, err := id.Export()
	if err != nil {
		tb.Fatalf("Export: %v", err)
	}
	return string(b)
}

// keyTypePrefixLen covers the fixed type prefix of every key text
// ("AGE-SECRET-KEY-PQ-1" is the longest, with 19 characters). Messages are
// allowed to name the prefix, because it is public, so the checks start after it.
const keyTypePrefixLen = 20

// assertNoWindow fails if any run of window characters of the key body of secret,
// the part after its type prefix, appears in text. It never prints the secret.
func assertNoWindow(tb testing.TB, what, text, secret string, window int) {
	tb.Helper()
	for i := min(keyTypePrefixLen, len(secret)); i+window <= len(secret); i++ {
		if strings.Contains(text, secret[i:i+window]) {
			tb.Fatalf("%s contains part of the private key (secret offset %d)", what, i)
		}
	}
}

// knownErrors are all the errors the key parsers can return. They are constant
// messages, so an error that is one of them cannot contain any of the input.
var knownErrors = []error{
	ErrClassicKey, ErrUnsupportedKey, ErrPrivateKeyGiven, ErrMalformedKey,
	ErrNoIdentity, ErrMultipleIdentities, ErrNoKey,
}

// requireKnownError fails unless err is exactly one of knownErrors. It compares
// the values themselves and does not use errors.Is, because a wrapped error
// could carry extra text, and extra text is what must never happen.
func requireKnownError(tb testing.TB, err error) {
	tb.Helper()
	if !slices.Contains(knownErrors, err) {
		tb.Fatalf("error is not one of the package's own error values: %T", err)
	}
}

// A minimal bech32 codec (BIP 173 checksum, no length limit), used only to build
// test inputs that have a valid checksum but the wrong type or key material.
// It is checked against real age keys in TestTestCodecMatchesAge.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32ExpandHRP(hrp string) []byte {
	out := make([]byte, 0, 2*len(hrp)+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32To5Bits(data []byte) []byte {
	var out []byte
	acc, bits := uint32(0), 0
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte((acc>>bits)&31))
		}
	}
	if bits > 0 {
		out = append(out, byte((acc<<(5-bits))&31))
	}
	return out
}

func bech32From5Bits(values []byte) []byte {
	var out []byte
	acc, bits := uint32(0), 0
	for _, v := range values {
		acc = acc<<5 | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte((acc>>bits)&0xff))
		}
	}
	return out
}

// bech32Encode encodes payload with a lower-case human-readable part. Callers
// that need capitals, as in AGE-SECRET-KEY-PQ-1..., upper-case the result.
func bech32Encode(hrp string, payload []byte) string {
	values := bech32To5Bits(payload)
	sum := append(bech32ExpandHRP(hrp), values...)
	sum = append(sum, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(sum) ^ 1
	for i := range 6 {
		values = append(values, byte((mod>>(5*(5-i)))&31))
	}
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range values {
		sb.WriteByte(bech32Charset[v])
	}
	return sb.String()
}

// bech32Decode splits a valid bech32 string into its lower-case human-readable
// part and payload, and fails the test if the string is not valid.
func bech32Decode(tb testing.TB, s string) (hrp string, payload []byte) {
	tb.Helper()
	s = strings.ToLower(s)
	pos := strings.LastIndex(s, "1")
	if pos < 1 {
		tb.Fatal("bech32Decode: no separator")
	}
	values := make([]byte, 0, len(s)-pos-1)
	for _, c := range s[pos+1:] {
		i := strings.IndexRune(bech32Charset, c)
		if i < 0 {
			tb.Fatal("bech32Decode: character outside the alphabet")
		}
		values = append(values, byte(i&31)) // i is an index into a 32-character alphabet
	}
	if len(values) < 6 || bech32Polymod(append(bech32ExpandHRP(s[:pos]), values...)) != 1 {
		tb.Fatal("bech32Decode: bad checksum")
	}
	return s[:pos], bech32From5Bits(values[:len(values)-6])
}

// fakeSecret is the value that tests seal. It is obviously not a real secret.
const fakeSecret = "test-value-not-a-real-secret"

// testLimits is generous enough for every test that is not about limits: a
// message of several 64 KiB chunks and a few dozen recipients.
var testLimits = Limits{MaxPlaintext: 1 << 20, MaxRecipients: 32}

// sealErrors are all the errors Seal and Open can return, and the key errors
// they can pass on. Like knownErrors they are constants, so none can hold any
// of the data.
var sealErrors = append(slices.Clone(knownErrors),
	ErrBadLimits, ErrTooLarge, ErrNoRecipients, ErrTooManyRecipients, ErrUnusableRecipient,
	ErrSealFailed, ErrNotSealed, ErrWrongKey, ErrCorrupt, ErrUnsupportedSealed, ErrUnsupportedFormat,
)

// requireSealError fails unless err is exactly one of sealErrors. As with
// requireKnownError, it compares the values and does not use errors.Is, because
// a wrapped error could carry extra text.
func requireSealError(tb testing.TB, err error) {
	tb.Helper()
	if !slices.Contains(sealErrors, err) {
		tb.Fatalf("error is not one of the package's own error values: %T", err)
	}
}

// newTestIdentities returns n freshly generated identities.
func newTestIdentities(tb testing.TB, n int) []*Identity {
	tb.Helper()
	ids := make([]*Identity, n)
	for i := range ids {
		ids[i] = newTestIdentity(tb)
	}
	return ids
}

// recipientsOf returns the public halves of the identities.
func recipientsOf(ids ...*Identity) []Recipient {
	out := make([]Recipient, len(ids))
	for i, id := range ids {
		out[i] = id.Recipient()
	}
	return out
}

// patterned returns n bytes that differ from place to place, so that data which
// is moved, repeated or left out is noticed.
func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251 + 3) //nolint:gosec // wrapping to a byte is the point
	}
	return b
}

// mustSeal seals and fails the test on any error.
func mustSeal(tb testing.TB, plaintext []byte, recipients ...Recipient) []byte {
	tb.Helper()
	sealed, err := Seal(plaintext, recipients, testLimits)
	if err != nil {
		tb.Fatalf("Seal: %v", err)
	}
	return sealed
}

// mustOpen opens and fails the test on any error.
func mustOpen(tb testing.TB, sealed []byte, id *Identity) []byte {
	tb.Helper()
	plaintext, err := Open(sealed, id, testLimits)
	if err != nil {
		tb.Fatalf("Open: %v", err)
	}
	return plaintext
}

// enveloped puts the header of a sealed message in front of a plain age file, the
// opposite of what AgeFile does. Tests use it for age files that did not come from
// Seal: the age tool's, the test vectors' and the ones built by hand.
func enveloped(file []byte) []byte {
	return append([]byte{formatV1, algAgeHybrid}, file...)
}

// mustAgeFile returns the age file inside a sealed message and fails the test on
// any error.
func mustAgeFile(tb testing.TB, sealed []byte) []byte {
	tb.Helper()
	file, err := AgeFile(sealed)
	if err != nil {
		tb.Fatalf("AgeFile: %v", err)
	}
	return file
}

// sealedHeader splits a sealed message into the parts of its age header. It relies
// on the header being text: the first line, then recipient stanzas that each start
// with "-> ", then a line that starts with "---" and carries the header's MAC.
// What follows is the 16-byte nonce and the encrypted message. In front of all of
// it is the two-byte header of the envelope.
type sealedHeader struct {
	envelope []byte   // the format version and the algorithm
	intro    []byte   // "age-encryption.org/v1\n"
	stanzas  [][]byte // each one whole, from its "-> " to the end of its last line
	footer   []byte   // "--- MAC\n"
	trailing []byte   // the nonce and the encrypted message
}

// The parts are copies, so that appending to one cannot overwrite the next.
func splitSealed(tb testing.TB, original []byte) sealedHeader {
	tb.Helper()
	var h sealedHeader
	if len(original) < headerLen {
		tb.Fatal("splitSealed: no envelope header")
	}
	h.envelope = slices.Clip(bytes.Clone(original[:headerLen]))
	sealed := bytes.Clone(original[headerLen:])
	rest := sealed
	line := func() []byte {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			tb.Fatal("splitSealed: no end of line in the header")
		}
		l := rest[:i+1]
		rest = rest[i+1:]
		return l
	}
	own := func(b []byte) []byte { return slices.Clip(b) } // no room to grow into the next part
	h.intro = own(line())
	for !bytes.HasPrefix(rest, []byte("---")) {
		start := len(sealed) - len(rest)
		if !bytes.HasPrefix(rest, []byte("-> ")) {
			tb.Fatal("splitSealed: expected a recipient stanza")
		}
		line()
		// A stanza body is base64 lines that end with a short one, and base64
		// never starts with "-", so the next "-" line is the next stanza or the
		// footer.
		for !bytes.HasPrefix(rest, []byte("-")) {
			line()
		}
		h.stanzas = append(h.stanzas, own(sealed[start:len(sealed)-len(rest)]))
	}
	h.footer = own(line())
	h.trailing = own(rest)
	return h
}

// join puts a header back together from its parts, in the order given.
func (h sealedHeader) join() []byte {
	var out []byte
	out = append(out, h.envelope...)
	out = append(out, h.intro...)
	for _, s := range h.stanzas {
		out = append(out, s...)
	}
	out = append(out, h.footer...)
	return append(out, h.trailing...)
}

// stanzaTypes returns the type of every recipient stanza in a sealed file.
func stanzaTypes(tb testing.TB, sealed []byte) []string {
	tb.Helper()
	var types []string
	for _, s := range splitSealed(tb, sealed).stanzas {
		fields := strings.Fields(string(s[:bytes.IndexByte(s, '\n')]))
		if len(fields) < 2 {
			tb.Fatal("stanzaTypes: a stanza without a type")
		}
		types = append(types, fields[1])
	}
	return types
}
