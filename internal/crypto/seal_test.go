package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/comasz/q-coffer/internal/settings"
)

// Sizes that sit on both sides of the places where an age file changes shape:
// the empty message (which is one empty chunk), the 16-byte tag, and the 64 KiB
// chunk boundaries, where the last chunk may be full.
var boundarySizes = []int{
	0, 1, 15, 16, 17, 29,
	chunkSize - 1, chunkSize, chunkSize + 1,
	2*chunkSize - 1, 2 * chunkSize, 2*chunkSize + 1,
	3*chunkSize + 12345,
}

func TestSealOpenRoundTrip(t *testing.T) {
	ids := newTestIdentities(t, 3)
	for _, size := range boundarySizes {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			plaintext := patterned(size)
			sealed := mustSeal(t, plaintext, recipientsOf(ids...)...)

			for i, id := range ids {
				got := mustOpen(t, sealed, id)
				if !bytes.Equal(got, plaintext) {
					t.Fatalf("recipient %d got different data back", i)
				}
				if got == nil {
					t.Fatalf("recipient %d got nil for a message that opened", i)
				}
			}
		})
	}
}

func TestSealedSizeHasTheDocumentedShape(t *testing.T) {
	// The server sees how long a message is and how many recipients it has, and
	// docs/01-crypto-spec.md says so; this pins what it can learn.
	ids := newTestIdentities(t, 3)
	size := func(plaintext, recipients int) int {
		return len(mustSeal(t, make([]byte, plaintext), recipientsOf(ids[:recipients]...)...))
	}

	perRecipient := size(0, 2) - size(0, 1)
	if got := size(0, 3) - size(0, 2); got != perRecipient {
		t.Fatalf("each recipient should add the same amount, got %d and %d", perRecipient, got)
	}
	if perRecipient < 1000 || perRecipient > headerPerRecipient {
		t.Fatalf("a recipient adds %d bytes, which the size bound of %d does not cover", perRecipient, headerPerRecipient)
	}
	// One more byte of message is one more byte of file, and a full chunk adds
	// a 16-byte tag, so the file reveals the length of the message exactly.
	if size(chunkSize, 1)-size(1, 1) != chunkSize-1 || size(chunkSize+1, 1)-size(chunkSize, 1) != 1+chunkOverhead {
		t.Fatal("the size of a sealed file no longer follows the length of the message")
	}
	if base := size(0, 1) - perRecipient; base < 0 || base > headerBase {
		t.Fatalf("the fixed part is %d bytes, which the size bound of %d does not cover", base, headerBase)
	}
}

func TestSealIsRandomised(t *testing.T) {
	id := newTestIdentity(t)
	a := mustSeal(t, []byte(fakeSecret), id.Recipient())
	b := mustSeal(t, []byte(fakeSecret), id.Recipient())
	if bytes.Equal(a, b) {
		t.Fatal("sealing the same message twice gave identical files")
	}
	// Nothing at all lines up: not the key wrapped for the recipient, not the
	// nonce, not the message.
	ha, hb := splitSealed(t, a), splitSealed(t, b)
	if bytes.Equal(ha.stanzas[0], hb.stanzas[0]) || bytes.Equal(ha.footer, hb.footer) || bytes.Equal(ha.trailing[:16], hb.trailing[:16]) {
		t.Fatal("two files share a stanza, a MAC or a nonce")
	}
}

func TestSealedDataShowsNeitherTheMessageNorTheRecipients(t *testing.T) {
	ids := newTestIdentities(t, 2)
	plaintext := bytes.Repeat([]byte(fakeSecret+"|"), 4)
	sealed := mustSeal(t, plaintext, recipientsOf(ids...)...)

	// A sealed file must not hold any stretch of the message...
	for i := 0; i+12 <= len(plaintext); i++ {
		if bytes.Contains(sealed, plaintext[i:i+12]) {
			t.Fatalf("the message appears in the sealed data at offset %d", i)
		}
	}
	// ...nor name its recipients: not their text, their fingerprint or any stretch
	// of their public key. That is what keeps the server from learning who can
	// read what.
	for _, id := range ids {
		r := id.Recipient()
		_, publicKey := bech32Decode(t, r.String())
		for _, shown := range [][]byte{[]byte(r.String()), []byte(r.Fingerprint()), publicKey} {
			for i := 0; i+16 <= len(shown); i += 4 {
				if bytes.Contains(sealed, shown[i:i+16]) {
					t.Fatal("the sealed data shows part of a recipient's key")
				}
			}
		}
		if bytes.Contains(sealed, []byte(exportString(t, id)[keyTypePrefixLen:keyTypePrefixLen+24])) {
			t.Fatal("the sealed data shows part of a private key")
		}
	}
}

func TestOnlyRecipientsCanOpen(t *testing.T) {
	for _, n := range []int{1, 2, 5, 12} {
		t.Run(fmt.Sprintf("%d recipients", n), func(t *testing.T) {
			ids := newTestIdentities(t, n+1)
			recipients, outsider := ids[:n], ids[n]
			plaintext := []byte(fakeSecret)
			sealed := mustSeal(t, plaintext, recipientsOf(recipients...)...)

			for i, id := range recipients {
				if got := mustOpen(t, sealed, id); !bytes.Equal(got, plaintext) {
					t.Fatalf("recipient %d got different data back", i)
				}
			}
			got, err := Open(sealed, outsider, testLimits)
			if err != ErrWrongKey { //nolint:errorlint // sentinel returned as is
				t.Fatalf("a key that is not a recipient: got %v, want ErrWrongKey", err)
			}
			if got != nil {
				t.Fatal("a key that is not a recipient got data back")
			}
		})
	}
}

// Taking someone out of the list of recipients and sealing again is what
// revoking is built on. The new file is closed to them; the old one, which they
// may have kept, still opens. The spec says so, and this is the proof that it is
// not an oversight in the code.
func TestRemovingARecipientClosesNewDataButNotOldData(t *testing.T) {
	owner, agent := newTestIdentity(t), newTestIdentity(t)
	before := mustSeal(t, []byte("test-value-not-a-real-secret-v1"), owner.Recipient(), agent.Recipient())
	after := mustSeal(t, []byte("test-value-not-a-real-secret-v2"), owner.Recipient())

	if got := mustOpen(t, before, agent); string(got) != "test-value-not-a-real-secret-v1" {
		t.Fatal("the old file no longer opens for the agent")
	}
	if _, err := Open(after, agent, testLimits); err != ErrWrongKey { //nolint:errorlint // sentinel returned as is
		t.Fatalf("the agent opened the new file: %v", err)
	}
	if got := mustOpen(t, after, owner); string(got) != "test-value-not-a-real-secret-v2" {
		t.Fatal("the owner cannot open the new file")
	}
}

func TestSealWritesOneHybridStanzaPerDistinctRecipient(t *testing.T) {
	ids := newTestIdentities(t, 3)
	a, b, c := ids[0].Recipient(), ids[1].Recipient(), ids[2].Recipient()

	for name, tc := range map[string]struct {
		recipients []Recipient
		want       int
	}{
		"one":                 {[]Recipient{a}, 1},
		"three":               {[]Recipient{a, b, c}, 3},
		"a duplicate":         {[]Recipient{a, a}, 1},
		"duplicates anywhere": {[]Recipient{a, b, a, c, b, a}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			sealed := mustSeal(t, []byte(fakeSecret), tc.recipients...)
			types := stanzaTypes(t, sealed)
			if len(types) != tc.want {
				t.Fatalf("%d recipient stanzas, want %d", len(types), tc.want)
			}
			// Nothing but the hybrid post-quantum recipient type: a classic key
			// is not something Seal can write.
			for _, typ := range types {
				if typ != hybridStanzaType {
					t.Fatalf("a recipient stanza of type %q", typ)
				}
			}
			// The two header bytes, as the spec writes them, then an age file.
			if sealed[0] != 1 || sealed[1] != 1 {
				t.Fatalf("the message starts with %d, %d and not with the header 1, 1", sealed[0], sealed[1])
			}
			if !strings.HasPrefix(string(sealed[2:]), sealIntro) {
				t.Fatal("what follows the header does not start like an age file")
			}
		})
	}

	// The hybrid recipient type is the one the age library writes, so a library
	// that renamed it would be noticed here and not only by every Open failing.
	var out bytes.Buffer
	target, err := age.ParseHybridRecipient(a.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Encrypt(&out, target); err != nil {
		t.Fatal(err)
	}
	if got := stanzaTypes(t, enveloped(out.Bytes())); !slices.Equal(got, []string{hybridStanzaType}) {
		t.Fatalf("the age library writes %v for a hybrid recipient", got)
	}
}

func TestDuplicatesCountOnceTowardsTheLimit(t *testing.T) {
	ids := newTestIdentities(t, 3)
	a, b, c := ids[0].Recipient(), ids[1].Recipient(), ids[2].Recipient()
	lim := Limits{MaxPlaintext: 1024, MaxRecipients: 2}

	if _, err := Seal([]byte(fakeSecret), []Recipient{a, b, a, b, a}, lim); err != nil {
		t.Fatalf("two distinct recipients, named several times, within a limit of two: %v", err)
	}
	if sealed, err := Seal([]byte(fakeSecret), []Recipient{a, b, c}, lim); err != ErrTooManyRecipients || sealed != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("three distinct recipients over a limit of two: got %v", err)
	}
}

// recipientWithX25519Half builds a recipient from a real ML-KEM public key and
// the given 32 bytes in place of the X25519 public key.
func recipientWithX25519Half(tb testing.TB, x25519 []byte) Recipient {
	tb.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		tb.Fatal(err)
	}
	return recipientWithKeyHalves(tb, dk.EncapsulationKey().Bytes(), x25519)
}

// recipientWithKeyHalves builds a recipient from the two halves of a hybrid
// public key. It fails the test if the result is not accepted as well-formed.
func recipientWithKeyHalves(tb testing.TB, mlkemKey, x25519 []byte) Recipient {
	tb.Helper()
	text := bech32Encode("age1pq", append(bytes.Clone(mlkemKey), x25519...))
	r, err := ParseRecipient(text)
	if err != nil {
		tb.Fatalf("a recipient that is well-formed was refused when read: %v", err)
	}
	return r
}

func TestSealFailsClosedOnARecipientItCannotEncryptTo(t *testing.T) {
	// See TestRecipientWithASmallOrderX25519HalfCannotBeEncryptedTo: parsing
	// accepts such a recipient and the age library refuses at encryption time.
	// Seal has to pass that refusal on, and write nothing, not even for the
	// recipients that are fine.
	orderEight := mustHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
	bad := []Recipient{recipientWithX25519Half(t, make([]byte, 32)), recipientWithX25519Half(t, orderEight)}
	good := newTestIdentity(t).Recipient()

	for i, b := range bad {
		for name, recipients := range map[string][]Recipient{
			"alone":  {b},
			"first":  {b, good},
			"last":   {good, b},
			"middle": {good, b, good},
		} {
			t.Run(fmt.Sprintf("point %d %s", i, name), func(t *testing.T) {
				sealed, err := Seal([]byte(fakeSecret), recipients, testLimits)
				if err != ErrUnusableRecipient { //nolint:errorlint // sentinel returned as is
					t.Fatalf("got %v, want ErrUnusableRecipient", err)
				}
				if sealed != nil {
					t.Fatal("something was returned although sealing failed")
				}
			})
		}
	}
}

func TestSealRefusals(t *testing.T) {
	a, b := newTestIdentity(t).Recipient(), newTestIdentity(t).Recipient()
	lim := Limits{MaxPlaintext: 100, MaxRecipients: 2}

	for name, tc := range map[string]struct {
		plaintext  []byte
		recipients []Recipient
		lim        Limits
		want       error
	}{
		"no list":                  {nil, nil, lim, ErrNoRecipients},
		"empty list":               {[]byte(fakeSecret), []Recipient{}, lim, ErrNoRecipients},
		"only the empty recipient": {[]byte(fakeSecret), []Recipient{{}}, lim, ErrNoKey},
		"an empty recipient first": {[]byte(fakeSecret), []Recipient{{}, a}, lim, ErrNoKey},
		"an empty recipient last":  {[]byte(fakeSecret), []Recipient{a, {}}, lim, ErrNoKey},
		"too many recipients":      {[]byte(fakeSecret), []Recipient{a, b, newTestIdentity(t).Recipient()}, lim, ErrTooManyRecipients},
		"one byte too long":        {make([]byte, 101), []Recipient{a}, lim, ErrTooLarge},
		"far too long":             {make([]byte, 1<<20), []Recipient{a}, lim, ErrTooLarge},
		"zero limits":              {[]byte(fakeSecret), []Recipient{a}, Limits{}, ErrBadLimits},
		"no size limit":            {[]byte(fakeSecret), []Recipient{a}, Limits{MaxRecipients: 2}, ErrBadLimits},
		"no recipient limit":       {[]byte(fakeSecret), []Recipient{a}, Limits{MaxPlaintext: 100}, ErrBadLimits},
		"negative size limit":      {[]byte(fakeSecret), []Recipient{a}, Limits{MaxPlaintext: -1, MaxRecipients: 2}, ErrBadLimits},
		"negative recipient limit": {[]byte(fakeSecret), []Recipient{a}, Limits{MaxPlaintext: 100, MaxRecipients: -1}, ErrBadLimits},
		"more than one file holds": {[]byte(fakeSecret), []Recipient{a}, Limits{MaxPlaintext: 100, MaxRecipients: maxFormatRecipients + 1}, ErrBadLimits},
	} {
		t.Run(name, func(t *testing.T) {
			sealed, err := Seal(tc.plaintext, tc.recipients, tc.lim)
			if err != tc.want { //nolint:errorlint // sentinel returned as is
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			requireSealError(t, err)
			if sealed != nil {
				t.Fatal("something was returned although sealing was refused")
			}
		})
	}

	// The limits are exact: the longest message and the most recipients are fine.
	if _, err := Seal(make([]byte, 100), []Recipient{a, b}, lim); err != nil {
		t.Fatalf("a message exactly at the limit: %v", err)
	}
	if _, err := Seal(nil, []Recipient{a}, lim); err != nil {
		t.Fatalf("nothing at all is a message too: %v", err)
	}
}

func TestOpenRefusals(t *testing.T) {
	ids := newTestIdentities(t, 3)
	sealed := mustSeal(t, []byte(fakeSecret), recipientsOf(ids[:2]...)...)
	destroyed := newTestIdentity(t)
	destroyed.Destroy()
	small := Limits{MaxPlaintext: 5, MaxRecipients: 1}

	for name, tc := range map[string]struct {
		sealed []byte
		id     *Identity
		lim    Limits
		want   error
	}{
		"a nil identity":                              {sealed, nil, testLimits, ErrNoKey},
		"an identity that is empty":                   {sealed, new(Identity), testLimits, ErrNoKey},
		"a destroyed identity":                        {sealed, destroyed, testLimits, ErrNoKey},
		"limits that are not set":                     {sealed, ids[0], Limits{}, ErrBadLimits},
		"a key that is not listed":                    {sealed, ids[2], testLimits, ErrWrongKey},
		"nothing at all":                              {nil, ids[0], testLimits, ErrNotSealed},
		"an empty slice":                              {[]byte{}, ids[0], testLimits, ErrNotSealed},
		"the message, not sealed":                     {[]byte(fakeSecret), ids[0], testLimits, ErrUnsupportedFormat},
		"only the first line":                         {enveloped([]byte(sealIntro)), ids[0], testLimits, ErrCorrupt},
		"only the header":                             {[]byte{1, 1}, ids[0], testLimits, ErrNotSealed},
		"one byte":                                    {[]byte{1}, ids[0], testLimits, ErrNotSealed},
		"the header and then the message":             {append([]byte{1, 1}, fakeSecret...), ids[0], testLimits, ErrNotSealed},
		"an age file without the header":              {mustAgeFile(t, sealed), ids[0], testLimits, ErrUnsupportedFormat},
		"a message of limit + 1":                      {sealed, ids[0], small, ErrTooLarge},
		"two recipients, limit one":                   {mustSeal(t, nil, recipientsOf(ids[:2]...)...), ids[0], Limits{MaxPlaintext: 200, MaxRecipients: 1}, ErrTooManyRecipients},
		"three recipients, limit two":                 {mustSeal(t, nil, recipientsOf(ids...)...), ids[0], Limits{MaxPlaintext: 5, MaxRecipients: 2}, ErrTooManyRecipients},
		"over the size bound for one":                 {mustSeal(t, nil, recipientsOf(ids[:2]...)...), ids[0], Limits{MaxPlaintext: 5, MaxRecipients: 1}, ErrTooLarge},
		"armored text":                                {[]byte("-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCg==\n-----END AGE ENCRYPTED FILE-----\n"), ids[0], testLimits, ErrUnsupportedFormat},
		"a private key by mistake":                    {[]byte(exportString(t, ids[0])), ids[0], testLimits, ErrUnsupportedFormat},
		"a public key by mistake":                     {[]byte(ids[0].Recipient().String()), ids[0], testLimits, ErrUnsupportedFormat},
		"a file that is much too big":                 {enveloped(append([]byte(sealIntro), make([]byte, int(small.maxSealedSize()))...)), ids[0], small, ErrTooLarge},
		"a format that is not known and much too big": {append([]byte{2, 1}, make([]byte, int(small.maxSealedSize()))...), ids[0], small, ErrUnsupportedFormat},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Open(tc.sealed, tc.id, tc.lim)
			if err != tc.want { //nolint:errorlint // sentinel returned as is
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			requireSealError(t, err)
			if got != nil {
				t.Fatal("data was returned although opening was refused")
			}
		})
	}
}

// The age library quotes the first bytes of what it is given when that is not an
// age file. If a secret is passed to Open by mistake, in place of sealed data,
// that would put the secret in an error message and from there in a log. Open's
// errors are constants, which requireSealError checks, and the marker is the
// part of each input that would show if one were not.
func TestOpenNeverRepeatsWhatItWasGiven(t *testing.T) {
	id := newTestIdentity(t)
	private := exportString(t, newTestIdentity(t))
	for name, tc := range map[string]struct {
		data   []byte
		marker string
	}{
		"a password":       {[]byte("test-value-not-a-real-secret-hunter2-hunter2"), "hunter2"},
		"a token":          {[]byte("ghp_test-value-not-a-real-secret-0123456789"), "ghp_test"},
		"a line of text":   {[]byte("age-encryption.org/v2\ntest-value-not-a-real-secret\n"), "test-value"},
		"a private key":    {[]byte(private), private[keyTypePrefixLen : keyTypePrefixLen+16]},
		"a header, broken": {append([]byte(sealIntro), "-> test-value-not-a-real-secret\n"...), "test-value"},
	} {
		t.Run(name, func(t *testing.T) {
			// As it is, which the header refuses, and behind a good header, which
			// lets it reach the age library that does the quoting.
			for _, data := range [][]byte{tc.data, enveloped(tc.data)} {
				_, err := Open(data, id, testLimits)
				if err == nil {
					t.Fatal("opened something that is not sealed data")
				}
				requireSealError(t, err)
				if strings.Contains(err.Error(), tc.marker) {
					t.Fatal("the error repeats part of what was given")
				}
			}
		})
	}
}

func TestOpenLimitsAreExact(t *testing.T) {
	id := newTestIdentity(t)
	big := Limits{MaxPlaintext: 1000, MaxRecipients: 4}
	sealed, err := Seal(make([]byte, 100), []Recipient{id.Recipient()}, big)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Open(sealed, id, Limits{MaxPlaintext: 100, MaxRecipients: 1}); err != nil {
		t.Fatalf("a message exactly at the limit: %v", err)
	}
	if got, err := Open(sealed, id, Limits{MaxPlaintext: 99, MaxRecipients: 1}); err != ErrTooLarge || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a message one byte over the limit: got %v", err)
	}
	// The same at a chunk boundary, where the length of a message is worked out
	// from the length of the file in a different way.
	for _, size := range []int{chunkSize - 1, chunkSize, chunkSize + 1} {
		lim := Limits{MaxPlaintext: size, MaxRecipients: 1}
		at, err := Seal(make([]byte, size), []Recipient{id.Recipient()}, lim)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(at, id, lim); err != nil {
			t.Fatalf("%d bytes at a limit of %d: %v", size, size, err)
		}
		lim.MaxPlaintext--
		if _, err := Open(at, id, lim); err != ErrTooLarge { //nolint:errorlint // sentinel returned as is
			t.Fatalf("%d bytes at a limit of %d: got %v", size, size-1, err)
		}
	}
}

// The size above which Open will not look at a file is worked out from the
// limits, so it must never be below the size of the largest legitimate file.
func TestLargestLegitimateFileIsWithinTheSizeBound(t *testing.T) {
	for _, lim := range []Limits{
		{MaxPlaintext: 1, MaxRecipients: 1},
		{MaxPlaintext: chunkSize, MaxRecipients: 1},
		{MaxPlaintext: chunkSize + 1, MaxRecipients: 3},
		{MaxPlaintext: 3 * chunkSize, MaxRecipients: 32},
	} {
		t.Run(fmt.Sprintf("%d bytes and %d recipients", lim.MaxPlaintext, lim.MaxRecipients), func(t *testing.T) {
			ids := newTestIdentities(t, lim.MaxRecipients)
			plaintext := patterned(lim.MaxPlaintext)
			sealed, err := Seal(plaintext, recipientsOf(ids...), lim)
			if err != nil {
				t.Fatal(err)
			}
			if int64(len(sealed)) > lim.maxSealedSize() {
				t.Fatalf("the file is %d bytes, over the bound of %d", len(sealed), lim.maxSealedSize())
			}
			got, err := Open(sealed, ids[len(ids)-1], lim)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("the largest legitimate file did not open: %v", err)
			}
		})
	}
}

// A limit that is far larger than any message can be is still a limit: the bound
// on the size of a file stops at the largest size there is, instead of
// overflowing into a negative number that would refuse everything.
func TestAnAbsurdlyLargeLimitStillWorks(t *testing.T) {
	id := newTestIdentity(t)
	for _, most := range []int{math.MaxInt, math.MaxInt - 1, math.MaxInt - headerBase, math.MaxInt / chunkSize} {
		lim := Limits{MaxPlaintext: most, MaxRecipients: 2}
		if got := lim.maxSealedSize(); got < int64(min(most, math.MaxInt64)) {
			t.Fatalf("a limit of %d gives a bound of %d, below the limit itself", most, got)
		}
		sealed, err := Seal([]byte(fakeSecret), []Recipient{id.Recipient()}, lim)
		if err != nil {
			t.Fatalf("a limit of %d: %v", most, err)
		}
		if got, err := Open(sealed, id, lim); err != nil || string(got) != fakeSecret {
			t.Fatalf("a limit of %d: Open: %v", most, err)
		}
	}
	// And a bound for ordinary limits is not saturated by mistake.
	if got := (Limits{MaxPlaintext: 1000, MaxRecipients: 1}).maxSealedSize(); got == math.MaxInt64 || got < 1000 {
		t.Fatalf("a bound of %d for a small limit", got)
	}
}

// One age file can hold 1024 recipients and no more, and Limits refuses larger
// values because a file sealed for more could never be read. This asks the
// library, so that a change in its limits is noticed. Only headers are read, so
// it costs nothing: the age library checks the number of stanzas and the size of
// the header before it looks at any key.
func TestTheAgeLibraryHoldsAtMostTheRecipientsLimitsAllow(t *testing.T) {
	id := newTestIdentity(t)
	one := splitSealed(t, mustSeal(t, nil, id.Recipient()))

	headerWith := func(stanzas int) []byte {
		h := one
		h.envelope = nil // the age library reads the file inside, not the message
		h.stanzas = slices.Repeat(one.stanzas, stanzas)
		h.trailing = nil
		return h.join()
	}
	for _, n := range []int{1, maxFormatRecipients, maxFormatRecipients + 1} {
		_, err := age.ExtractHeader(bytes.NewReader(headerWith(n)))
		if (err == nil) != (n <= maxFormatRecipients) {
			t.Fatalf("the age library reading a header with %d recipients: %v", n, err)
		}
	}

	// The largest header must also stay under the library's limit on its size,
	// which is 2 MiB. At the most recipients it is well under.
	if got := len(headerWith(maxFormatRecipients)); got > 2<<20 {
		t.Fatalf("a header for %d recipients is %d bytes, over the age limit of 2 MiB", maxFormatRecipients, got)
	}
}

// Seal and Open at the most recipients one file can hold. Most of the recipients
// are made up from one ML-KEM key and different, genuine X25519 keys, because
// they only need to be valid and different; the first is real.
func TestSealForTheMostRecipientsOneFileCanHold(t *testing.T) {
	if testing.Short() {
		t.Skip("sealing for 1024 recipients takes a few seconds")
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	synthetic := func() Recipient {
		x, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return recipientWithKeyHalves(t, dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes())
	}
	first := newTestIdentity(t)
	recipients := []Recipient{first.Recipient()}
	for len(recipients) < maxFormatRecipients {
		recipients = append(recipients, synthetic())
	}

	lim := Limits{MaxPlaintext: 64, MaxRecipients: maxFormatRecipients}
	sealed, err := Seal([]byte(fakeSecret), recipients, lim)
	if err != nil {
		t.Fatalf("sealing for the most recipients one file can hold: %v", err)
	}
	if got := len(stanzaTypes(t, sealed)); got != maxFormatRecipients {
		t.Fatalf("%d recipient stanzas, want %d", got, maxFormatRecipients)
	}
	if int64(len(sealed)) > lim.maxSealedSize() {
		t.Fatalf("the file is %d bytes, over the bound of %d", len(sealed), lim.maxSealedSize())
	}
	got, err := Open(sealed, first, lim)
	if err != nil || string(got) != fakeSecret {
		t.Fatalf("a recipient of %d could not open: %v", maxFormatRecipients, err)
	}

	// One more is too many, whether Seal or the library counts.
	if _, err := Seal([]byte(fakeSecret), append(recipients, synthetic()), lim); err != ErrTooManyRecipients { //nolint:errorlint // sentinel returned as is
		t.Fatalf("one recipient more than a file can hold: got %v", err)
	}
}

// The settings are where the limits come from. Their defaults must be accepted by
// Seal and Open, and the settings must refuse exactly the recipient counts that
// Limits refuses, so the two cannot drift apart.
func TestSettingsAndLimitsAgree(t *testing.T) {
	d := settings.Default()
	defaults := []Limits{
		{MaxPlaintext: d.Limits.MaxSecretBytes, MaxRecipients: d.Limits.MaxRecipients},
		{MaxPlaintext: d.Limits.MaxMetadataBytes, MaxRecipients: d.Limits.MaxRecipients},
	}
	for _, lim := range defaults {
		if err := lim.validate(); err != nil {
			t.Fatalf("the default settings give limits that are refused: %v", err)
		}
	}

	for _, n := range []int{1, maxFormatRecipients, maxFormatRecipients + 1} {
		_, settingsErr := settings.Parse(fmt.Appendf(nil, "[limits]\nmax_recipients = %d\n", n))
		limitsErr := Limits{MaxPlaintext: 1, MaxRecipients: n}.validate()
		if (settingsErr == nil) != (limitsErr == nil) {
			t.Fatalf("%d recipients: the settings say %v, the limits say %v", n, settingsErr, limitsErr)
		}
	}
}

func TestSealAndOpenLeaveTheirInputsAlone(t *testing.T) {
	ids := newTestIdentities(t, 2)
	recipients := recipientsOf(ids...)
	plaintext := patterned(3*chunkSize + 1)
	original := bytes.Clone(plaintext)
	listed := slices.Clone(recipients)

	sealed := mustSeal(t, plaintext, recipients...)
	if !bytes.Equal(plaintext, original) || !slices.Equal(recipients, listed) {
		t.Fatal("Seal changed what it was given")
	}

	// The sealed file does not depend on the caller's buffer afterwards.
	clear(plaintext)
	if got := mustOpen(t, sealed, ids[0]); !bytes.Equal(got, original) {
		t.Fatal("sealed data depends on the plaintext buffer, which the caller erased")
	}

	// Open does not change what it reads, and its result shares nothing with it,
	// so erasing the result cannot damage the stored data, or the other way round.
	keep := bytes.Clone(sealed)
	first := mustOpen(t, sealed, ids[0])
	if !bytes.Equal(sealed, keep) {
		t.Fatal("Open changed the sealed data")
	}
	clear(first)
	if second := mustOpen(t, sealed, ids[1]); !bytes.Equal(second, original) {
		t.Fatal("erasing one result changed what opens next")
	}
	clear(sealed)
	if bytes.Equal(first, original) {
		t.Fatal("the test did not erase the result")
	}
}

func TestEmptyMessagesAreMessages(t *testing.T) {
	id := newTestIdentity(t)
	for name, plaintext := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			got := mustOpen(t, mustSeal(t, plaintext, id.Recipient()), id)
			if got == nil || len(got) != 0 {
				t.Fatalf("an empty message came back as %#v", got)
			}
		})
	}
}

// countingIdentity counts how often the key it wraps is tried against a header.
type countingIdentity struct {
	age.Identity
	tried int
}

func (c *countingIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	c.tried++
	return c.Identity.Unwrap(stanzas)
}

// A file with a great many recipient stanzas must be refused before any key is
// tried, because each stanza a key is tried against costs an ML-KEM decapsulation
// and an X25519 operation, and the file is not trusted. The stanzas here are
// valid, for somebody else, so the last case, where the key is tried, shows them
// to be well-formed: the key finds nothing among them.
func TestAHeaderOfManyStanzasIsRefusedBeforeAnyKeyIsTried(t *testing.T) {
	owner, reader := newTestIdentity(t), newTestIdentity(t)
	h := splitSealed(t, mustSeal(t, []byte(fakeSecret), owner.Recipient()))
	h.stanzas = slices.Repeat(h.stanzas, 400)
	crowded := h.join()

	for name, tc := range map[string]struct {
		lim   Limits
		want  error
		tried int
	}{
		// The file is about 620 KB. The first two limits differ in how large a
		// file they let Open look at; the third lets it be read.
		"over the number of recipients":  {Limits{MaxPlaintext: 1 << 20, MaxRecipients: 4}, ErrTooManyRecipients, 0},
		"over the size":                  {Limits{MaxPlaintext: 1024, MaxRecipients: 4}, ErrTooLarge, 0},
		"within both, so a key is tried": {Limits{MaxPlaintext: 1024, MaxRecipients: 400}, ErrWrongKey, 1},
	} {
		t.Run(name, func(t *testing.T) {
			key := &countingIdentity{Identity: reader.key.Load()}
			got, err := open(crowded, key, tc.lim, func(n int) []byte { return make([]byte, n) })
			if err != tc.want || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if key.tried != tc.tried {
				t.Fatalf("the key was tried %d times, want %d", key.tried, tc.tried)
			}
		})
	}
}

// An identity that was stored and read back, which is what the keychain and the
// recovery kit do, opens what was sealed to its recipient, whichever way it was
// written, and the recipient read back from its text is the same recipient.
func TestAReloadedIdentityOpensWhatWasSealedToItsRecipient(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())

	bare, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	file, err := id.ExportFile(time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string][]byte{"the bare key": bare, "an identity file": file} {
		t.Run(name, func(t *testing.T) {
			reloaded, err := ParseIdentity(stored)
			if err != nil {
				t.Fatal(err)
			}
			if got := mustOpen(t, sealed, reloaded); string(got) != fakeSecret {
				t.Fatal("a reloaded identity opened to different data")
			}
			if reloaded.Recipient() != id.Recipient() {
				t.Fatal("a reloaded identity has a different recipient")
			}
		})
	}

	again, err := ParseRecipient(id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, mustSeal(t, []byte(fakeSecret), again), id); string(got) != fakeSecret {
		t.Fatal("sealing to a recipient read back from its text did not reach the identity")
	}
}

// Destroying an identity while others are opening with it must be safe, and every
// open gets either the message or the answer that the identity is gone.
func TestDestroyingAnIdentityWhileItIsInUseIsSafe(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				got, err := Open(sealed, id, testLimits)
				switch {
				case err == nil && string(got) == fakeSecret:
				case err == ErrNoKey && got == nil: //nolint:errorlint // sentinel returned as is
				default:
					errs <- fmt.Errorf("got %q and: %w", got, err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		id.Destroy()
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, err := Open(sealed, id, testLimits); err != ErrNoKey { //nolint:errorlint // sentinel returned as is
		t.Fatalf("after Destroy: got %v", err)
	}
}

func TestSealAndOpenAreSafeForConcurrentUse(t *testing.T) {
	ids := newTestIdentities(t, 3)
	recipients := recipientsOf(ids...)
	plaintext := patterned(chunkSize + 7)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 4 {
				sealed, err := Seal(plaintext, recipients, testLimits)
				if err != nil {
					errs <- fmt.Errorf("seal: %w", err)
					return
				}
				id := ids[(g+i)%len(ids)]
				got, err := Open(sealed, id, testLimits)
				if err != nil || !bytes.Equal(got, plaintext) {
					errs <- fmt.Errorf("open: %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestDestroyedIdentitiesCannotOpen(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())
	if string(mustOpen(t, sealed, id)) != fakeSecret {
		t.Fatal("the identity could not open before it was destroyed")
	}
	id.Destroy()
	if got, err := Open(sealed, id, testLimits); err != ErrNoKey || got != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("after Destroy: got %v", err)
	}
	// The public half stays usable: sealing to a destroyed identity's recipient
	// still works, it just can never be opened by that identity again.
	if _, err := Seal([]byte(fakeSecret), []Recipient{id.Recipient()}, testLimits); err != nil {
		t.Fatalf("sealing to a recipient whose identity was destroyed: %v", err)
	}
}
