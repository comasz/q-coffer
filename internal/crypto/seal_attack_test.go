package crypto

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"testing"

	"filippo.io/age"
)

// Everything here is what a server that stores sealed data, or anyone between
// it and a reader, could do to that data: change it, cut it short, add to it,
// shuffle it, mix two files, or hand over a file that is not what it seems. In
// every case, Open must refuse, say why in one of its own errors, and return
// no data at all, not even the part before the damage.

// encChunk is the size of one encrypted chunk of a message that fills it.
const encChunk = chunkSize + chunkOverhead

// payloadOffset returns where the encrypted message starts in a sealed file,
// after the header and the 16-byte nonce.
func payloadOffset(tb testing.TB, sealed []byte) int {
	tb.Helper()
	h := splitSealed(tb, sealed)
	return len(sealed) - len(h.trailing) + 16
}

// requireRefused fails unless Open refuses sealed with one of the allowed
// errors (any of the package's errors if none are named) and returns nothing.
func requireRefused(tb testing.TB, sealed []byte, id *Identity, allowed ...error) {
	tb.Helper()
	got, err := Open(sealed, id, testLimits)
	if err == nil {
		tb.Fatal("opened data that must be refused")
	}
	requireSealError(tb, err)
	if got != nil {
		tb.Fatal("data was returned although opening failed")
	}
	if len(allowed) > 0 && !slices.Contains(allowed, err) {
		tb.Fatalf("got %q, want one of %q", err, allowed)
	}
}

func flipBit(b []byte, i, bit int) []byte {
	out := bytes.Clone(b)
	out[i] ^= byte(1) << uint(bit) //nolint:gosec // bit is 0 to 7
	return out
}

// A region of a sealed file, and the errors that damage there may give.
type region struct {
	name     string
	from, to int
	sparse   bool // too long to try every bit: try one bit of every third byte
	allowed  []error
}

// sealedRegions describes where the parts of a sealed message are. Damage to the
// two header bytes makes a format or an algorithm that is not known, whichever
// bit it is, because there is only one pair that is; damage to the first line of
// the age file is not an age file any more; damage to a recipient stanza reads as
// the file being for other keys (or, if the type changed, for a key that is not
// accepted), because the file does not say who it is for; and damage to the MAC,
// the nonce or the message is damage.
func sealedRegions(tb testing.TB, sealed []byte) []region {
	tb.Helper()
	h := splitSealed(tb, sealed)
	stanzaErrors := []error{ErrWrongKey, ErrCorrupt, ErrUnsupportedSealed}
	regions := []region{
		{name: "envelope header", from: 0, to: headerLen, allowed: []error{ErrUnsupportedFormat}},
		{name: "first line", from: headerLen, to: headerLen + len(h.intro), allowed: []error{ErrNotSealed}},
	}
	off := headerLen + len(h.intro)
	for i, s := range h.stanzas {
		first := bytes.IndexByte(s, '\n') + 1
		typeEnd := len("-> " + hybridStanzaType + " ")
		regions = append(regions,
			region{name: fmt.Sprintf("stanza %d type", i+1), from: off, to: off + typeEnd, allowed: stanzaErrors},
			region{name: fmt.Sprintf("stanza %d key", i+1), from: off + typeEnd, to: off + first - 1, sparse: true, allowed: stanzaErrors},
			region{name: fmt.Sprintf("stanza %d body", i+1), from: off + first - 1, to: off + len(s), allowed: stanzaErrors},
		)
		off += len(s)
	}
	regions = append(regions,
		region{name: "MAC", from: off, to: off + len(h.footer), allowed: []error{ErrCorrupt}},
		region{name: "nonce", from: off + len(h.footer), to: off + len(h.footer) + 16, allowed: []error{ErrCorrupt}},
		region{name: "message", from: off + len(h.footer) + 16, to: len(sealed), allowed: []error{ErrCorrupt}},
	)
	if off+len(h.footer)+len(h.trailing) != len(sealed) {
		tb.Fatal("the regions do not add up to the file")
	}
	return regions
}

// Changing any single bit of a sealed file, anywhere in it, must be noticed.
// This tries every bit of every part, except that the long key in each stanza,
// which all fails in the same way, is sampled.
func TestEveryChangedBitIsRefused(t *testing.T) {
	ids := newTestIdentities(t, 2)
	sealed := mustSeal(t, []byte(fakeSecret), recipientsOf(ids...)...)

	for _, r := range sealedRegions(t, sealed) {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			tried := 0
			for i := r.from; i < r.to; i++ {
				bits := []int{0, 1, 2, 3, 4, 5, 6, 7}
				if r.sparse {
					if i%3 != 0 {
						continue
					}
					bits = []int{i % 8}
				}
				for _, bit := range bits {
					// The first recipient reads the file. A change in the second
					// recipient's part is not in the way of its key, but the MAC
					// covers the whole header, so it must be noticed all the same.
					requireRefused(t, flipBit(sealed, i, bit), ids[0], r.allowed...)
					tried++
				}
			}
			if tried == 0 {
				t.Fatal("the test tried nothing")
			}
		})
	}
}

// The same for a message of several chunks, where each chunk is checked on its
// own: damage in any chunk, its tag, or anywhere else must be noticed, also in
// the first chunks, which are decrypted before the last one is reached.
func TestChangedBitsInEveryChunkAreRefused(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, patterned(2*chunkSize+4321), id.Recipient())
	start := payloadOffset(t, sealed)

	// The first and last bytes of each chunk and of its tag, and one in the
	// middle where the chunk is long enough to have one.
	var positions []int
	for chunk := range 3 {
		at := start + chunk*encChunk
		end := min(at+encChunk, len(sealed))
		positions = append(positions, at, at+1, (at+end)/2, end-chunkOverhead-1, end-chunkOverhead, end-1)
	}
	positions = append(positions, start-16, start-1) // the nonce
	for _, i := range positions {
		if i < start-16 || i >= len(sealed) {
			t.Fatalf("the test picked a place (%d) outside the message", i)
		}
		for _, bit := range []int{0, 7} {
			requireRefused(t, flipBit(sealed, i, bit), id, ErrCorrupt)
		}
	}
}

// A file that is cut short is refused wherever it is cut, including exactly
// between two chunks, which is the cut that each chunk on its own cannot reveal.
func TestEveryTruncationIsRefused(t *testing.T) {
	id := newTestIdentity(t)

	t.Run("a short message, at every length", func(t *testing.T) {
		sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())
		for n := range len(sealed) {
			requireRefused(t, sealed[:n], id)
		}
	})

	for _, size := range []int{2*chunkSize + 4321, 2 * chunkSize, 3 * chunkSize} {
		t.Run(fmt.Sprintf("%d bytes, around every chunk", size), func(t *testing.T) {
			sealed := mustSeal(t, patterned(size), id.Recipient())
			start := payloadOffset(t, sealed)
			for chunk := 0; start+chunk*encChunk <= len(sealed); chunk++ {
				edge := start + chunk*encChunk
				for _, delta := range []int{-17, -16, -15, -2, -1, 0, 1, 2, 15, 16, 17, 1000} {
					if n := edge + delta; n >= 0 && n < len(sealed) {
						requireRefused(t, sealed[:n], id)
					}
				}
			}
			// The cut that matters most: after a whole number of chunks, with
			// nothing of the next one left.
			for chunk := 0; start+chunk*encChunk < len(sealed); chunk++ {
				requireRefused(t, sealed[:start+chunk*encChunk], id, ErrCorrupt)
			}
		})
	}
}

// Nothing may be added to a sealed file, however it is added.
func TestAppendedDataIsRefused(t *testing.T) {
	id := newTestIdentity(t)
	// The sizes include messages whose last chunk is full, which are the ones
	// where the end of the message is the hardest to tell from a chunk that
	// follows.
	for _, size := range []int{0, 29, chunkSize, chunkSize + 1, 2 * chunkSize} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			sealed := mustSeal(t, patterned(size), id.Recipient())
			start := payloadOffset(t, sealed)
			for name, extra := range map[string][]byte{
				"one zero byte":       {0},
				"one line break":      {'\n'},
				"a tag's worth":       make([]byte, chunkOverhead),
				"a tag and a byte":    make([]byte, chunkOverhead+1),
				"a whole chunk":       bytes.Repeat([]byte{0x5a}, encChunk),
				"the file again":      sealed,
				"the message again":   sealed[start:],
				"the last chunk only": sealed[max(start, len(sealed)-encChunk):],
			} {
				t.Run(name, func(t *testing.T) { requireRefused(t, append(bytes.Clone(sealed), extra...), id) })
			}
		})
	}
}

// Chunks may not be moved, repeated, dropped or replaced by one another, because
// each is bound to its place in the message.
func TestChunksCannotBeRearranged(t *testing.T) {
	id := newTestIdentity(t)
	for _, size := range []int{4 * chunkSize, 3*chunkSize + 99} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			sealed := mustSeal(t, patterned(size), id.Recipient())
			start := payloadOffset(t, sealed)
			head, body := sealed[:start], sealed[start:]
			var chunks [][]byte
			for rest := body; len(rest) > 0; {
				n := min(encChunk, len(rest))
				chunks, rest = append(chunks, rest[:n]), rest[n:]
			}
			if len(chunks) != 4 {
				t.Fatalf("%d chunks, want 4", len(chunks))
			}
			c := chunks
			join := func(order ...[]byte) []byte { return append(bytes.Clone(head), bytes.Join(order, nil)...) }

			for name, mutated := range map[string][]byte{
				"first two swapped":         join(c[1], c[0], c[2], c[3]),
				"middle two swapped":        join(c[0], c[2], c[1], c[3]),
				"last two swapped":          join(c[0], c[1], c[3], c[2]),
				"reversed":                  join(c[3], c[2], c[1], c[0]),
				"a chunk twice":             join(c[0], c[1], c[1], c[2], c[3]),
				"the first chunk twice":     join(c[0], c[0], c[1], c[2], c[3]),
				"the last chunk twice":      join(c[0], c[1], c[2], c[3], c[3]),
				"a chunk dropped":           join(c[0], c[2], c[3]),
				"the first chunk dropped":   join(c[1], c[2], c[3]),
				"the last chunk dropped":    join(c[0], c[1], c[2]),
				"the last put first":        join(c[3], c[0], c[1], c[2]),
				"a middle chunk for last":   join(c[0], c[1], c[2], c[1]),
				"the last for a middle one": join(c[0], c[3], c[2], c[3]),
			} {
				t.Run(name, func(t *testing.T) { requireRefused(t, mutated, id, ErrCorrupt) })
			}
		})
	}
}

// A header from one file and a message from another, even with the same
// recipients and the same length, do not make a file. Each file has its own key,
// and the header's MAC and the message's keys both come from it.
func TestPartsOfDifferentFilesDoNotMix(t *testing.T) {
	id := newTestIdentity(t)
	a := mustSeal(t, patterned(chunkSize+100), id.Recipient())
	b := mustSeal(t, patterned(chunkSize+100), id.Recipient())
	if len(a) != len(b) {
		t.Fatal("the files should have the same length")
	}
	ha, hb := splitSealed(t, a), splitSealed(t, b)
	offset := len(a) - len(ha.trailing) // where the nonce starts, in both

	for name, mixed := range map[string][]byte{
		"a's header, b's nonce and message": append(bytes.Clone(a[:offset]), b[offset:]...),
		"a's header and nonce, b's message": append(bytes.Clone(a[:offset+16]), b[offset+16:]...),
		"b's header, a's nonce and message": append(bytes.Clone(b[:offset]), a[offset:]...),
		"a's header, b's last chunk":        append(bytes.Clone(a[:len(a)-encChunk/2]), b[len(b)-encChunk/2:]...),
		"a's first chunk, b's last":         append(bytes.Clone(a[:offset+16+encChunk]), b[offset+16+encChunk:]...),
		"a's stanza in b":                   join3(hb, ha.stanzas, hb.footer),
		"b's stanza and a's MAC":            join3(hb, hb.stanzas, ha.footer),
	} {
		t.Run(name, func(t *testing.T) { requireRefused(t, mixed, id) })
	}
	// The control: each file on its own is fine, so the refusals above are about
	// the mixing and nothing else.
	mustOpen(t, a, id)
	mustOpen(t, b, id)
}

func join3(h sealedHeader, stanzas [][]byte, footer []byte) []byte {
	h.stanzas, h.footer = stanzas, footer
	return h.join()
}

// The header is covered by a MAC that depends on the file key, so it cannot be
// edited by anyone who does not hold a key for the file, not even by taking out
// or reordering stanzas that are for other recipients.
func TestTheHeaderCannotBeEdited(t *testing.T) {
	ids := newTestIdentities(t, 3)
	sealed := mustSeal(t, []byte(fakeSecret), recipientsOf(ids...)...)
	h := splitSealed(t, sealed)
	if len(h.stanzas) != 3 {
		t.Fatal("expected three stanzas")
	}
	edit := func(f func(h *sealedHeader)) []byte {
		c := h
		c.stanzas = slices.Clone(h.stanzas)
		f(&c)
		return c.join()
	}
	mac := bytes.Clone(h.footer)
	mac[len("--- ")] ^= 1

	for name, mutated := range map[string][]byte{
		"another recipient's stanza removed": edit(func(c *sealedHeader) { c.stanzas = slices.Delete(c.stanzas, 2, 3) }),
		"every other stanza removed":         edit(func(c *sealedHeader) { c.stanzas = c.stanzas[:1] }),
		"stanzas reordered":                  edit(func(c *sealedHeader) { c.stanzas[0], c.stanzas[1] = c.stanzas[1], c.stanzas[0] }),
		"a stanza repeated":                  edit(func(c *sealedHeader) { c.stanzas = append(c.stanzas, c.stanzas[2]) }),
		"the stanza repeated first":          edit(func(c *sealedHeader) { c.stanzas = append([][]byte{c.stanzas[0]}, c.stanzas...) }),
		"the MAC changed":                    edit(func(c *sealedHeader) { c.footer = mac }),
		"no MAC":                             edit(func(c *sealedHeader) { c.footer = []byte("---\n") }),
		"the first line changed":             edit(func(c *sealedHeader) { c.intro = []byte("age-encryption.org/v2\n") }),
		"a comment added":                    edit(func(c *sealedHeader) { c.intro = append(c.intro, "# test\n"...) }),
	} {
		t.Run(name, func(t *testing.T) {
			// Whichever recipient reads it, in whichever position.
			for _, id := range ids {
				requireRefused(t, mutated, id)
			}
		})
	}
	// The control.
	for _, id := range ids {
		mustOpen(t, sealed, id)
	}
}

// unlabeled hides the label that a hybrid recipient carries, which is the age
// library's own guard against mixing it with classic recipients. A hostile
// recipient, who holds the file key and can write any header, is not stopped by
// that guard, and neither are other tools; this is how a test writes such a file.
type unlabeled struct{ age.Recipient }

// greaseRecipient writes a stanza of a type nobody knows. The age specification
// says a reader must ignore stanzas it does not understand, so that new recipient
// types can be added later.
type greaseRecipient struct{}

func (greaseRecipient) Wrap([]byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: "grease-test", Args: []string{"test"}, Body: []byte("test-not-a-real-body")}}, nil
}

// hybridTarget returns the age library's recipient for r.
func hybridTarget(tb testing.TB, r Recipient) age.Recipient {
	tb.Helper()
	target, err := age.ParseHybridRecipient(r.String())
	if err != nil {
		tb.Fatal(err)
	}
	return target
}

// A file that a classic key, a passphrase or an unknown kind of key can open as
// well as a hybrid key is not quantum-safe: whoever can break that other kind of
// key learns the file key, and with it the message. The age specification says to
// ignore such stanzas and use the one that fits. q-coffer never writes them, so
// it never reads them either.
func TestOpenRefusesFilesThatAreAlsoMeantForOtherKinds(t *testing.T) {
	id := newTestIdentity(t)
	classic, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	passphrase, err := age.NewScryptRecipient("test-passphrase-not-a-real-one")
	if err != nil {
		t.Fatal(err)
	}
	passphrase.SetWorkFactor(10) // fast enough for a test

	hybrid := unlabeled{hybridTarget(t, id.Recipient())}
	for name, others := range map[string][]age.Recipient{
		"a classic X25519 key":     {classic.Recipient()},
		"a passphrase":             {unlabeled{passphrase}},
		"an unknown kind of key":   {greaseRecipient{}},
		"all of them":              {classic.Recipient(), unlabeled{passphrase}, greaseRecipient{}},
		"the same hybrid, as well": {hybrid, greaseRecipient{}},
	} {
		for _, position := range []string{"after", "before"} {
			t.Run(name+", "+position, func(t *testing.T) {
				recipients := append([]age.Recipient{hybrid}, others...)
				if position == "before" {
					recipients = append(slices.Clone(others), hybrid)
				}
				var file bytes.Buffer
				w, err := age.Encrypt(&file, recipients...)
				if err != nil {
					t.Fatalf("the test could not build the file: %v", err)
				}
				if _, err := w.Write([]byte(fakeSecret)); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}

				// The control: the age library opens this file with the hybrid key,
				// as the specification says it should, so what refuses it below is
				// q-coffer's own rule and the file itself is sound.
				r, err := age.Decrypt(bytes.NewReader(file.Bytes()), id.key.Load())
				if err != nil {
					t.Fatalf("the age library cannot open the test file: %v", err)
				}
				if got := mustReadAll(t, r); string(got) != fakeSecret {
					t.Fatal("the age library opened the test file to something else")
				}

				requireRefused(t, enveloped(file.Bytes()), id, ErrUnsupportedSealed)
			})
		}
	}

	t.Run("a classic key only", func(t *testing.T) {
		var file bytes.Buffer
		w, err := age.Encrypt(&file, classic.Recipient())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(fakeSecret)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		requireRefused(t, enveloped(file.Bytes()), id, ErrUnsupportedSealed)
	})
}

func mustReadAll(tb testing.TB, r io.Reader) []byte {
	tb.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// What is inside a sealed message is an ordinary age file, so the age library
// opens what AgeFile takes out of what Seal writes, and Open opens what the
// library writes for hybrid recipients once it has its header, without the age
// tool or the network. interop_seal_test.go does the same with the command line
// tool.
func TestFilesAreOrdinaryAgeFiles(t *testing.T) {
	ids := newTestIdentities(t, 2)
	plaintext := patterned(chunkSize + 17)

	sealed := mustSeal(t, plaintext, recipientsOf(ids...)...)
	inside, err := AgeFile(sealed)
	if err != nil {
		t.Fatalf("AgeFile: %v", err)
	}
	for i, id := range ids {
		r, err := age.Decrypt(bytes.NewReader(inside), id.key.Load())
		if err != nil {
			t.Fatalf("the age library cannot open recipient %d's file: %v", i, err)
		}
		if got := mustReadAll(t, r); !bytes.Equal(got, plaintext) {
			t.Fatalf("the age library opened recipient %d's file to different data", i)
		}
	}

	var file bytes.Buffer
	w, err := age.Encrypt(&file, hybridTarget(t, ids[0].Recipient()), hybridTarget(t, ids[1].Recipient()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		if got := mustOpen(t, enveloped(file.Bytes()), id); !bytes.Equal(got, plaintext) {
			t.Fatalf("Open read recipient %d's age file as different data", i)
		}
	}
}

// Open returns all of a message or none of it. A message of several chunks is
// decrypted chunk by chunk, so if a chunk in the middle is bad, the ones before
// it have been decrypted by then; none of it may be returned, and the buffer
// that it was decrypted into must be wiped. If the end of the message is bad,
// that is found before anything is decrypted at all.
func TestAFailedOpenReleasesNothingAndWipesWhatItDecrypted(t *testing.T) {
	id := newTestIdentity(t)
	plaintext := bytes.Repeat([]byte{0xab}, 3*chunkSize+500)
	sealed := mustSeal(t, plaintext, id.Recipient())
	start := payloadOffset(t, sealed)

	// capture records what Open allocated for the message.
	capture := func(into *[]byte) func(int) []byte {
		return func(n int) []byte {
			*into = make([]byte, n)
			return *into
		}
	}

	t.Run("the control: a good file is returned whole", func(t *testing.T) {
		var buf []byte
		got, err := open(sealed, id.key.Load(), testLimits, capture(&buf))
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("a good file did not open: %v", err)
		}
		if !bytes.Equal(buf, plaintext) {
			t.Fatal("the test cannot see the buffer that was decrypted into")
		}
	})

	for _, chunk := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("damage in chunk %d of 4", chunk), func(t *testing.T) {
			damaged := flipBit(sealed, start+chunk*encChunk+100, 3)
			var buf []byte
			got, err := open(damaged, id.key.Load(), testLimits, capture(&buf))
			if err != ErrCorrupt || got != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("got %v and %d bytes", err, len(got))
			}
			if buf == nil {
				t.Fatal("expected the damage to be found while decrypting, after the buffer was made")
			}
			if !bytes.Equal(buf, make([]byte, len(buf))) {
				t.Fatal("plaintext was left in the buffer after the failure")
			}
		})
	}

	t.Run("damage in the last chunk is found before anything is decrypted", func(t *testing.T) {
		damaged := flipBit(sealed, len(sealed)-1, 0)
		called := false
		got, err := open(damaged, id.key.Load(), testLimits, func(n int) []byte { called = true; return make([]byte, n) })
		if err != ErrCorrupt || got != nil { //nolint:errorlint // sentinel returned as is
			t.Fatalf("got %v", err)
		}
		if called {
			t.Fatal("a buffer for the message was made although the end of the message is bad")
		}
	})
}
