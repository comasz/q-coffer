package crypto

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// FuzzParseRecipient checks the properties that must hold for any input: no
// panic, a refusal is always one of the constant errors (so it cannot repeat the
// input), and anything accepted is a hybrid recipient in canonical form.
func FuzzParseRecipient(f *testing.F) {
	valid := newTestIdentity(f).Recipient().String()
	classicRecipient, classicIdentity := classicKeys(f)
	secret := exportString(f, newTestIdentity(f))

	for _, seed := range []string{
		valid, valid[:len(valid)-1], valid + "\n", strings.ToUpper(valid), valid[:500] + "\x00" + valid[501:],
		"", "age1pq1", "age1", classicRecipient, classicIdentity, secret,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample", bech32Encode("age1yubikey", make([]byte, 32)),
		bech32Encode("age1pq", bytes.Repeat([]byte{0xff}, 1216)),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRecipient(s)
		if err != nil {
			requireKnownError(t, err)
			if !r.IsZero() {
				t.Fatal("a refused recipient must be the zero value")
			}
			return
		}

		if r.String() != s {
			t.Fatal("accepted text that is not the canonical form")
		}
		if len(s) != recipientLen || !strings.HasPrefix(s, recipientPrefix) {
			t.Fatal("accepted something that is not a hybrid post-quantum recipient")
		}
		again, err := ParseRecipient(r.String())
		if err != nil || again != r {
			t.Fatalf("an accepted recipient does not parse again: %v", err)
		}
		if len(r.Fingerprint()) != 128 {
			t.Fatal("the fingerprint has the wrong length")
		}
	})
}

// FuzzParseIdentity does the same for private keys and identity files. Accepted
// input must hold exactly the canonical text of one hybrid key.
func FuzzParseIdentity(f *testing.F) {
	id := newTestIdentity(f)
	secret := exportString(f, id)
	file, err := id.ExportFile(time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC))
	if err != nil {
		f.Fatal(err)
	}
	classicRecipient, classicIdentity := classicKeys(f)

	for _, seed := range [][]byte{
		[]byte(secret), []byte(secret + "\n"), []byte(secret + "\r\n"), file,
		[]byte(classicIdentity), []byte(classicIdentity + "\n" + secret), []byte(secret + "\n" + secret),
		[]byte(strings.ToLower(secret)), []byte(secret[:len(secret)-1]), []byte(classicRecipient),
		[]byte("# only a comment\n"), []byte("AGE-PLUGIN-YUBIKEY-1QQQQQ"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
		[]byte(id.Recipient().String()), nil, {0}, {'\n'},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseIdentity(data)
		if err != nil {
			requireKnownError(t, err)
			if got != nil {
				t.Fatal("a refused identity must be nil")
			}
			return
		}

		exported, err := got.Export()
		if err != nil {
			t.Fatal(err)
		}
		if len(exported) != identityLen || !bytes.HasPrefix(exported, []byte(identityPrefix)) {
			t.Fatal("accepted something that is not a hybrid post-quantum identity")
		}
		if !bytes.Contains(data, exported) {
			t.Fatal("accepted a key whose canonical text is not in the input")
		}
		if got.Recipient().IsZero() {
			t.Fatal("an accepted identity has no recipient")
		}

		again, err := ParseIdentity(exported)
		if err != nil || again.Recipient() != got.Recipient() {
			t.Fatalf("an exported identity does not parse again: %v", err)
		}
		asFile, err := got.ExportFile(time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if viaFile, err := ParseIdentity(asFile); err != nil || viaFile.Recipient() != got.Recipient() {
			t.Fatalf("an exported identity file does not parse again: %v", err)
		}
	})
}

// FuzzOpen feeds Open any bytes at all. It must never panic, and its answer must
// be one of two things: a refusal that is one of the package's own errors, with
// no data, or the message that was sealed. Nothing that was not sealed for the
// identity can be returned as if it were, so a mutation of a good file that is
// accepted is a failure.
func FuzzOpen(f *testing.F) {
	ids := newTestIdentities(f, 2)
	plaintext := append([]byte(fakeSecret), patterned(3000)...)
	sealed := mustSeal(f, plaintext, recipientsOf(ids...)...)
	multi := mustSeal(f, patterned(2*chunkSize+77), ids[0].Recipient())
	start := payloadOffset(f, multi)

	for _, seed := range [][]byte{
		sealed, multi, nil, {}, []byte(sealIntro), []byte(fakeSecret),
		sealed[:len(sealed)/2], sealed[:len(sealed)-1], append(bytes.Clone(sealed), 0),
		flipBit(sealed, 5, 1), flipBit(sealed, len(sealed)-1, 7), flipBit(sealed, 100, 3), flipBit(sealed, len(sealed)/2, 0),
		multi[:start+encChunk], multi[:start], flipBit(multi, start+encChunk+5, 4),
		bytes.Replace(sealed, []byte(hybridStanzaType), []byte("X25519"), 1),
		[]byte(exportString(f, ids[1])), []byte(strings.Repeat("-> a\n", 50)),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Open(data, ids[0], testLimits)
		if err != nil {
			requireSealError(t, err)
			if got != nil {
				t.Fatal("data was returned although opening was refused")
			}
			return
		}
		if !bytes.Equal(got, plaintext) && !bytes.Equal(got, patterned(2*chunkSize+77)) {
			t.Fatalf("accepted data that opens to something that was never sealed (%d bytes)", len(got))
		}
	})
}

// FuzzSealOpen seals any message to any number of recipients and checks that the
// recipients get it back, that someone else does not, and that the file shows
// nothing of the message.
func FuzzSealOpen(f *testing.F) {
	ids := newTestIdentities(f, 5)
	lim := Limits{MaxPlaintext: 3 * chunkSize, MaxRecipients: 4}

	for _, seed := range []struct {
		plaintext []byte
		n         uint8
	}{
		{nil, 1}, {[]byte(fakeSecret), 2}, {patterned(chunkSize), 3}, {patterned(chunkSize + 1), 4},
		{patterned(3 * chunkSize), 1}, {patterned(3*chunkSize + 1), 1}, {bytes.Repeat([]byte{0}, 100), 2},
	} {
		f.Add(seed.plaintext, seed.n)
	}

	f.Fuzz(func(t *testing.T, plaintext []byte, n uint8) {
		count := int(n)%4 + 1 // one to four recipients; the fifth identity is never one
		sealed, err := Seal(plaintext, recipientsOf(ids[:count]...), lim)
		if len(plaintext) > lim.MaxPlaintext {
			if err != ErrTooLarge || sealed != nil { //nolint:errorlint // sentinel returned as is
				t.Fatalf("a message over the limit: got %v", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		for i, id := range ids[:count] {
			got, err := Open(sealed, id, lim)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("recipient %d did not get the message back: %v", i, err)
			}
		}
		if got, err := Open(sealed, ids[4], lim); err != ErrWrongKey || got != nil { //nolint:errorlint // sentinel returned as is
			t.Fatalf("someone who is not a recipient: got %v", err)
		}
		if len(plaintext) >= 16 && bytes.Contains(sealed, plaintext[:16]) {
			t.Fatal("the sealed data shows the start of the message")
		}
	})
}
