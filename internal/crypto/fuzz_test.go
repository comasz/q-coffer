package crypto

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// FuzzParseRecipient checks the properties that must hold for any input: no
// panic, a refusal is always one of the constant errors (so it cannot repeat the
// input), and anything accepted is a hybrid recipient in canonical form.
func FuzzParseRecipient(f *testing.F) {
	newTestRecipient := newTestIdentity(f).Recipient()
	valid := newTestRecipient.String()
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

		// The decoder behind JSON and TOML is the same parser: the same answer, and
		// a value that a refusal leaves as it was.
		var viaText Recipient
		kept := newTestRecipient
		if errText := viaText.UnmarshalText([]byte(s)); errText != err || viaText != r { //nolint:errorlint // sentinel returned as is
			t.Fatalf("UnmarshalText and ParseRecipient disagree: %v and %v", errText, err)
		}
		if errText := kept.UnmarshalText([]byte(s)); err != nil && (errText != err || kept != newTestRecipient) { //nolint:errorlint // sentinel returned as is
			t.Fatal("a refused UnmarshalText changed the value")
		}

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
// accepted is a failure. The refusal must also agree with a model of the header,
// which is looked at first: fewer than two bytes are not a sealed message, any
// other pair than 1, 1 is a format that is not known, whatever follows, and with
// the pair that is known the answer is never "not known".
func FuzzOpen(f *testing.F) {
	ids := newTestIdentities(f, 2)
	plaintext := append([]byte(fakeSecret), patterned(3000)...)
	sealed := mustSeal(f, plaintext, recipientsOf(ids...)...)
	multi := mustSeal(f, patterned(2*chunkSize+77), ids[0].Recipient())
	start := payloadOffset(f, multi)

	for _, seed := range [][]byte{
		sealed, multi, nil, {}, enveloped([]byte(sealIntro)), []byte(sealIntro), []byte(fakeSecret),
		{1}, {1, 1}, {1, 2}, {2, 1}, {0, 0}, {255, 255}, append([]byte{2, 1}, sealed[2:]...), append([]byte{1, 2}, sealed[2:]...),
		mustAgeFile(f, sealed), append([]byte{1, 1}, sealed...), sealed[2:],
		sealed[:len(sealed)/2], sealed[:len(sealed)-1], append(bytes.Clone(sealed), 0),
		flipBit(sealed, 0, 0), flipBit(sealed, 1, 7), flipBit(sealed, 5, 1), flipBit(sealed, len(sealed)-1, 7), flipBit(sealed, 100, 3), flipBit(sealed, len(sealed)/2, 0),
		multi[:start+encChunk], multi[:start], flipBit(multi, start+encChunk+5, 4),
		bytes.Replace(sealed, []byte(hybridStanzaType), []byte("X25519"), 1),
		[]byte(exportString(f, ids[1])), []byte(strings.Repeat("-> a\n", 50)),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Open(data, ids[0], testLimits)
		known := len(data) >= 2 && data[0] == 1 && data[1] == 1
		switch {
		case len(data) < 2 && err != ErrNotSealed: //nolint:errorlint // sentinel returned as is
			t.Fatalf("%d bytes: got %v, want ErrNotSealed", len(data), err)
		case len(data) >= 2 && !known && err != ErrUnsupportedFormat: //nolint:errorlint // sentinel returned as is
			t.Fatalf("header %d, %d: got %v, want ErrUnsupportedFormat", data[0], data[1], err)
		case known && err == ErrUnsupportedFormat: //nolint:errorlint // sentinel returned as is
			t.Fatal("the header that is known was refused as not known")
		}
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

// FuzzAgeFile feeds AgeFile any bytes at all. It must never panic, and its answer
// must agree with a model that is only the header and the first line: fewer than
// two bytes are not a sealed message, any other pair than 1, 1 is a format that is
// not known, and after the right pair the data must start like an age file. What
// it accepts is exactly what follows the header, in memory of its own, and the
// header put back in front of it gives the input again.
func FuzzAgeFile(f *testing.F) {
	id := newTestIdentity(f)
	sealed := mustSeal(f, []byte(fakeSecret), id.Recipient())

	for _, seed := range [][]byte{
		sealed, sealed[2:], nil, {}, {1}, {1, 1}, {1, 2}, {2, 1}, {255, 255}, enveloped([]byte(sealIntro)),
		enveloped([]byte(sealIntro[:len(sealIntro)-1])), []byte(sealIntro), []byte(fakeSecret),
		append([]byte{1, 1}, sealed...), sealed[:len(sealed)/2], flipBit(sealed, 0, 0), flipBit(sealed, 1, 3), flipBit(sealed, 2, 0),
		bytes.Replace(sealed, []byte(hybridStanzaType), []byte("X25519"), 1),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		got, err := AgeFile(data)
		if !bytes.Equal(data, before) {
			t.Fatal("AgeFile changed what it was given")
		}

		var want error
		switch {
		case len(data) < 2:
			want = ErrNotSealed
		case data[0] != 1 || data[1] != 1:
			want = ErrUnsupportedFormat
		case !strings.HasPrefix(string(data[2:]), sealIntro):
			want = ErrNotSealed
		}
		if err != want { //nolint:errorlint // sentinel returned as is
			t.Fatalf("got %v, the model says %v", err, want)
		}
		// Open looks at more than AgeFile does, so it never accepts what AgeFile
		// refuses.
		if _, openErr := Open(data, id, testLimits); openErr == nil && err != nil {
			t.Fatal("Open opened something that AgeFile refused")
		}
		if err != nil {
			requireSealError(t, err)
			if got != nil {
				t.Fatal("data was returned although AgeFile refused")
			}
			return
		}

		if !bytes.Equal(got, data[2:]) || !bytes.Equal(enveloped(got), data) {
			t.Fatal("what AgeFile returned is not what follows the header")
		}
		clear(got)
		if !bytes.Equal(data, before) {
			t.Fatal("the result of AgeFile shares memory with its input")
		}
	})
}

// FuzzCheckSealed feeds CheckSealed any bytes and any limits. It must never panic
// or change its input, and its answer must agree with a model: invalid limits
// first, then the header, then the size, then the first line of an age file. It
// must also never refuse what AgeFile accepts within the size, and Open must
// never open what it refused.
func FuzzCheckSealed(f *testing.F) {
	id := newTestIdentity(f)
	sealed := mustSeal(f, []byte(fakeSecret), id.Recipient())

	for _, seed := range [][]byte{
		sealed, sealed[2:], nil, {1}, {1, 1}, {1, 2}, {2, 1}, enveloped([]byte(sealIntro)),
		[]byte(fakeSecret), append([]byte{1, 1}, sealed...), sealed[:len(sealed)/2], flipBit(sealed, 1, 3),
	} {
		f.Add(seed, 64*1024, 8)
		f.Add(seed, 1, 1)
		f.Add(seed, 0, 1)
		f.Add(seed, 10, 2000)
	}

	f.Fuzz(func(t *testing.T, data []byte, plaintext, recipients int) {
		lim := Limits{MaxPlaintext: plaintext, MaxRecipients: recipients}
		before := bytes.Clone(data)
		err := CheckSealed(data, lim)
		if !bytes.Equal(data, before) {
			t.Fatal("CheckSealed changed what it was given")
		}

		var want error
		switch {
		case lim.validate() != nil:
			want = ErrBadLimits
		case len(data) < 2:
			want = ErrNotSealed
		case data[0] != 1 || data[1] != 1:
			want = ErrUnsupportedFormat
		case int64(len(data)) > lim.MaxSealedSize():
			want = ErrTooLarge
		case !strings.HasPrefix(string(data[2:]), sealIntro):
			want = ErrNotSealed
		}
		if err != want { //nolint:errorlint // sentinel returned as is
			t.Fatalf("got %v, the model says %v", err, want)
		}
		if err != nil {
			requireSealError(t, err)
			if _, openErr := Open(data, id, lim); openErr == nil {
				t.Fatal("Open opened something that CheckSealed refused")
			}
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

// FuzzVerify feeds Verify any purpose, message and signature. It must never
// panic, and its answer must be one of two things: a refusal that is one of the
// package's own errors, or an acceptance of a signature that was really made for
// exactly this purpose and message. Only a few pairs were ever signed, so
// accepting anything else would be a forgery. The answer must also agree with a
// model that does not use the package's own checks: the header and size, then the
// standard library's verification with the context string of the spec.
func FuzzVerify(f *testing.F) {
	key := newTestSigningKey(f)
	pub := key.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}

	messages := [][]byte{signedRecord, []byte(fakeSecret), patterned(300)}
	signed := map[string]bool{} // the only (purpose, message) pairs with a signature
	pair := func(p Purpose, message []byte) string { return p.String() + "\x00" + string(message) }

	for _, message := range messages {
		for _, purpose := range allPurposes {
			sig := mustSign(f, key, purpose, message)
			signed[pair(purpose, message)] = true
			f.Add(uint8(purpose), message, sig)
			f.Add(uint8(purpose), message, sig[:len(sig)-1])
			f.Add(uint8(purpose), message, sig[headerLen:])
			f.Add(uint8(purpose), message, append(bytes.Clone(sig), 0))
			f.Add(uint8(purpose), message, flipBit(sig, 0, 0))
			f.Add(uint8(purpose), message, flipBit(sig, 1, 0))
			f.Add(uint8(purpose), message, flipBit(sig, 2, 5))
			f.Add(uint8(purpose), message, flipBit(sig, 1500, 3))
			f.Add(uint8(purpose), message, flipBit(sig, len(sig)-1, 7))
			f.Add(uint8(purpose)%6+1, message, sig) // the next purpose, which it was not made for
			f.Add(uint8(purpose), message[:len(message)-1], sig)
		}
	}
	f.Add(uint8(0), signedRecord, mustSign(f, key, PurposeGrant, signedRecord))
	f.Add(uint8(7), signedRecord, mustSign(f, key, PurposeGrant, signedRecord))
	f.Add(uint8(1), []byte(nil), []byte(nil))
	f.Add(uint8(1), signedRecord, []byte{1, 1})

	f.Fuzz(func(t *testing.T, purposeByte uint8, message, signature []byte) {
		purpose := Purpose(purposeByte)
		err := Verify(pub, purpose, message, signature)

		// The model.
		context, known := purposeContexts[purpose]
		wantAccept := known && len(message) > 0 && len(signature) == signatureLen &&
			signature[0] == 1 && signature[1] == 1 &&
			mldsa.Verify(rawPub, message, signature[headerLen:], &mldsa.Options{Context: context}) == nil
		if (err == nil) != wantAccept {
			t.Fatalf("Verify gave %v, but the model says accepted=%v", err, wantAccept)
		}

		if err != nil {
			requireSignError(t, err)
			return
		}
		if !signed[pair(purpose, message)] {
			t.Fatalf("a signature was accepted for %s and a message that was never signed for it: a forgery", purpose)
		}
	})
}

// FuzzParseVerifyingKey checks the properties that must hold for any input: no
// panic, a refusal is always one of the constant errors (so it cannot repeat the
// input), and anything accepted is in canonical form, writes the same bytes and
// the same text back, and can be used without a panic.
func FuzzParseVerifyingKey(f *testing.F) {
	key := newTestSigningKey(f)
	good := key.VerifyingKey().Bytes()
	for _, seed := range [][]byte{
		good, good[:len(good)-1], append(bytes.Clone(good), 0), good[headerLen:], nil, {}, {1}, {1, 1}, {2, 1}, {1, 2},
		flipBit(good, 0, 0), flipBit(good, 1, 1), flipBit(good, 700, 2), mustExport(f, key),
		append([]byte{1, 1}, make([]byte, mldsa.MLDSA44PublicKeySize)...), append([]byte{1, 1}, make([]byte, mldsa.MLDSA87PublicKeySize)...),
		append([]byte{1, 1}, make([]byte, mldsa.MLDSA65PublicKeySize)...),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseVerifyingKey(data)
		if err != nil {
			requireSignError(t, err)
			if !got.IsZero() {
				t.Fatal("a refused key must be the zero value")
			}
			return
		}
		if !bytes.Equal(got.Bytes(), data) || len(data) != verifyingKeyLen || data[0] != 1 || data[1] != 1 {
			t.Fatal("accepted something that is not a key in canonical form")
		}
		viaText, err := ParseVerifyingKeyText(got.String())
		if err != nil || viaText != got {
			t.Fatalf("an accepted key does not read back from its text: %v", err)
		}
		if len(got.Fingerprint()) != 128 || len(got.String()) != verifyingKeyTextLen {
			t.Fatal("the fingerprint or the text has the wrong length")
		}
		// Using any accepted key is safe, and nothing is accepted that was not signed.
		if err := Verify(got, PurposeGrant, signedRecord, make([]byte, signatureLen)); err == nil {
			t.Fatal("an all-zero signature was accepted")
		}
	})
}

// FuzzParseVerifyingKeyText is the same for the text form, which must be exactly
// what String writes.
func FuzzParseVerifyingKeyText(f *testing.F) {
	key := newTestSigningKey(f)
	text := key.VerifyingKey().String()
	recipient := newTestIdentity(f).Recipient().String()
	for _, seed := range []string{
		text, text[:len(text)-1], text + "A", text + "\n", " " + text, strings.ToUpper(text), strings.ToLower(text),
		text[:len(text)-1] + "B", text[:100] + "+" + text[101:], text[:len(text)-2] + "==", "", "A", strings.Repeat("A", len(text)),
		recipient, base64.RawURLEncoding.EncodeToString(mustExport(f, key)), base64.StdEncoding.EncodeToString(key.VerifyingKey().Bytes()),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		got, err := ParseVerifyingKeyText(s)

		// The decoder behind JSON and TOML is the same parser: the same answer, and
		// a value that a refusal leaves as it was.
		var viaText VerifyingKey
		kept := key.VerifyingKey()
		if errText := viaText.UnmarshalText([]byte(s)); errText != err || viaText != got { //nolint:errorlint // sentinel returned as is
			t.Fatalf("UnmarshalText and ParseVerifyingKeyText disagree: %v and %v", errText, err)
		}
		if errText := kept.UnmarshalText([]byte(s)); err != nil && (errText != err || kept != key.VerifyingKey()) { //nolint:errorlint // sentinel returned as is
			t.Fatal("a refused UnmarshalText changed the value")
		}

		if err != nil {
			requireSignError(t, err)
			if !got.IsZero() {
				t.Fatal("a refused key must be the zero value")
			}
			return
		}
		if got.String() != s {
			t.Fatal("accepted text that is not the canonical form")
		}
		again, err := ParseVerifyingKey(got.Bytes())
		if err != nil || again != got {
			t.Fatalf("an accepted key does not read back from its bytes: %v", err)
		}
	})
}

// FuzzParseSigningKey does the same for private keys. Whatever is accepted must
// be exactly the canonical bytes, must sign, and must not be the all-zero seed.
func FuzzParseSigningKey(f *testing.F) {
	key := newTestSigningKey(f)
	good := mustExport(f, key)
	for _, seed := range [][]byte{
		good, good[:len(good)-1], append(bytes.Clone(good), 0), good[headerLen:], nil, {}, {1}, {1, 1}, {2, 1}, {1, 2},
		append([]byte{1, 1}, make([]byte, 32)...), append([]byte{1, 1}, bytes.Repeat([]byte{0xff}, 32)...),
		flipBit(good, 0, 0), flipBit(good, 2, 0), flipBit(good, 33, 7), key.VerifyingKey().Bytes(),
		[]byte(exportString(f, newTestIdentity(f))),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseSigningKey(data)
		if err != nil {
			requireSignError(t, err)
			if got != nil {
				t.Fatal("a refused key must be nil")
			}
			return
		}
		exported, err := got.Export()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(exported, data) || len(data) != signingKeyLen || isAllZero(data[headerLen:]) {
			t.Fatal("accepted something that is not a signing key in canonical form, or the all-zero seed")
		}
		sig, err := Sign(got, PurposeItem, signedRecord)
		if err != nil || Verify(got.VerifyingKey(), PurposeItem, signedRecord, sig) != nil {
			t.Fatalf("an accepted signing key cannot sign: %v", err)
		}
	})
}
