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
