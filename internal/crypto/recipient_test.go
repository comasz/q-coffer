package crypto

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/pelletier/go-toml/v2"
)

// The sizes the parsers rely on must match what the age library produces. If a
// library upgrade changes the format, this fails and the constants are reviewed.
func TestFormatSizesMatchTheLibrary(t *testing.T) {
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if got := hybrid.Recipient().String(); len(got) != recipientLen || !strings.HasPrefix(got, recipientPrefix) {
		t.Errorf("hybrid recipient: length %d, want %d with prefix %s", len(got), recipientLen, recipientPrefix)
	}
	if got := hybrid.String(); len(got) != identityLen || !strings.HasPrefix(got, identityPrefix) {
		t.Errorf("hybrid identity: length %d, want %d with prefix %s", len(got), identityLen, identityPrefix)
	}
	classicRecipient, classicIdentity := classicKeys(t)
	if len(classicRecipient) != classicRecipientLen || !strings.HasPrefix(classicRecipient, "age1") {
		t.Errorf("classic recipient: length %d, want %d", len(classicRecipient), classicRecipientLen)
	}
	if !strings.HasPrefix(classicIdentity, "AGE-SECRET-KEY-1") {
		t.Error("classic identity prefix changed")
	}
}

// The test-only codec is used to build inputs, so it must itself agree with the
// real library on real keys.
func TestTestCodecMatchesAge(t *testing.T) {
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	recipient := hybrid.Recipient().String()
	hrp, payload := bech32Decode(t, recipient)
	if hrp != "age1pq" || len(payload) != 1216 {
		t.Fatalf("recipient decoded to hrp %q and %d bytes", hrp, len(payload))
	}
	if got := bech32Encode(hrp, payload); got != recipient {
		t.Fatal("re-encoding a real recipient does not give the same text")
	}

	secret := hybrid.String()
	hrp, seed := bech32Decode(t, secret)
	if hrp != "age-secret-key-pq-" || len(seed) != 32 {
		t.Fatalf("identity decoded to hrp %q and %d bytes", hrp, len(seed))
	}
	if got := strings.ToUpper(bech32Encode(hrp, seed)); got != secret {
		t.Fatal("re-encoding a real identity does not give the same text")
	}
}

func TestNewIdentityIsHybrid(t *testing.T) {
	id := newTestIdentity(t)

	recipient := id.Recipient()
	if recipient.IsZero() {
		t.Fatal("a new identity has no recipient")
	}
	if text := recipient.String(); len(text) != recipientLen || !strings.HasPrefix(text, "age1pq1") {
		t.Fatalf("recipient is not a hybrid post-quantum recipient (length %d)", len(text))
	}
	secret := exportString(t, id)
	if len(secret) != identityLen || !strings.HasPrefix(secret, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("identity is not a hybrid post-quantum identity (length %d)", len(secret))
	}
}

func TestGeneratedIdentitiesDiffer(t *testing.T) {
	recipients := map[Recipient]bool{} // also proves Recipient works as a map key
	secrets := map[string]bool{}
	for range 8 {
		id := newTestIdentity(t)
		recipients[id.Recipient()] = true
		secrets[exportString(t, id)] = true
	}
	if len(recipients) != 8 || len(secrets) != 8 {
		t.Fatalf("got %d distinct recipients and %d distinct identities out of 8", len(recipients), len(secrets))
	}
}

// A recipient and an identity must be a working key pair: what age encrypts to
// the recipient text, the identity decrypts, including after the identity was
// exported and read back. A different identity must not decrypt it.
func TestRecipientAndIdentityFormAWorkingKeyPair(t *testing.T) {
	const message = "test-value-not-a-real-secret"
	id := newTestIdentity(t)

	// Encrypt to the recipient using only its text form.
	parsed, err := ParseRecipient(id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	target, err := age.ParseHybridRecipient(parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, message); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Bytes(), []byte(message)) {
		t.Fatal("the plaintext appears in the encrypted output")
	}

	open := func(key *age.HybridIdentity) (string, error) {
		r, err := age.Decrypt(bytes.NewReader(sealed.Bytes()), key)
		if err != nil {
			return "", err
		}
		out, err := io.ReadAll(r)
		return string(out), err
	}

	if got, err := open(id.key.Load()); err != nil || got != message {
		t.Fatalf("the identity cannot open what was encrypted to its recipient: %v", err)
	}

	again, err := ParseIdentity([]byte(exportString(t, id)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(again.key.Load()); err != nil || got != message {
		t.Fatalf("an identity read back from its export cannot open the message: %v", err)
	}

	other := newTestIdentity(t)
	if _, err := open(other.key.Load()); err == nil {
		t.Fatal("a different identity opened a message that was not encrypted to it")
	}
}

func TestRecipientRoundTrip(t *testing.T) {
	id := newTestIdentity(t)
	r := id.Recipient()

	got, err := ParseRecipient(r.String())
	if err != nil {
		t.Fatal(err)
	}
	if got != r {
		t.Fatal("a parsed recipient is not equal to the original")
	}

	text, err := r.MarshalText()
	if err != nil || string(text) != r.String() {
		t.Fatalf("MarshalText = %q, %v", text, err)
	}
	var viaText Recipient
	if err := viaText.UnmarshalText(text); err != nil || viaText != r {
		t.Fatalf("UnmarshalText failed: %v", err)
	}
}

func TestRecipientInStructuredFormats(t *testing.T) {
	r := newTestIdentity(t).Recipient()
	classic, _ := classicKeys(t)

	type config struct {
		Owner Recipient `json:"owner" toml:"owner"`
	}

	t.Run("json round trip", func(t *testing.T) {
		data, err := json.Marshal(config{Owner: r})
		if err != nil {
			t.Fatal(err)
		}
		var got config
		if err := json.Unmarshal(data, &got); err != nil || got.Owner != r {
			t.Fatalf("round trip failed: %v", err)
		}
	})
	t.Run("toml round trip", func(t *testing.T) {
		data, err := toml.Marshal(config{Owner: r})
		if err != nil {
			t.Fatal(err)
		}
		var got config
		if err := toml.Unmarshal(data, &got); err != nil || got.Owner != r {
			t.Fatalf("round trip failed: %v", err)
		}
	})
	t.Run("json refuses a classic recipient", func(t *testing.T) {
		var got config
		err := json.Unmarshal([]byte(`{"owner":"`+classic+`"}`), &got)
		if !errors.Is(err, ErrClassicKey) {
			t.Fatalf("want ErrClassicKey, got %v", err)
		}
		if !got.Owner.IsZero() {
			t.Fatal("a refused recipient was stored anyway")
		}
	})
	t.Run("toml refuses a classic recipient", func(t *testing.T) {
		var got config
		err := toml.Unmarshal([]byte(`owner = "`+classic+`"`), &got)
		// The TOML decoder re-wraps the message, so check the text, not the identity.
		if err == nil || !strings.Contains(err.Error(), ErrClassicKey.Error()) {
			t.Fatalf("want the classic-key refusal, got %v", err)
		}
		if strings.Contains(err.Error(), classic) {
			t.Fatal("the error repeats the refused text")
		}
		if !got.Owner.IsZero() {
			t.Fatal("a refused recipient was stored anyway")
		}
	})
	t.Run("json refuses an empty recipient", func(t *testing.T) {
		var got config
		if err := json.Unmarshal([]byte(`{"owner":""}`), &got); !errors.Is(err, ErrMalformedKey) {
			t.Fatalf("want ErrMalformedKey, got %v", err)
		}
	})
	t.Run("the zero recipient is never written out", func(t *testing.T) {
		if _, err := json.Marshal(config{}); !errors.Is(err, ErrNoKey) {
			t.Fatalf("want ErrNoKey, got %v", err)
		}
	})
	t.Run("a failed decode leaves the value unchanged", func(t *testing.T) {
		keep := r
		if err := keep.UnmarshalText([]byte(classic)); err == nil {
			t.Fatal("expected an error")
		}
		if keep != r {
			t.Fatal("UnmarshalText changed the value although it failed")
		}
	})
}

func TestRecipientFingerprint(t *testing.T) {
	a, b := newTestIdentity(t).Recipient(), newTestIdentity(t).Recipient()

	sum := sha512.Sum512([]byte(a.String()))
	want := hex.EncodeToString(sum[:])
	if got := a.Fingerprint(); got != want || len(got) != 128 || got != strings.ToLower(got) {
		t.Fatalf("fingerprint is not the lower-case hex SHA-512 of the recipient text: %q", got)
	}
	first, second := a.Fingerprint(), a.Fingerprint()
	if first != second {
		t.Fatal("the fingerprint is not stable")
	}
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("two different recipients have the same fingerprint")
	}
	var zero Recipient
	if zero.Fingerprint() != "" || zero.String() != "" || !zero.IsZero() {
		t.Fatal("the zero recipient must be empty")
	}
}

func TestParseRecipientRefusals(t *testing.T) {
	valid := newTestIdentity(t).Recipient().String()
	classicRecipient, classicIdentity := classicKeys(t)
	hybridSecret := exportString(t, newTestIdentity(t))
	otherValid := newTestIdentity(t).Recipient().String()

	payload := bytes.Repeat([]byte{0x07}, 1216)
	junkKey := bytes.Repeat([]byte{0xff}, 1216) // not a valid ML-KEM public key
	flip := func(s string, at int) string {
		c := byte('q')
		if s[at] == 'q' {
			c = 'p'
		}
		return s[:at] + string(c) + s[at+1:]
	}

	tests := []struct {
		name string
		in   string
		want error
	}{
		// Classic and other age key types.
		{"classic X25519 recipient", classicRecipient, ErrClassicKey},
		{"classic X25519 recipient with a trailing newline", classicRecipient + "\n", ErrClassicKey},
		{"classic X25519 recipient with spaces around it", "  " + classicRecipient + " ", ErrClassicKey},
		{"classic X25519 private key", classicIdentity, ErrPrivateKeyGiven},
		{"hybrid private key", hybridSecret, ErrPrivateKeyGiven},
		{"plugin private key", "AGE-PLUGIN-YUBIKEY-1QQQQQQQ", ErrPrivateKeyGiven},
		{"plugin recipient with a valid checksum", bech32Encode("age1yubikey", payload[:32]), ErrUnsupportedKey},
		{"tag recipient with a valid checksum", bech32Encode("age1tag", payload[:33]), ErrUnsupportedKey},
		{"hybrid tag recipient with a valid checksum", bech32Encode("age1tagpq", payload), ErrUnsupportedKey},
		{"hybrid-sized recipient of another type", bech32Encode("age1xx", payload), ErrUnsupportedKey},
		{"SSH ed25519 key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexampleexampleexampleexampleexample comment", ErrUnsupportedKey},
		{"SSH RSA key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABexample", ErrUnsupportedKey},

		// Wrong shape.
		{"empty", "", ErrMalformedKey},
		{"spaces", "   ", ErrMalformedKey},
		{"a word", "hunter2", ErrMalformedKey},
		{"prefix only", "age1pq1", ErrMalformedKey},
		{"hybrid-looking classic payload", bech32Encode("age1pq", payload[:32]), ErrMalformedKey},

		// Not canonical.
		{"leading space", " " + valid, ErrMalformedKey},
		{"trailing space", valid + " ", ErrMalformedKey},
		{"trailing newline", valid + "\n", ErrMalformedKey},
		{"trailing carriage return and newline", valid + "\r\n", ErrMalformedKey},
		{"upper case", strings.ToUpper(valid), ErrMalformedKey},
		{"mixed case", valid[:100] + strings.ToUpper(valid[100:200]) + valid[200:], ErrMalformedKey},
		{"truncated by one", valid[:len(valid)-1], ErrMalformedKey},
		{"truncated by half", valid[:len(valid)/2], ErrMalformedKey},
		{"padded by one", valid + "q", ErrMalformedKey},
		{"two recipients on two lines", valid + "\n" + otherValid, ErrMalformedKey},
		{"hybrid then classic", valid + "\n" + classicRecipient, ErrMalformedKey},
		{"inner newline", valid[:500] + "\n" + valid[501:], ErrMalformedKey},
		{"inner space", valid[:500] + " " + valid[501:], ErrMalformedKey},
		{"NUL byte", valid[:500] + "\x00" + valid[501:], ErrMalformedKey},
		{"non-ASCII lookalike", valid[:500] + "é" + valid[502:], ErrMalformedKey},

		// Damaged.
		{"one character changed", flip(valid, 800), ErrMalformedKey},
		{"checksum damaged", flip(valid, len(valid)-1), ErrMalformedKey},
		{"type changed", "age1pr1" + valid[len("age1pq1"):], ErrUnsupportedKey},

		// A valid checksum is not enough: the key material must be a real key.
		{"valid checksum, junk key", bech32Encode("age1pq", junkKey), ErrMalformedKey},
		{"valid checksum, key one byte short", bech32Encode("age1pq", junkKey[:1215]), ErrMalformedKey},
		{"valid checksum, key one byte long", bech32Encode("age1pq", append(junkKey, 0)), ErrMalformedKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRecipient(tc.in)
			if err != tc.want { //nolint:errorlint // the parsers return their own values, never wrapped ones
				t.Fatalf("got error %v, want %v", err, tc.want)
			}
			if !got.IsZero() {
				t.Fatal("a refused recipient must be the zero value")
			}
		})
	}
}

// Every refusal is one of the package's constant messages, so none of them can
// repeat what was typed. This also checks the one input where that matters most:
// a private key pasted where a public key belongs.
func TestRefusalsNeverRepeatTheInput(t *testing.T) {
	secret := exportString(t, newTestIdentity(t))
	classicRecipient, classicIdentity := classicKeys(t)

	for _, in := range []string{secret, classicIdentity, classicRecipient, secret + "x", secret[:40], "my-password-is-hunter2"} {
		_, err := ParseRecipient(in)
		if err == nil {
			t.Fatal("expected an error")
		}
		requireKnownError(t, err)
		assertNoWindow(t, "the error text", err.Error(), in, 8)
		if strings.Contains(err.Error(), in) {
			t.Fatal("the error text contains the input")
		}
	}
}

// A single wrong character anywhere in a recipient must be caught, whichever
// part of the text it falls in.
func TestParseRecipientCatchesEverySampledSingleCharacterChange(t *testing.T) {
	valid := newTestIdentity(t).Recipient().String()
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test sampling, not security

	positions := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, len(valid) - 7, len(valid) - 6, len(valid) - 1}
	for range 150 {
		positions = append(positions, rng.IntN(len(valid)))
	}
	for _, at := range positions {
		for _, replacement := range []byte{'q', 'p', 'z', 'Q', '1', ' ', 0} {
			if valid[at] == replacement {
				continue
			}
			bad := valid[:at] + string([]byte{replacement}) + valid[at+1:]
			if r, err := ParseRecipient(bad); err == nil || !r.IsZero() {
				t.Fatalf("changing character %d to %q was not caught", at, replacement)
			}
		}
	}
}

// A very large input must be refused without work proportional to its size.
func TestParseRecipientRefusesHugeInputWithoutAllocating(t *testing.T) {
	huge := "age1pq1" + strings.Repeat("q", 32<<20)
	allocs := testing.AllocsPerRun(5, func() {
		if _, err := ParseRecipient(huge); err != ErrMalformedKey { //nolint:errorlint // sentinel returned as is
			t.Fatalf("got %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("a huge input caused %v allocations, want 0", allocs)
	}
}

func TestZeroRecipientIsSafe(t *testing.T) {
	var r Recipient
	if _, err := r.MarshalText(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("want ErrNoKey, got %v", err)
	}
	var id *Identity
	if !id.Recipient().IsZero() {
		t.Fatal("a nil identity must have the zero recipient")
	}
}
