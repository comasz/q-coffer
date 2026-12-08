package crypto

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseIdentityAcceptedForms(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)
	recipient := id.Recipient().String()
	otherRecipient := newTestIdentity(t).Recipient().String()
	_, classicIdentity := classicKeys(t)

	forms := map[string]string{
		"bare key":                        secret,
		"bare key and newline":            secret + "\n",
		"bare key and CRLF":               secret + "\r\n",
		"age-keygen layout":               "# created: 2026-01-02T15:04:05Z\n# public key: " + recipient + "\n" + secret + "\n",
		"CRLF file":                       "# created: 2026-01-02T15:04:05Z\r\n# public key: " + recipient + "\r\n" + secret + "\r\n",
		"blank lines and comments":        "\n\n# a comment\n\n" + secret + "\n\n# another comment\n",
		"no final newline":                "# comment\n" + secret,
		"comment that quotes a classic":   "# " + classicIdentity + "\n" + secret + "\n",
		"comment with the wrong key hint": "# public key: " + otherRecipient + "\n" + secret + "\n",
	}
	for name, in := range forms {
		t.Run(name, func(t *testing.T) {
			got, err := ParseIdentity([]byte(in))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			// The public key always comes from the private key, never from a hint.
			if got.Recipient() != id.Recipient() {
				t.Fatal("the recipient does not match the private key")
			}
			if exportString(t, got) != secret {
				t.Fatal("the key changed on the way in")
			}
		})
	}
}

func TestParseIdentityRefusals(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)
	recipient := id.Recipient().String()
	otherSecret := exportString(t, newTestIdentity(t))
	_, classicIdentity := classicKeys(t)

	seed := bytes.Repeat([]byte{0x2a}, 32)
	flipped := []byte(secret)
	if flipped[40] == 'Q' {
		flipped[40] = 'P'
	} else {
		flipped[40] = 'Q'
	}
	upper := func(s string) string { return strings.ToUpper(s) }

	tests := []struct {
		name string
		in   string
		want error
	}{
		// Classic and other kinds of key, alone and next to a valid hybrid key.
		{"classic key", classicIdentity + "\n", ErrClassicKey},
		{"classic key and then a hybrid key", classicIdentity + "\n" + secret + "\n", ErrClassicKey},
		{"hybrid key and then a classic key", secret + "\n" + classicIdentity + "\n", ErrClassicKey},
		{"plugin key", "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQ\n", ErrUnsupportedKey},
		{"SSH private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", ErrUnsupportedKey},

		// Not exactly one key.
		{"two different keys", secret + "\n" + otherSecret + "\n", ErrMultipleIdentities},
		{"the same key twice", secret + "\n" + secret + "\n", ErrMultipleIdentities},
		{"empty", "", ErrNoIdentity},
		{"only line breaks", "\n\n\r\n", ErrNoIdentity},
		{"only comments", "# created: x\n# public key: " + recipient + "\n", ErrNoIdentity},
		{"key commented out", "#" + secret + "\n", ErrNoIdentity},

		// Not canonical.
		{"public key instead", recipient, ErrMalformedKey},
		{"lower case", strings.ToLower(secret), ErrMalformedKey},
		{"leading space", " " + secret, ErrMalformedKey},
		{"trailing space", secret + " ", ErrMalformedKey},
		{"trailing tab", secret + "\t", ErrMalformedKey},
		{"byte order mark", "\xef\xbb\xbf" + secret, ErrMalformedKey},
		{"truncated by one", secret[:len(secret)-1], ErrMalformedKey},
		{"padded by one", secret + "Q", ErrMalformedKey},
		{"two keys on one line", secret + secret, ErrMalformedKey},
		{"NUL byte inside", secret[:30] + "\x00" + secret[31:], ErrMalformedKey},

		// Damaged.
		{"one character changed", string(flipped), ErrMalformedKey},
		{"junk after the prefix", identityPrefix + strings.Repeat("Q", identityLen-len(identityPrefix)), ErrMalformedKey},

		// A valid checksum is not enough: type and size must be right.
		{"valid checksum, wrong type", upper(bech32Encode("age-secret-key-xx-", seed)), ErrMalformedKey},
		{"valid checksum, seed one byte short", upper(bech32Encode("age-secret-key-pq-", seed[:31])), ErrMalformedKey},
		{"valid checksum, seed one byte long", upper(bech32Encode("age-secret-key-pq-", append(bytes.Clone(seed), 0))), ErrMalformedKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseIdentity([]byte(tc.in))
			if err != tc.want { //nolint:errorlint // the parsers return their own values, never wrapped ones
				t.Fatalf("got error %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Fatal("a refused identity must be nil")
			}
		})
	}
}

// Whatever is refused, the error must be one of the package's constant messages,
// so none of the private key text can leak through it.
func TestParseIdentityRefusalsNeverRepeatTheInput(t *testing.T) {
	secret := exportString(t, newTestIdentity(t))
	_, classicIdentity := classicKeys(t)
	damaged := []byte(secret)
	damaged[30] = '!' // a character outside the alphabet, which age's own message would quote

	for _, in := range []string{
		string(damaged), secret[:50], secret + "Q", classicIdentity, strings.ToLower(secret),
		secret + "\n" + secret, "# note\n" + string(damaged) + "\n",
	} {
		_, err := ParseIdentity([]byte(in))
		if err == nil {
			t.Fatal("expected an error")
		}
		requireKnownError(t, err)
		assertNoWindow(t, "the error text", err.Error(), secret, 8)
		assertNoWindow(t, "the error text", err.Error(), classicIdentity, 8)
	}
}

// Any 32 bytes are a valid private key seed, and the public key follows from the
// seed alone.
func TestParseIdentityDerivesTheRecipientFromTheKey(t *testing.T) {
	line := strings.ToUpper(bech32Encode("age-secret-key-pq-", make([]byte, 32)))

	first, err := ParseIdentity([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	second, err := ParseIdentity([]byte(line + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Recipient() != second.Recipient() || first.Recipient().IsZero() {
		t.Fatal("the same private key must always give the same public key")
	}
	if exportString(t, first) != line {
		t.Fatal("the canonical text of the key changed")
	}
}

// ParseIdentity must not keep a reference to its input, because callers erase
// their copy of a key as soon as they can.
func TestParseIdentityDoesNotKeepItsInput(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)
	data := []byte("# created: x\n" + secret + "\n")

	got, err := ParseIdentity(data)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)

	if exportString(t, got) != secret {
		t.Fatal("the identity changed when the caller erased its input")
	}
	if got.Recipient() != id.Recipient() {
		t.Fatal("the recipient changed when the caller erased its input")
	}
}

func TestParseIdentityRefusesHugeLinesWithoutAllocating(t *testing.T) {
	huge := []byte(identityPrefix + strings.Repeat("Q", 32<<20))
	allocs := testing.AllocsPerRun(5, func() {
		if _, err := ParseIdentity(huge); err != ErrMalformedKey { //nolint:errorlint // sentinel returned as is
			t.Fatalf("got %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("a huge line caused %v allocations, want 0", allocs)
	}
}

func TestExportReturnsAFreshSlice(t *testing.T) {
	id := newTestIdentity(t)
	want := exportString(t, id)

	first, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	clear(first) // what callers do when they are done with the key

	if got := exportString(t, id); got != want {
		t.Fatal("erasing an exported copy changed the identity")
	}
}

func TestExportFile(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)
	recipient := id.Recipient().String()

	t.Run("with a creation time", func(t *testing.T) {
		created := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
		file, err := id.ExportFile(created)
		if err != nil {
			t.Fatal(err)
		}
		want := "# created: 2026-01-02T15:04:05Z\n# public key: " + recipient + "\n" + secret + "\n"
		if string(file) != want {
			t.Fatal("the file does not have the age-keygen layout")
		}
		back, err := ParseIdentity(file)
		if err != nil || back.Recipient() != id.Recipient() {
			t.Fatalf("the file does not read back: %v", err)
		}
	})
	t.Run("with a local time zone", func(t *testing.T) {
		created := time.Date(2026, 1, 2, 15, 4, 5, 0, time.FixedZone("test", 3600))
		file, err := id.ExportFile(created)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(file), "# created: 2026-01-02T15:04:05+01:00\n") {
			t.Fatal("the creation time is not in RFC 3339 form")
		}
	})
	t.Run("without a creation time", func(t *testing.T) {
		file, err := id.ExportFile(time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if want := "# public key: " + recipient + "\n" + secret + "\n"; string(file) != want {
			t.Fatal("the file should hold only the public key hint and the key")
		}
	})
}

func TestDestroy(t *testing.T) {
	id := newTestIdentity(t)
	recipient := id.Recipient()
	secret := exportString(t, id)

	id.Destroy()
	id.Destroy() // calling it twice is fine

	if b, err := id.Export(); err != ErrNoKey || b != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("Export after Destroy: %v", err)
	}
	if b, err := id.ExportFile(time.Time{}); err != ErrNoKey || b != nil { //nolint:errorlint // sentinel returned as is
		t.Fatalf("ExportFile after Destroy: %v", err)
	}
	if id.Recipient() != recipient {
		t.Fatal("the public half should stay available after Destroy")
	}
	if !strings.Contains(id.String(), "destroyed") {
		t.Fatalf("String after Destroy = %q", id.String())
	}

	// Destroy ends one object's use of the key. It does not touch other copies of
	// the key that someone else holds.
	again, err := ParseIdentity([]byte(secret))
	if err != nil || again.Recipient() != recipient {
		t.Fatalf("a separately parsed identity must still work: %v", err)
	}
}

func TestNilAndZeroIdentitiesAreSafe(t *testing.T) {
	var nilID *Identity
	var zero Identity
	for name, id := range map[string]*Identity{"nil": nilID, "zero": &zero} {
		t.Run(name, func(t *testing.T) {
			if _, err := id.Export(); err != ErrNoKey { //nolint:errorlint // sentinel returned as is
				t.Fatalf("Export: %v", err)
			}
			if _, err := id.ExportFile(time.Time{}); err != ErrNoKey { //nolint:errorlint // sentinel returned as is
				t.Fatalf("ExportFile: %v", err)
			}
			if !id.Recipient().IsZero() {
				t.Fatal("Recipient should be empty")
			}
			id.Destroy()
			if !strings.Contains(id.String(), "destroyed") {
				t.Fatalf("String = %q", id.String())
			}
		})
	}
}

// Destroy may race with uses of the same identity. Run under the race detector,
// this fails on any data race, and every result must be either the real key or
// the refusal, never something in between.
func TestDestroyIsSafeWithConcurrentUse(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)
	recipient := id.Recipient()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				b, err := id.Export()
				switch {
				case err == ErrNoKey: //nolint:errorlint // sentinel returned as is
				case err != nil:
					t.Errorf("unexpected error: %v", err)
				case string(b) != secret:
					t.Error("Export returned a wrong key")
				}
				if id.Recipient() != recipient {
					t.Error("the recipient changed")
				}
				_ = id.String()
			}
		})
	}
	wg.Go(id.Destroy)
	wg.Wait()

	if _, err := id.Export(); err != ErrNoKey { //nolint:errorlint // sentinel returned as is
		t.Fatalf("the identity still works after Destroy: %v", err)
	}
}
