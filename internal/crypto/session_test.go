package crypto

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The session token is a bearer secret for the length of a login, so what these
// tests pin is: it is random, it has one spelling, and the vault's copy (the id)
// cannot be turned back into it.

const (
	countingBytesText = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" // bytes 0, 1, 2 ... 31
	// The id of the token above, worked out with another SHA-512 implementation
	// from the label "q-coffer/v1/session", a zero byte and the 32 bytes.
	countingBytesID = "dab96075704b27cbebced5e25168d78a3a72446a9564edebc9e8886842d39cb96c1e19195efce27d111327806d3e3c52add19f932a2952f0fb1be4a5f79486dd"
)

func TestASessionTokenIsThe43CharactersOf32RandomBytes(t *testing.T) {
	token, id, err := NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != SessionTokenLen || SessionTokenLen != 43 {
		t.Fatalf("a token has %d characters, want 43", len(token))
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != SessionTokenSize || SessionTokenSize != 32 {
		t.Fatalf("the token is not 32 bytes of unpadded URL-safe base64: %v", err)
	}
	for _, c := range token {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", c) {
			t.Fatalf("the token holds %q, which a cookie value may hold but this format does not", c)
		}
	}
	back, err := SessionTokenID(token)
	if err != nil {
		t.Fatal(err)
	}
	if back != id {
		t.Fatal("the id that came with the token is not the id of the token")
	}
}

func TestSessionTokensDoNotRepeat(t *testing.T) {
	tokens := map[string]bool{}
	ids := map[SessionID]bool{}
	for range 2000 {
		token, id, err := NewSessionToken()
		if err != nil {
			t.Fatal(err)
		}
		if tokens[token] || ids[id] {
			t.Fatal("two sessions got the same token or the same id")
		}
		tokens[token], ids[id] = true, true
	}
}

func TestEveryBitOfATokenIsRandom(t *testing.T) {
	// Not a test of the generator: a test that the token is not, say, a counter
	// or all of one value. Each of the 256 bits is set in about half of 2000 draws.
	var ones [SessionTokenSize * 8]int
	const draws = 2000
	for range draws {
		token, _, err := NewSessionToken()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(token)
		for i, b := range raw {
			for bit := range 8 {
				if b>>bit&1 == 1 {
					ones[i*8+bit]++
				}
			}
		}
	}
	// Six standard deviations of a fair coin over 2000 draws is about 134.
	for i, n := range ones {
		if n < draws/2-150 || n > draws/2+150 {
			t.Fatalf("bit %d was set in %d of %d tokens", i, n, draws)
		}
	}
}

func TestTheIDOfAKnownTokenIsPinned(t *testing.T) {
	id, err := SessionTokenID(countingBytesText)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(id[:]); got != countingBytesID {
		t.Fatalf("the id of the pinned token is %s, want %s", got, countingBytesID)
	}
}

func TestTheIDIsNotThePlainHashOfTheToken(t *testing.T) {
	// The label keeps the id from being a hash that anything else could make of the
	// same bytes, and the id from being the hash of the text.
	raw, _ := base64.RawURLEncoding.DecodeString(countingBytesText)
	plain := sha512.Sum512(raw)
	text := sha512.Sum512([]byte(countingBytesText))
	id, err := SessionTokenID(countingBytesText)
	if err != nil {
		t.Fatal(err)
	}
	if id == SessionID(plain) || id == SessionID(text) {
		t.Fatal("the id is a plain SHA-512 of the token")
	}
}

func TestOneTokenHasOneSpelling(t *testing.T) {
	last := countingBytesText[len(countingBytesText)-1]
	cases := map[string]string{
		"empty":                "",
		"one short":            countingBytesText[:SessionTokenLen-1],
		"one long":             countingBytesText + "A",
		"padded":               countingBytesText + "=",
		"standard alphabet":    strings.NewReplacer("-", "+", "_", "/").Replace("-_" + countingBytesText[2:]),
		"a line break":         countingBytesText[:10] + "\n" + countingBytesText[10:SessionTokenLen-1],
		"a carriage return":    countingBytesText[:10] + "\r" + countingBytesText[10:SessionTokenLen-1],
		"a space":              countingBytesText[:10] + " " + countingBytesText[11:],
		"a null byte":          countingBytesText[:10] + "\x00" + countingBytesText[11:],
		"a quote":              countingBytesText[:10] + "\"" + countingBytesText[11:],
		"a semicolon":          countingBytesText[:10] + ";" + countingBytesText[11:],
		"a multi-byte letter":  countingBytesText[:10] + "é" + countingBytesText[12:],
		"two tokens":           countingBytesText + countingBytesText,
		"unused bits set (A)":  countingBytesText[:SessionTokenLen-1] + string(unusedBitsSet(last)),
		"in quotes":            `"` + countingBytesText[1:SessionTokenLen-1] + `"`,
		"with a cookie prefix": "__Host-session=" + countingBytesText[:SessionTokenLen-15],
	}
	for name, text := range cases {
		if _, err := SessionTokenID(text); !errors.Is(err, ErrBadSessionToken) {
			t.Errorf("%s: got %v, want ErrBadSessionToken", name, err)
		}
	}
	if _, err := SessionTokenID(countingBytesText); err != nil {
		t.Fatal(err)
	}
}

// unusedBitsSet returns another last character for a token that decodes to the
// same 32 bytes in a lenient decoder: the last of 43 characters carries only 4
// bits of data, so characters that differ in the other two bits are the same bytes.
func unusedBitsSet(last byte) byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, last)
	return alphabet[i|1] // the two bits the data does not use are the low two
}

func TestALenientDecoderWouldTakeTheOtherSpellingOfTheLastCharacter(t *testing.T) {
	// This shows that the case above is a real second spelling and not a
	// character the strict decoder would have refused anyway.
	last := countingBytesText[len(countingBytesText)-1]
	other := countingBytesText[:SessionTokenLen-1] + string(unusedBitsSet(last))
	if other == countingBytesText {
		t.Skip("the pinned token's last character already has its unused bits set")
	}
	a, errA := base64.RawURLEncoding.DecodeString(countingBytesText)
	b, errB := base64.RawURLEncoding.DecodeString(other)
	if errA != nil || errB != nil || string(a) != string(b) {
		t.Fatalf("the lenient decoder does not read the two spellings as one token (%v, %v)", errA, errB)
	}
}

func TestATokenThatWasNotMadeHereIsRefusedWithoutQuotingIt(t *testing.T) {
	_, err := SessionTokenID("test-value-not-a-real-secret")
	if !errors.Is(err, ErrBadSessionToken) {
		t.Fatal(err)
	}
	if strings.Contains(err.Error(), "test-value") {
		t.Fatal("the error repeats what it was given")
	}
}

func FuzzSessionTokenID(f *testing.F) {
	f.Add(countingBytesText)
	f.Add("")
	f.Add(strings.Repeat("A", SessionTokenLen))
	f.Add(strings.Repeat("_", SessionTokenLen))
	f.Add(countingBytesText[:SessionTokenLen-1] + "B")
	f.Fuzz(func(t *testing.T, text string) {
		id, err := SessionTokenID(text)
		// The model: a text is a token exactly when it is the unpadded URL-safe
		// base64 of 32 bytes, written the way the encoder writes it, and then the id
		// is the label and those bytes hashed.
		raw, decErr := base64.RawURLEncoding.DecodeString(text)
		want := decErr == nil && len(raw) == SessionTokenSize && base64.RawURLEncoding.EncodeToString(raw) == text
		if want != (err == nil) {
			t.Fatalf("accepted=%v, but the model says %v", err == nil, want)
		}
		if err != nil {
			if !errors.Is(err, ErrBadSessionToken) || id != (SessionID{}) {
				t.Fatalf("a refusal must be ErrBadSessionToken and give no id: %v", err)
			}
			return
		}
		sum := sha512.Sum512(append([]byte(sessionDomain), raw...))
		if id != SessionID(sum) {
			t.Fatal("the id is not the label and the bytes hashed")
		}
	})
}
