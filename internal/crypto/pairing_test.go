package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// pairingErrors are all the errors the pairing request functions can return.
// They are constants, so none of them can hold any of the data.
var pairingErrors = []error{
	ErrBadPairingRequest, ErrPairingStale, ErrBadCodeLength, ErrNoKey,
	ErrMalformedSignature, ErrUnsupportedFormat, ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

// pairingFixture is an agent: its signing key, its recipient, a second recipient
// that is "the attacker's", a clock and a request that is signed correctly.
type pairingFixture struct {
	key     *SigningKey
	other   Recipient
	request PairingRequest
	sig     []byte
	now     time.Time
}

const pairingSkew = time.Minute

func newPairingFixture(tb testing.TB) pairingFixture {
	tb.Helper()
	key := newTestSigningKey(tb)
	tb.Cleanup(key.Destroy)
	mine, theirs := newTestIdentity(tb), newTestIdentity(tb)
	tb.Cleanup(mine.Destroy)
	tb.Cleanup(theirs.Destroy)
	f := pairingFixture{key: key, other: theirs.Recipient(), now: time.Unix(1_700_000_000, 0)}
	f.request = PairingRequest{
		Time:      f.now.Unix(),
		Nonce:     [PairingNonceSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Signing:   key.VerifyingKey(),
		Recipient: mine.Recipient(),
		Label:     "Claude Code on MacBook",
	}
	sig, err := SignPairingRequest(key, f.request)
	if err != nil {
		tb.Fatalf("SignPairingRequest: %v", err)
	}
	f.sig = sig
	return f
}

func withPairing(r PairingRequest, change func(*PairingRequest)) PairingRequest {
	change(&r)
	return r
}

// modelPairingRequest writes the signed bytes of a request the way the spec says,
// without using the code under test. The hash of the verifying key is the
// agent's hash in a grant, which is a separate route to the same number.
func modelPairingRequest(r PairingRequest) []byte {
	b := []byte{1, 7}
	b = binary.BigEndian.AppendUint64(b, uint64(r.Time)) //nolint:gosec // positive in every use
	b = append(b, r.Nonce[:]...)
	agent, err := AgentKeyHash(r.Signing)
	if err != nil {
		panic(err)
	}
	b = append(b, agent[:]...)
	recipient := sha512.Sum512([]byte(r.Recipient.String()))
	b = append(b, recipient[:]...)
	b = append(b, byte(len(r.Label))) //nolint:gosec // at most 64 in every use
	return append(b, r.Label...)
}

func TestPairingRequestSignsAndVerifies(t *testing.T) {
	f := newPairingFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyPairingRequest(f.request, f.sig, f.now, pairingSkew); err != nil {
		t.Fatal(err)
	}
	// Signatures are made with fresh randomness: the same request signs twice with
	// two different signatures, both good, and the request keeps one id and one code.
	again, err := SignPairingRequest(f.key, f.request)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyPairingRequest(f.request, again, f.now, pairingSkew); err != nil {
		t.Fatal(err)
	}
}

func TestPairingRequestBytesAreTheSpecifiedLayout(t *testing.T) {
	f := newPairingFixture(t)
	got, err := f.request.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelPairingRequest(f.request); !bytes.Equal(got, want) {
		t.Fatalf("the request is not laid out as the spec says:\n got %x\nwant %x", got, want)
	}
	if len(got) != 154+1+len(f.request.Label) || pairingRequestFixedLen != 154 {
		t.Fatalf("a request is %d bytes (fixed part %d)", len(got), pairingRequestFixedLen)
	}
	if got[0] != 1 || got[1] != 7 {
		t.Fatalf("a request starts with %d, %d, the spec says 1, 7", got[0], got[1])
	}
	// The signature is over exactly those bytes, with the pairing context.
	if err := Verify(f.request.Signing, PurposePairing, got, f.sig); err != nil {
		t.Fatalf("the signature is not over the specified bytes: %v", err)
	}
	// The two hashes are the ones anybody can make with standard tools.
	key := sha512.Sum512(f.request.Signing.Bytes())
	recipient := sha512.Sum512([]byte(f.request.Recipient.String()))
	if !bytes.Equal(got[26:90], key[:]) || !bytes.Equal(got[90:154], recipient[:]) {
		t.Fatal("the hashes in the request are not the SHA-512 hashes of the keys")
	}
}

// Whatever one field gives up, its neighbour must not take: two requests that
// differ anywhere never have the same bytes, the same id or the same code (up to
// the chance of six digits, which the code test looks at separately).
func TestTwoDifferentPairingRequestsNeverShareBytes(t *testing.T) {
	f := newPairingFixture(t)
	base := f.request
	otherKey := newTestSigningKey(t)
	defer otherKey.Destroy()

	variants := map[string]PairingRequest{
		"the original":            base,
		"time up":                 withPairing(base, func(r *PairingRequest) { r.Time++ }),
		"time 256 more":           withPairing(base, func(r *PairingRequest) { r.Time += 256 }),
		"time high bit":           withPairing(base, func(r *PairingRequest) { r.Time |= 1 << 62 }),
		"nonce, first byte":       withPairing(base, func(r *PairingRequest) { r.Nonce[0] ^= 1 }),
		"nonce, last byte":        withPairing(base, func(r *PairingRequest) { r.Nonce[15] ^= 1 }),
		"the other signing key":   withPairing(base, func(r *PairingRequest) { r.Signing = otherKey.VerifyingKey() }),
		"the other recipient":     withPairing(base, func(r *PairingRequest) { r.Recipient = f.other }),
		"the label, one letter":   withPairing(base, func(r *PairingRequest) { r.Label = "Claude Code on MacBooK" }),
		"the label, shorter":      withPairing(base, func(r *PairingRequest) { r.Label = "Claude Code on MacBoo" }),
		"the label, longer":       withPairing(base, func(r *PairingRequest) { r.Label += "!" }),
		"a label that is a digit": withPairing(base, func(r *PairingRequest) { r.Label = "7" }),
		"a label of the length 7": withPairing(base, func(r *PairingRequest) { r.Label = "abcdefg" }),
	}
	seenBytes, seenIDs := map[string]string{}, map[[PairingIDSize]byte]string{}
	for name, r := range variants {
		b, err := r.encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, dup := seenBytes[string(b)]; dup {
			t.Fatalf("%q and %q have the same signed bytes", name, other)
		}
		seenBytes[string(b)] = name
		id, err := r.ID()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, dup := seenIDs[id]; dup {
			t.Fatalf("%q and %q have the same id", name, other)
		}
		seenIDs[id] = name
		if name == "the original" {
			continue
		}
		// A signature on one is no signature on any other.
		if err := VerifyPairingRequest(r, f.sig, f.now, pairingSkew); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: the original's signature gave %v, want a bad signature", name, err)
		}
	}
}

// What a self-signed request proves is that its sender holds the key it names. The
// control below shows the limit: anybody can make a request with a key of their
// own, and it checks out. That is why the owner compares the code and the
// fingerprint and why nothing is trusted because a request verifies.
func TestARequestProvesPossessionOfItsKeyAndNothingMore(t *testing.T) {
	f := newPairingFixture(t)

	// The agent's request with the attacker's recipient in it is another request.
	swapped := withPairing(f.request, func(r *PairingRequest) { r.Recipient = f.other })
	if err := VerifyPairingRequest(swapped, f.sig, f.now, pairingSkew); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a swapped recipient under the agent's signature: got %v", err)
	}
	// A request that names the agent's key but carries another key's signature.
	attacker := newTestSigningKey(t)
	defer attacker.Destroy()
	forged := mustSign(t, attacker, PurposePairing, must(f.request.encode()))
	if err := VerifyPairingRequest(f.request, forged, f.now, pairingSkew); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a request signed by a key it does not name: got %v", err)
	}
	// And signing refuses to make such a request at all.
	if sig, err := SignPairingRequest(attacker, f.request); !errors.Is(err, ErrBadPairingRequest) || sig != nil {
		t.Fatalf("signing for another key's request: got %v", err)
	}
	// The control: the attacker's own request, with their own key, is a good one.
	own := withPairing(f.request, func(r *PairingRequest) { r.Signing, r.Recipient = attacker.VerifyingKey(), f.other })
	ownSig, err := SignPairingRequest(attacker, own)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPairingRequest(own, ownSig, f.now, pairingSkew); err != nil {
		t.Fatalf("the control failed: %v", err)
	}
	// It has its own code and its own id: that is all that tells them apart.
	a, _ := PairingCode(f.request, 12)
	b, _ := PairingCode(own, 12)
	if a == b {
		t.Fatal("two different requests have one code")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestAPairingSignatureIsOnlyForPairingRequests(t *testing.T) {
	f := newPairingFixture(t)
	msg, err := f.request.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range allPurposes {
		if purpose == PurposePairing {
			continue
		}
		wrong := mustSign(t, f.key, purpose, msg)
		if err := VerifyPairingRequest(f.request, wrong, f.now, pairingSkew); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %s signature over the request bytes: got %v", purpose, err)
		}
		if err := Verify(f.request.Signing, purpose, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("the pairing signature checked as a %s signature: got %v", purpose, err)
		}
	}
}

func TestSigningAPairingRequestRefusesWhatItMust(t *testing.T) {
	f := newPairingFixture(t)
	destroyed := newTestSigningKey(t)
	destroyedRequest := withPairing(f.request, func(r *PairingRequest) { r.Signing = destroyed.VerifyingKey() })
	destroyed.Destroy()
	other := newTestSigningKey(t)
	defer other.Destroy()

	cases := map[string]struct {
		key  *SigningKey
		rec  PairingRequest
		want error
	}{
		"time 0":                  {f.key, withPairing(f.request, func(r *PairingRequest) { r.Time = 0 }), ErrBadPairingRequest},
		"a negative time":         {f.key, withPairing(f.request, func(r *PairingRequest) { r.Time = -5 }), ErrBadPairingRequest},
		"no nonce":                {f.key, withPairing(f.request, func(r *PairingRequest) { r.Nonce = [PairingNonceSize]byte{} }), ErrBadPairingRequest},
		"no signing key":          {f.key, withPairing(f.request, func(r *PairingRequest) { r.Signing = VerifyingKey{} }), ErrBadPairingRequest},
		"no recipient":            {f.key, withPairing(f.request, func(r *PairingRequest) { r.Recipient = Recipient{} }), ErrBadPairingRequest},
		"no label":                {f.key, withPairing(f.request, func(r *PairingRequest) { r.Label = "" }), ErrBadPairingRequest},
		"a label of 65 bytes":     {f.key, withPairing(f.request, func(r *PairingRequest) { r.Label = strings.Repeat("a", 65) }), ErrBadPairingRequest},
		"a label with a newline":  {f.key, withPairing(f.request, func(r *PairingRequest) { r.Label = "a\nb" }), ErrBadPairingRequest},
		"a label with a space":    {f.key, withPairing(f.request, func(r *PairingRequest) { r.Label = "a " }), ErrBadPairingRequest},
		"an empty request":        {f.key, PairingRequest{}, ErrBadPairingRequest},
		"a key that is not named": {other, f.request, ErrBadPairingRequest},
		"a nil key":               {nil, f.request, ErrNoKey},
		"a zero key":              {new(SigningKey), withPairing(f.request, func(r *PairingRequest) { r.Signing = VerifyingKey{} }), ErrBadPairingRequest},
		"a destroyed key":         {destroyed, destroyedRequest, ErrNoKey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sig, err := SignPairingRequest(c.key, c.rec)
			if err != c.want { //nolint:errorlint // the constant itself must come back
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if sig != nil {
				t.Fatal("a signature was returned although signing was refused")
			}
			requireOneOf(t, err, pairingErrors)
		})
	}
}

func TestThePairingTimeCheck(t *testing.T) {
	f := newPairingFixture(t)
	at := func(d time.Duration) time.Time { return f.now.Add(d) }
	lim := pairingSkew

	for name, c := range map[string]struct {
		now  time.Time
		skew time.Duration
		want error
	}{
		"now":                           {f.now, lim, nil},
		"exactly the skew early":        {at(-lim), lim, nil},
		"exactly the skew late":         {at(lim), lim, nil},
		"a second past the skew early":  {at(-lim - time.Second), lim, ErrPairingStale},
		"a second past the skew late":   {at(lim + time.Second), lim, ErrPairingStale},
		"years later":                   {at(24 * 365 * time.Hour), lim, ErrPairingStale},
		"no clock at all":               {time.Time{}, lim, ErrPairingStale},
		"a negative skew is none":       {at(time.Second), -time.Hour, ErrPairingStale},
		"a negative skew, the same sec": {f.now, -time.Hour, nil},
		"a huge skew":                   {at(1000 * time.Hour), math.MaxInt64, nil},
	} {
		t.Run(name, func(t *testing.T) {
			err := VerifyPairingRequest(f.request, f.sig, c.now, c.skew)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}

	// A request at the far end of time cannot make the sum overflow into "fresh".
	far := withPairing(f.request, func(r *PairingRequest) { r.Time = math.MaxInt64 })
	farSig, err := SignPairingRequest(f.key, far)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPairingRequest(far, farSig, f.now, pairingSkew); !errors.Is(err, ErrPairingStale) {
		t.Fatalf("a request dated at the end of time: got %v", err)
	}
	if err := VerifyPairingRequest(far, farSig, time.Unix(math.MaxInt64, 0), time.Hour); err != nil {
		t.Fatalf("a request at the end of time, checked then: got %v", err)
	}

	// A forged request is never reported as merely old: the signature is looked at
	// first.
	forged := withPairing(f.request, func(r *PairingRequest) { r.Time++ })
	if err := VerifyPairingRequest(forged, f.sig, at(24*time.Hour), lim); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a changed and old request: got %v, want a bad signature", err)
	}
	// And an incomplete one is refused as incomplete before anything else.
	if err := VerifyPairingRequest(PairingRequest{}, f.sig, at(24*time.Hour), lim); err != ErrBadPairingRequest { //nolint:errorlint // the constant itself must come back
		t.Fatalf("an empty request: got %v", err)
	}
}

func TestVerifyPairingRequestDoesNotChangeWhatItIsGiven(t *testing.T) {
	f := newPairingFixture(t)
	sig := bytes.Clone(f.sig)
	request := f.request
	_ = VerifyPairingRequest(f.request, f.sig, f.now, pairingSkew)
	if !bytes.Equal(sig, f.sig) || request != f.request {
		t.Fatal("an argument was changed")
	}
}

func TestNewPairingNonce(t *testing.T) {
	a, err := NewPairingNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPairingNonce()
	if err != nil {
		t.Fatal(err)
	}
	if a == ([PairingNonceSize]byte{}) || a == b {
		t.Fatal("a nonce is zero or repeats")
	}
}

// The id names a request, not a signature: it is made from the signed bytes and a
// label, which anyone can reproduce.
func TestThePairingIDIsAHashOfTheSignedBytes(t *testing.T) {
	f := newPairingFixture(t)
	id, err := f.request.ID()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(append([]byte("q-coffer/v1/pairing-id\x00"), modelPairingRequest(f.request)...))
	if !bytes.Equal(id[:], sum[:16]) {
		t.Fatalf("the id is %x, the first 16 bytes of the model's hash are %x", id, sum[:16])
	}
	again, err := SignPairingRequest(f.key, f.request)
	if err != nil {
		t.Fatal(err)
	}
	_ = again
	if id2, _ := f.request.ID(); id2 != id {
		t.Fatal("the id changed between calls")
	}
	if _, err := (PairingRequest{}).ID(); err != ErrBadPairingRequest { //nolint:errorlint // the constant itself must come back
		t.Fatalf("the id of an empty request: got %v", err)
	}
}

// pairingSeedKeys builds keys from fixed seeds when the test runs (no key text is
// in the source), so that the known answers below are the same on every run.
func pairingSeedKeys(tb testing.TB) (VerifyingKey, Recipient) {
	tb.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	sk, err := ParseSigningKey(append([]byte{1, 1}, seed...))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(sk.Destroy)
	id, err := ParseIdentity([]byte(seedIdentityText(seed)))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(id.Destroy)
	return sk.VerifyingKey(), id.Recipient()
}

// TestThePairingCodeIsPinned keeps the code that a request gets the same for ever:
// an agent and an owner's device that are on different versions of q-coffer must
// show the same digits. The answers were worked out with Python's hashlib from the
// layout in the spec and the two key hashes below, not with this code; the hashes
// themselves pin the keys that the fixed seeds make.
func TestThePairingCodeIsPinned(t *testing.T) {
	const (
		signerDigest  = "bd301145f9d59919d0fa4bbf792adafc621d3217bcb6542f7f287a9268ae8cc08b1456bbd30c5344e5a369e3aa4580a0832f59594dc60313f5e79c0a391ce083"
		recipientHash = "cd02aa3c152a2887b68514987f5b73c7b7a14dffc70c7b4f31f1467bc8271c96f0337b8bd03f9349177c89a8ae690df5143240fba0601ac7958c816a5e89c9bf"
		wantSigned    = "0107000000006553f1000102030405060708090a0b0c0d0e0f10" + signerDigest + recipientHash + "16436c6175646520436f6465206f6e204d6163426f6f6b"
		wantID        = "dc3934d27ffd9b264b94e01952d31e53"
	)
	vk, rc := pairingSeedKeys(t)
	key := sha512.Sum512(vk.Bytes())
	recipient := sha512.Sum512([]byte(rc.String()))
	if hex.EncodeToString(key[:]) != signerDigest || hex.EncodeToString(recipient[:]) != recipientHash {
		t.Fatal("the keys that the fixed seeds make have changed, so the known answers below cannot be checked")
	}
	r := PairingRequest{
		Time:      1_700_000_000,
		Nonce:     [PairingNonceSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Signing:   vk,
		Recipient: rc,
		Label:     "Claude Code on MacBook",
	}
	signed, err := r.encode()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(signed) != wantSigned {
		t.Fatalf("the signed bytes are %x", signed)
	}
	if id, _ := r.ID(); hex.EncodeToString(id[:]) != wantID {
		t.Fatalf("the id is %x, want %s", id, wantID)
	}
	for digits, want := range map[int]string{6: "494008", 7: "2494008", 12: "879132494008"} {
		if got, err := PairingCode(r, digits); err != nil || got != want {
			t.Errorf("the code of %d digits is %q (%v), want %q", digits, got, err, want)
		}
	}
}

func TestThePairingCode(t *testing.T) {
	f := newPairingFixture(t)

	for digits := MinPairingCodeDigits; digits <= MaxPairingCodeDigits; digits++ {
		code, err := PairingCode(f.request, digits)
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != digits || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("a code of %d digits is %q", digits, code)
		}
		// The same request has the same code whoever asks, and a longer code starts
		// differently from a shorter one only by being a reduction of the same number.
		again, _ := PairingCode(f.request, digits)
		if again != code {
			t.Fatalf("the code changed between calls: %q and %q", code, again)
		}
	}
	for _, digits := range []int{-1, 0, 5, 13, 100, math.MaxInt} {
		if code, err := PairingCode(f.request, digits); err != ErrBadCodeLength || code != "" { //nolint:errorlint // the constant itself must come back
			t.Errorf("%d digits: got %q, %v", digits, code, err)
		}
	}
	if code, err := PairingCode(PairingRequest{}, 6); err != ErrBadPairingRequest || code != "" { //nolint:errorlint // the constant itself must come back
		t.Fatalf("the code of an empty request: got %q, %v", code, err)
	}
	// The digits are the last digits of the number: 6 digits are 12 digits cut.
	long, _ := PairingCode(f.request, 12)
	short, _ := PairingCode(f.request, 6)
	if long[6:] != short {
		t.Fatalf("a code of 6 digits %q is not the end of the code of 12 %q", short, long)
	}

	// The code is made from the request and not from its signature.
	sig2, err := SignPairingRequest(f.key, f.request)
	if err != nil || bytes.Equal(sig2, f.sig) {
		t.Fatalf("no second signature: %v", err)
	}
	if code, _ := PairingCode(f.request, 6); code != short {
		t.Fatal("the code depends on the signature")
	}
}

// A code is a number with leading zeros kept: one of every ten starts with a zero,
// and a zero that is dropped would not match what the agent shows.
func TestThePairingCodeKeepsItsLeadingZeros(t *testing.T) {
	f := newPairingFixture(t)
	r := f.request
	var withZero string
	for i := range 2000 {
		if withZero != "" {
			break
		}
		r.Nonce[0], r.Nonce[1] = byte(i), byte(i>>8)
		r.Nonce[2] = 1
		c, err := PairingCode(r, 6)
		if err != nil || len(c) != 6 {
			t.Fatalf("code %q, %v", c, err)
		}
		if c[0] == '0' {
			withZero = c
		}
	}
	if withZero == "" {
		t.Fatal("2000 requests and no code that starts with a zero")
	}
	if n, err := strconv.Atoi(withZero); err != nil || len(strconv.Itoa(n)) >= 6 {
		t.Fatalf("%q is not a code with a leading zero (%d)", withZero, n)
	}
}

// Six digits are a million codes. Requests that differ only in the nonce should
// spread over them like random numbers: among 3000 there are about 4 pairs that
// share a code by chance (3000² / 2 / 10⁶), and far fewer distinct codes than
// requests would mean the code is not made from the whole request.
func TestPairingCodesSpreadLikeRandomNumbers(t *testing.T) {
	f := newPairingFixture(t)
	const n = 3000
	seen := map[string]bool{}
	digitCounts := [10]int{}
	r := f.request
	for i := range n {
		r.Nonce[0], r.Nonce[1], r.Nonce[2] = byte(i), byte(i>>8), 1
		c, err := PairingCode(r, 6)
		if err != nil {
			t.Fatal(err)
		}
		seen[c] = true
		for _, d := range c {
			digitCounts[d-'0']++
		}
	}
	if len(seen) < n-25 {
		t.Fatalf("%d requests gave only %d different codes", n, len(seen))
	}
	// Every digit turns up about n*6/10 = 1800 times (standard deviation about 40):
	// a band of 10 deviations only fails on a code that is not spread at all.
	for d, c := range digitCounts {
		if c < 1400 || c > 2200 {
			t.Errorf("the digit %d turns up %d times in %d codes, about 1800 are expected", d, c, n)
		}
	}
}

// labelModel is a second reading of the label rule, with regular expressions
// instead of the unicode functions: a character that shows, then any marks on it,
// then any number of such characters, each after spaces or not.
var (
	labelModel = regexp.MustCompile(`^[\p{L}\p{N}\p{P}\p{S}]\p{M}*(?: *[\p{L}\p{N}\p{P}\p{S}]\p{M}*)*$`)
	baseModel  = regexp.MustCompile(`^[\p{L}\p{N}\p{P}\p{S}]$`)
	// blankModel is the characters that are not marks and show as nothing.
	blankModel = map[rune]bool{0x115F: true, 0x1160: true, 0x2800: true, 0x3164: true, 0xFFA0: true}
)

func modelValidLabel(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 64 || !labelModel.MatchString(s) {
		return false
	}
	for _, r := range s {
		if baseModel.MatchString(string(r)) && !blankModel[r] {
			return true
		}
	}
	return false
}

func TestValidPairingLabel(t *testing.T) {
	good := []string{
		"a", "Claude Code on MacBook", "Cursor (work)", "build-server_2", "Über Laptop", "agent №7", "日本語",
		"a b", "A.B", "x+y=z", "🙂", "e\u0301", strings.Repeat("a", 64),
		"a  b", "e\u0301\u0302", "❤\ufe0f", "❤\ufe0f Mac", "\u2800a", "a\u3164", "a\u2800b",
		"Claude\u3164Code", "ü", strings.Repeat("a\u0301", 21),
	}
	for _, s := range good {
		if !ValidPairingLabel(s) {
			t.Errorf("%q should be a label", s)
		}
	}
	bad := map[string]string{
		"empty":                      "",
		"65 bytes":                   strings.Repeat("a", 65),
		"a space first":              " a",
		"a space last":               "a ",
		"only a space":               " ",
		"a tab":                      "a\tb",
		"a new line":                 "a\nb",
		"a carriage return":          "a\rb",
		"a NUL":                      "a\x00b",
		"an escape":                  "\x1b[31mred",
		"a DEL":                      "a\x7fb",
		"a no-break space":           "a\u00a0b",
		"an ideographic space":       "a\u3000b",
		"a zero-width space":         "a\u200bb",
		"a right-to-left override":   "a\u202eb",
		"a left-to-right isolate":    "a\u2066b",
		"a line separator":           "a\u2028b",
		"a paragraph separator":      "a\u2029b",
		"a byte order mark":          "\ufeffa",
		"a private use character":    "a\ue000b",
		"not UTF-8":                  "a\xffb",
		"a lone surrogate":           "a\xed\xa0\x80b",
		"an unassigned code point":   "a\U000e0080b",
		"a C1 control":               "a\u0085b",
		"a soft hyphen":              "a\u00adb",
		"the last byte cut in half":  "ab\xe6\x97",
		"a mark first":               "\u0301a",
		"a mark alone":               "\u0301",
		"a mark after a space":       "a \u0301b",
		"a variation selector first": "\ufe0fa",
		"a variation selector alone": "\ufe0f",
		"the Braille blank":          "\u2800",
		"two Hangul fillers":         "\u3164\u3164",
		"every blank filler":         "\u115f\u1160\u2800\u3164\uffa0",
		"a filler and a mark":        "\u3164\u0301",
		"a filler and a space":       "\u3164 \u3164",
		"a combining joiner alone":   "\u034f",
	}
	for name, s := range bad {
		if ValidPairingLabel(s) {
			t.Errorf("%s: %q should not be a label", name, s)
		}
		if modelValidLabel(s) {
			t.Errorf("%s: the model accepts %q too, so the test case is wrong", name, s)
		}
	}
	// 64 bytes is a byte limit, not a character limit: 32 two-byte letters fit and
	// 33 do not.
	if !ValidPairingLabel(strings.Repeat("ü", 32)) || ValidPairingLabel(strings.Repeat("ü", 33)) {
		t.Error("the limit is not 64 bytes")
	}
}

func FuzzValidPairingLabel(f *testing.F) {
	for _, s := range []string{"", "a", "Claude Code", " a", "a ", "a\nb", "a\u202eb", "ü", "a\xffb", strings.Repeat("é", 33), "a  b", "\u0301", "\u2800", "a \u0301", "❤\ufe0f", "\u3164\u3164", "e\u0301\u0302"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := ValidPairingLabel(s)
		if want := modelValidLabel(s); got != want {
			t.Fatalf("ValidPairingLabel(%q) = %v, the model says %v", s, got, want)
		}
		if got {
			// A label that is accepted can be signed: nothing in it can break the
			// one length byte or the layout.
			if len(s) > MaxPairingLabel || strings.ContainsAny(s, "\x00\n\r\t") {
				t.Fatalf("%q was accepted", s)
			}
		}
	})
}

func FuzzVerifyPairingRequest(f *testing.F) {
	fx := newPairingFixture(f)
	pub := fx.request.Signing
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	r := fx.request
	add := func(at int64, nonce []byte, text, label string, sig []byte, now int64) {
		f.Add(at, nonce, text, label, sig, now)
	}
	add(r.Time, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig, r.Time)
	add(r.Time+1, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig, r.Time)
	add(r.Time, r.Nonce[:], fx.other.String(), r.Label, fx.sig, r.Time)
	add(r.Time, r.Nonce[:], r.Recipient.String(), "Other", fx.sig, r.Time)
	add(r.Time, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig[:len(fx.sig)-1], r.Time)
	add(r.Time, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig, r.Time+3600)
	add(r.Time, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig, 0)
	add(0, r.Nonce[:], r.Recipient.String(), r.Label, fx.sig, r.Time)
	add(r.Time, make([]byte, 16), r.Recipient.String(), r.Label, fx.sig, r.Time)
	add(r.Time, r.Nonce[:], "", r.Label, fx.sig, r.Time)
	add(r.Time, r.Nonce[:], r.Recipient.String(), "", fx.sig, r.Time)
	add(r.Time, r.Nonce[:], r.Recipient.String(), "a\nb", fx.sig, r.Time)
	add(0, nil, "", "", nil, 0)

	f.Fuzz(func(t *testing.T, at int64, nonce []byte, text, label string, sig []byte, now int64) {
		rec := PairingRequest{Time: at, Signing: pub, Label: label}
		copy(rec.Nonce[:], nonce)
		if parsed, err := ParseRecipient(text); err == nil {
			rec.Recipient = parsed
		}
		clock := time.Unix(now, 0)
		if now == 0 {
			clock = time.Time{}
		}
		err := VerifyPairingRequest(rec, sig, clock, pairingSkew)

		// The model: the fields are complete, the signature is a good ML-DSA-65
		// signature over the bytes the spec lays out, and the time is fresh.
		complete := at >= 1 && rec.Nonce != [PairingNonceSize]byte{} && !rec.Recipient.IsZero() && modelValidLabel(label)
		wantAccept := complete && len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelPairingRequest(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/pairing"}) == nil &&
			!clock.IsZero() && now >= at-60 && (at > math.MaxInt64-60 || now <= at+60)
		if (err == nil) != wantAccept {
			t.Fatalf("VerifyPairingRequest gave %v, but the model says accepted=%v", err, wantAccept)
		}
		if err != nil {
			requireOneOf(t, err, pairingErrors)
		}
		if err == nil && (rec.Time != fx.request.Time || rec.Nonce != fx.request.Nonce || rec.Recipient != fx.request.Recipient || rec.Label != fx.request.Label) {
			t.Fatal("a request that was never signed was accepted")
		}
	})
}
