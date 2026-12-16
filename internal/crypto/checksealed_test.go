package crypto

import (
	"bytes"
	"math"
	"testing"
)

func TestCheckSealedAcceptsWhatSealWrote(t *testing.T) {
	ids := newTestIdentities(t, 3)
	for _, size := range boundarySizes {
		sealed := mustSeal(t, patterned(size), recipientsOf(ids...)...)
		lim := Limits{MaxPlaintext: max(size, 1), MaxRecipients: 3}
		if err := CheckSealed(sealed, lim); err != nil {
			t.Errorf("a message of %d bytes sealed to 3 recipients: %v", size, err)
		}
	}
}

func TestCheckSealedRefusesWhatIsNotSealed(t *testing.T) {
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())
	lim := testLimits

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"nothing", nil, ErrNotSealed},
		{"one byte", []byte{1}, ErrNotSealed},
		{"plain text", []byte(fakeSecret), ErrUnsupportedFormat},
		{"plain text that starts with the header", append([]byte{1, 1}, fakeSecret...), ErrNotSealed},
		{"the age file without the header", sealed[2:], ErrUnsupportedFormat},
		{"a later format", append([]byte{2, 1}, sealed[2:]...), ErrUnsupportedFormat},
		{"a later algorithm", append([]byte{1, 2}, sealed[2:]...), ErrUnsupportedFormat},
		{"the header and a cut first line", enveloped([]byte(sealIntro[:len(sealIntro)-1])), ErrNotSealed},
	}
	for _, tc := range cases {
		if err := CheckSealed(tc.data, lim); err != tc.want { //nolint:errorlint // sentinel returned as is
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

// A signature, a verifying key and a share all start with the same two bytes as a
// sealed message. None of them continues like an age file.
func TestCheckSealedRefusesOtherObjects(t *testing.T) {
	sk, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	sig, err := Sign(sk, PurposeItem, []byte("test-record-not-real"))
	if err != nil {
		t.Fatal(err)
	}
	for name, obj := range map[string][]byte{
		"a signature":     sig,
		"a verifying key": sk.VerifyingKey().Bytes(),
	} {
		if err := CheckSealed(obj, testLimits); err != ErrNotSealed { //nolint:errorlint // sentinel returned as is
			t.Errorf("%s: got %v, want ErrNotSealed", name, err)
		}
	}
}

func TestCheckSealedKeepsToTheSizeLimit(t *testing.T) {
	id := newTestIdentity(t)
	lim := Limits{MaxPlaintext: 100, MaxRecipients: 2}
	most := lim.MaxSealedSize()

	// Padding after a good message is the smallest way to grow it: the check
	// looks at the size and the first line, not at the end.
	sealed := mustSeal(t, patterned(100), id.Recipient())
	atLimit := append(bytes.Clone(sealed), make([]byte, int(most)-len(sealed))...)
	if err := CheckSealed(atLimit, lim); err != nil {
		t.Fatalf("a message of exactly the largest size: %v", err)
	}
	over := append(bytes.Clone(atLimit), 0)
	if err := CheckSealed(over, lim); err != ErrTooLarge { //nolint:errorlint // sentinel returned as is
		t.Fatalf("one byte over: got %v, want ErrTooLarge", err)
	}
	// A later format that is also large is reported as unknown, not as large.
	later := append([]byte{2, 1}, over[2:]...)
	if err := CheckSealed(later, lim); err != ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a larger message of a later format: got %v", err)
	}
}

func TestCheckSealedRefusesBadLimitsFirst(t *testing.T) {
	sealed := mustSeal(t, []byte(fakeSecret), newTestIdentity(t).Recipient())
	for _, lim := range []Limits{
		{}, {MaxPlaintext: 10}, {MaxRecipients: 1}, {MaxPlaintext: -1, MaxRecipients: 1},
		{MaxPlaintext: 10, MaxRecipients: 1025},
	} {
		// Even garbage gets the answer about the limits, so that a caller who
		// forgot them never learns anything else from a "no limit" run.
		for _, data := range [][]byte{sealed, nil, []byte(fakeSecret)} {
			if err := CheckSealed(data, lim); err != ErrBadLimits { //nolint:errorlint // sentinel returned as is
				t.Errorf("limits %+v: got %v, want ErrBadLimits", lim, err)
			}
		}
		if lim.MaxSealedSize() != 0 {
			t.Errorf("limits %+v: MaxSealedSize is not 0", lim)
		}
	}
}

// What Open reads, CheckSealed reads, and the other way round for a message of
// the right shape: the largest message that Open accepts under some limits is
// accepted here too, and MaxSealedSize does not overflow.
func TestMaxSealedSizeAgreesWithOpen(t *testing.T) {
	ids := newTestIdentities(t, 4)
	lim := Limits{MaxPlaintext: chunkSize + 5, MaxRecipients: 4}
	sealed := mustSeal(t, patterned(lim.MaxPlaintext), recipientsOf(ids...)...)
	if int64(len(sealed)) > lim.MaxSealedSize() {
		t.Fatalf("the largest allowed message is %d bytes, over MaxSealedSize %d", len(sealed), lim.MaxSealedSize())
	}
	if err := CheckSealed(sealed, lim); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed, ids[0], lim); err != nil {
		t.Fatal(err)
	}
	huge := Limits{MaxPlaintext: math.MaxInt, MaxRecipients: 1024}
	if huge.MaxSealedSize() < int64(math.MaxInt32) {
		t.Fatalf("an enormous limit gave the bound %d", huge.MaxSealedSize())
	}
}
