package crypto

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// These tests are about the library, not about q-coffer's own code. They pin
// what the rest of the package relies on and what it guards against, so that a
// new version of the library that behaves differently is noticed here and not in
// a break-glass reveal.

var _ sharer = shamirGF256{}

// subsets calls f with every choice of k of the numbers 0 to n-1, in order.
func subsets(n, k int, f func(chosen []int)) {
	chosen := make([]int, 0, k)
	var walk func(from int)
	walk = func(from int) {
		if len(chosen) == k {
			f(chosen)
			return
		}
		for i := from; i < n; i++ {
			chosen = append(chosen, i)
			walk(i + 1)
			chosen = chosen[:len(chosen)-1]
		}
	}
	walk(0)
}

// pick returns the shares at the given places.
func pick(all [][]byte, places []int) [][]byte {
	out := make([][]byte, len(places))
	for i, p := range places {
		out[i] = all[p]
	}
	return out
}

func TestLibrarySplitAndCombineEveryShape(t *testing.T) {
	var lib shamirGF256
	secrets := map[string][]byte{
		"one byte":     {0x5a},
		"zeros":        make([]byte, 32),
		"a fake value": []byte(fakeSecret),
		"patterned":    patterned(77),
	}
	for _, shape := range []struct{ parts, threshold int }{
		{2, 2}, {3, 2}, {3, 3}, {4, 2}, {5, 3}, {6, 4}, {16, 2}, {16, 16},
	} {
		for name, secret := range secrets {
			shares, err := lib.Split(secret, shape.parts, shape.threshold)
			if err != nil {
				t.Fatalf("%d-of-%d, %s: %v", shape.threshold, shape.parts, name, err)
			}
			if len(shares) != shape.parts {
				t.Fatalf("%d-of-%d, %s: %d shares", shape.threshold, shape.parts, name, len(shares))
			}
			seen := map[byte]bool{}
			for _, s := range shares {
				if len(s) != len(secret)+1 {
					t.Fatalf("%d-of-%d, %s: a share is %d bytes for a %d-byte secret", shape.threshold, shape.parts, name, len(s), len(secret))
				}
				// The last byte is the share's x coordinate. Zero would hand the
				// secret itself to whoever holds that share, and two equal ones
				// could not be told apart.
				x := s[len(s)-1]
				if x == 0 || seen[x] {
					t.Fatalf("%d-of-%d, %s: x coordinate %d is zero or repeated", shape.threshold, shape.parts, name, x)
				}
				seen[x] = true
			}
			// Every choice of exactly the threshold gives the secret back, and so
			// does every larger choice.
			for k := shape.threshold; k <= shape.parts; k++ {
				if shape.parts > 6 && k != shape.threshold && k != shape.parts {
					continue // the shapes with 16 shares would be thousands of choices
				}
				subsets(shape.parts, k, func(chosen []int) {
					got, err := lib.Combine(pick(shares, chosen))
					if err != nil || !bytes.Equal(got, secret) {
						t.Fatalf("%d-of-%d, %s: shares %v gave %v, %v", shape.threshold, shape.parts, name, chosen, got, err)
					}
				})
			}
		}
	}
}

func TestLibrarySplitLeavesTheSecretAndCombineLeavesTheSharesAlone(t *testing.T) {
	var lib shamirGF256
	secret := []byte(fakeSecret)
	before := bytes.Clone(secret)
	shares, err := lib.Split(secret, 4, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, before) {
		t.Fatal("Split changed the secret it was given")
	}
	saved := make([][]byte, len(shares))
	for i, s := range shares {
		saved[i] = bytes.Clone(s)
	}
	got, err := lib.Combine(shares[:3])
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Combine: %v, %v", got, err)
	}
	for i := range shares {
		if !bytes.Equal(shares[i], saved[i]) {
			t.Fatalf("Combine changed share %d", i)
		}
	}
	// The result is its own memory: wiping it leaves the shares as they were.
	clear(got)
	for i := range shares {
		if !bytes.Equal(shares[i], saved[i]) {
			t.Fatalf("share %d shares memory with the result", i)
		}
	}
}

// The AES field, GF(2^8) with the polynomial x^8+x^4+x^3+x+1, is the one the
// library works in. FIPS 197 section 4.2 prints products in it that nobody
// computed for this test, and they are enough to write down shares by hand:
// for the line y = s + 0x57*x, the share at x is s xor ({57} times {x}).
//
//	{57}*{01} = {57}   {57}*{02} = {ae}   {57}*{04} = {47}   {57}*{08} = {8e}
//	{57}*{10} = {07}   {57}*{13} = {fe}   {57}*{83} = {c1}
//
// If the library worked in another field, or laid its shares out differently
// from "the values, then x", none of these would combine to the secret.
var fipsPoints = []struct{ x, product byte }{
	{0x01, 0x57}, {0x02, 0xae}, {0x04, 0x47}, {0x08, 0x8e}, {0x10, 0x07}, {0x13, 0xfe}, {0x83, 0xc1},
}

// fipsShares writes down, by hand, the shares of secret that lie on the line
// whose slope is 0x57 for every byte.
func fipsShares(secret []byte) [][]byte {
	out := make([][]byte, len(fipsPoints))
	for i, p := range fipsPoints {
		share := make([]byte, 0, len(secret)+1)
		for _, b := range secret {
			share = append(share, b^p.product)
		}
		out[i] = append(share, p.x)
	}
	return out
}

func TestLibraryAgreesWithTheFieldFIPS197Prints(t *testing.T) {
	var lib shamirGF256
	for _, secret := range [][]byte{{0x00}, {0xff}, {0x00, 0x01, 0x5a, 0xff}, []byte(fakeSecret)} {
		shares := fipsShares(secret)
		for k := 2; k <= len(shares); k++ {
			subsets(len(shares), k, func(chosen []int) {
				got, err := lib.Combine(pick(shares, chosen))
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("the shares at %v gave %x, %v, want %x", chosen, got, err, secret)
				}
			})
		}
	}

	// The control: one product that is wrong by a single bit puts that share off
	// the line, and the answer is no longer the secret, so the test can fail.
	secret := []byte(fakeSecret)
	shares := fipsShares(secret)
	shares[1][0] ^= 0x01
	got, err := lib.Combine([][]byte{shares[0], shares[1]})
	if err != nil || bytes.Equal(got, secret) {
		t.Fatalf("a share that is off the line still gave the secret: %v", err)
	}
}

// Three things the library does not do, and the checks of this package exist
// for. Each test says what the library does today, so that a library that starts
// to check for itself is noticed, and the checks in this package are looked at
// again.
func TestLibraryDoesNotKnowTheThreshold(t *testing.T) {
	var lib shamirGF256
	secret := []byte(fakeSecret)
	shares, err := lib.Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	// Two shares of a 3-of-5 split give an answer, not an error, and it is wrong.
	got, err := lib.Combine(shares[:2])
	if err != nil {
		t.Fatalf("the library now refuses too few shares itself: %v", err)
	}
	if len(got) != len(secret) || bytes.Equal(got, secret) {
		t.Fatal("two shares of a 3-of-5 split gave the secret, or something of the wrong size")
	}
}

func TestLibraryAcceptsAShareWithXCoordinateZero(t *testing.T) {
	var lib shamirGF256
	secret := []byte(fakeSecret)
	shares, err := lib.Split(secret, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	// A share whose x is zero lies at the intercept, so its values are the secret
	// itself. Nobody holds such a share, but anybody can write one down, and
	// whoever hands over the other share of a pair can choose what comes out.
	chosen := []byte("an-answer-picked-by-the-forger!!")[:len(secret)]
	forged := append(bytes.Clone(chosen), 0)
	got, err := lib.Combine([][]byte{forged, shares[0]})
	if err != nil {
		t.Fatalf("the library now refuses a zero x coordinate itself: %v", err)
	}
	if !bytes.Equal(got, chosen) {
		t.Fatalf("a share at x = 0 did not decide the answer: got %x", got)
	}
}

func TestLibraryDoesNotKnowAChangedShare(t *testing.T) {
	var lib shamirGF256
	secret := []byte(fakeSecret)
	shares, err := lib.Split(secret, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	shares[1][3] ^= 0x40
	got, err := lib.Combine(shares)
	if err != nil {
		t.Fatalf("the library now notices a changed share itself: %v", err)
	}
	if bytes.Equal(got, secret) {
		t.Fatal("a changed share still gave the secret")
	}
	// Only the byte that was changed is wrong: nothing in the answer says so.
	if want := append(bytes.Clone(secret[:3]), secret[4:]...); !bytes.Equal(append(bytes.Clone(got[:3]), got[4:]...), want) {
		t.Fatal("a change to one byte of a share spread to the other bytes of the answer")
	}
}

func TestLibraryRefusesWhatItCanRefuse(t *testing.T) {
	var lib shamirGF256
	secret := []byte(fakeSecret)
	for name, call := range map[string]func() error{
		"split: one share":          func() error { _, err := lib.Split(secret, 1, 1); return err },
		"split: threshold one":      func() error { _, err := lib.Split(secret, 3, 1); return err },
		"split: threshold too high": func() error { _, err := lib.Split(secret, 2, 3); return err },
		"split: 256 shares":         func() error { _, err := lib.Split(secret, 256, 2); return err },
		"split: nothing":            func() error { _, err := lib.Split(nil, 3, 2); return err },
		"combine: nothing":          func() error { _, err := lib.Combine(nil); return err },
		"combine: one share":        func() error { _, err := lib.Combine([][]byte{{1, 2, 3}}); return err },
		"combine: two lengths":      func() error { _, err := lib.Combine([][]byte{{1, 2, 3}, {1, 2}}); return err },
		"combine: x repeated":       func() error { _, err := lib.Combine([][]byte{{1, 2, 3}, {4, 5, 3}}); return err },
		"combine: no values":        func() error { _, err := lib.Combine([][]byte{{1}, {2}}); return err },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGuardTurnsAPanicIntoAnError(t *testing.T) {
	got, err := guard(func() ([]byte, error) { panic("boom: test-value-not-a-real-secret") })
	if got != nil || !errors.Is(err, errLibraryStopped) {
		t.Fatalf("a panic gave %v, %v", got, err)
	}
	if err != errLibraryStopped { //nolint:errorlint // the error must be the constant itself, not one that wraps it
		t.Fatal("the error is not the constant")
	}

	// What does not panic passes through as it is.
	want := []byte{1, 2, 3}
	got, err = guard(func() ([]byte, error) { return want, nil })
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("a normal result was changed: %v, %v", got, err)
	}
	failure := errors.New("an ordinary error")
	if _, err = guard(func() (int, error) { return 7, failure }); err != failure { //nolint:errorlint // identity is the point
		t.Fatalf("an ordinary error was changed: %v", err)
	}
}

func TestWipeAllErasesEverythingAndToleratesNothing(t *testing.T) {
	a, b := []byte{1, 2, 3}, []byte{4, 5}
	wipeAll([][]byte{a, nil, b, {}})
	if !bytes.Equal(a, []byte{0, 0, 0}) || !bytes.Equal(b, []byte{0, 0}) {
		t.Fatalf("not erased: %v %v", a, b)
	}
	wipeAll(nil)
}
