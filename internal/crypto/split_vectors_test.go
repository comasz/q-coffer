package crypto

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"
)

// Shares are stored, so what they look like must not change: a share written by
// one version of q-coffer has to be read by every later one. These tests write the
// format down twice, from two sides. One split that Split made once is kept here,
// so that nothing about reading it can drift. And shares are written by hand, from
// the layout in the crypto spec and the products FIPS 197 prints, without Split.

// storedSplit is a 2-of-3 split of fakeSecret, as Split made it. The shares start
// with version 1, algorithm 1, threshold 2 and the size 0x001c (28), then the
// identifier of the split, which is the same in all three, then 28 values and x.
var storedSplit = [3]string{
	"010102001cf39c528b453f2753a47916af6608d534354fe57ae56688799aed4f745f24cb21970dbe3ea0ccf8be59130c4ec5",
	"010102001cf39c528b453f2753a47916af6608d534733414d0510239c9b3d28da3f3cb1daa854d22b60d4f8b22469db05197",
	"010102001cf39c528b453f2753a47916af6608d534291062dc0eadf3dbaf07f96d19ee0b2001f1b94f3f5f35b9cd8275daaf",
}

func storedShares(tb testing.TB) []*Share {
	tb.Helper()
	out := make([]*Share, len(storedSplit))
	for i, h := range storedSplit {
		raw, err := hex.DecodeString(h)
		if err != nil {
			tb.Fatal(err)
		}
		if out[i], err = ParseShare(raw); err != nil {
			tb.Fatalf("stored share %d: %v", i, err)
		}
	}
	return out
}

func TestAStoredSplitIsStillReadAndCombined(t *testing.T) {
	shares := storedShares(t)
	for i, s := range shares {
		if s.Threshold() != 2 {
			t.Fatalf("stored share %d says threshold %d", i, s.Threshold())
		}
		// It writes out as it was read.
		if got := hex.EncodeToString(mustExportShare(t, s)); got != storedSplit[i] {
			t.Fatalf("stored share %d is written out differently:\n got %s\nwant %s", i, got, storedSplit[i])
		}
	}
	subsets(3, 2, func(chosen []int) {
		if got := mustCombine(t, at(shares, chosen)); !bytes.Equal(got, []byte(fakeSecret)) {
			t.Fatalf("the stored shares %v gave %q", chosen, got)
		}
	})
	if got := mustCombine(t, shares); !bytes.Equal(got, []byte(fakeSecret)) {
		t.Fatal("all three stored shares gave the wrong secret")
	}
	// And the stored shares answer to every refusal like any other.
	if _, err := Combine(shares[:1]); err != ErrNotEnoughShares { //nolint:errorlint // constants
		t.Fatalf("one stored share: %v", err)
	}
	if _, err := Combine([]*Share{shares[0], shares[0]}); err != ErrDuplicateShare { //nolint:errorlint // constants
		t.Fatalf("a stored share twice: %v", err)
	}
}

// The layout, as the crypto spec gives it, written out byte by byte. The values of
// each share are the secret xor a product from FIPS 197 (see fipsPoints), so no
// code of this package, and none of the library's, had any part in making them.
func TestSharesWrittenByHandFromTheLayoutAreCombined(t *testing.T) {
	secret := []byte(fakeSecret)
	set := []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}

	for _, threshold := range []byte{2, 3, 7} {
		var shares []*Share
		for _, p := range fipsPoints { // seven points, all on one line
			raw := []byte{
				1,         // the format version
				1,         // the algorithm: Shamir's secret sharing over GF(2^8)
				threshold, // how many of the shares are needed
				0, 28,     // how many bytes the secret has, most significant byte first
			}
			raw = append(raw, set...) // the identifier of the split
			for _, b := range secret {
				raw = append(raw, b^p.product) // one value for each byte of the secret
			}
			raw = append(raw, p.x) // and the x coordinate

			s, err := ParseShare(raw)
			if err != nil {
				t.Fatalf("a share written by hand was refused: %v", err)
			}
			shares = append(shares, s)
		}
		for k := 1; k <= len(shares); k++ {
			subsets(len(shares), k, func(chosen []int) {
				got, err := Combine(at(shares, chosen))
				if k < int(threshold) {
					if err != ErrNotEnoughShares { //nolint:errorlint // constants
						t.Fatalf("threshold %d with %d shares: %v", threshold, k, err)
					}
					return
				}
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("threshold %d, shares %v: %q, %v", threshold, chosen, got, err)
				}
			})
		}
	}
}

// ---- What a share looks like to someone who holds only one ----

// chiSquare is the statistic of counts against a uniform spread over its cells.
func chiSquare(counts []int) float64 {
	total := 0
	for _, c := range counts {
		total += c
	}
	expected := float64(total) / float64(len(counts))
	var sum float64
	for _, c := range counts {
		d := float64(c) - expected
		sum += d * d / expected
	}
	return sum
}

// chiSquareSame is the statistic for two sets of counts being from one spread.
func chiSquareSame(a, b []int) float64 {
	var sum float64
	for i := range a {
		if a[i]+b[i] == 0 {
			continue
		}
		d := float64(a[i] - b[i])
		sum += d * d / float64(a[i]+b[i])
	}
	return sum
}

// chiSquareLimit is the value that the statistic of a fair spread over cells
// cells stays under, with a margin of twelve standard deviations. It is wide on
// purpose: a test that fails by chance is worse than none, and a share that is
// not noise misses this limit by a very large factor, not a small one.
func chiSquareLimit(cells int) float64 {
	dof := float64(cells - 1)
	return dof + 12*math.Sqrt(2*dof)
}

// histogramOfValues counts the values of the first share of a split of secret,
// over splits splits.
func histogramOfValues(t *testing.T, secret []byte, threshold, n, splits int, take func(shares []*Share) []int) []int {
	t.Helper()
	var counts []int
	for range splits {
		for _, cell := range take(mustSplit(t, secret, threshold, n)) {
			for len(counts) <= cell {
				counts = append(counts, 0)
			}
			counts[cell]++
		}
	}
	return counts
}

// A share of a 2-of-2 split is noise: its values are spread evenly over all 256
// possibilities, and it does not matter what the secret is. The counts are over
// the 1024 bytes of 40 splits, each byte with a polynomial of its own.
func TestOneShareOfTwoLooksLikeNoiseWhateverTheSecret(t *testing.T) {
	values := func(shares []*Share) []int {
		b := bodyOf(t, shares[0])
		out := make([]int, 0, maxSplitSecret)
		for _, v := range b[:len(b)-shareTagLen] {
			out = append(out, int(v))
		}
		return out
	}
	secrets := map[string][]byte{
		"all zeros": make([]byte, maxSplitSecret),
		"all ones":  bytes.Repeat([]byte{0xff}, maxSplitSecret),
		"patterned": patterned(maxSplitSecret),
	}
	histograms := map[string][]int{}
	limit := chiSquareLimit(256)
	for name, secret := range secrets {
		h := histogramOfValues(t, secret, 2, 2, 40, values)
		if len(h) != 256 {
			t.Fatalf("%s: values took %d different values, want 256", name, len(h))
		}
		if stat := chiSquare(h); stat > limit {
			t.Fatalf("%s: the values of one share are not evenly spread (%.0f, limit %.0f)", name, stat, limit)
		}
		histograms[name] = h
	}
	for _, pair := range [][2]string{{"all zeros", "all ones"}, {"all zeros", "patterned"}} {
		if stat := chiSquareSame(histograms[pair[0]], histograms[pair[1]]); stat > limit {
			t.Fatalf("one share of %s and of %s are told apart (%.0f, limit %.0f)", pair[0], pair[1], stat, limit)
		}
	}

	// The control: the test can tell noise from something that is not, so its
	// silence means something. The secret itself, all zeros, is as far from an even
	// spread as can be, and so is a share that was only the secret xor one constant.
	biased := make([]int, 256)
	biased[0] = 40 * maxSplitSecret // every value the same, in 256 cells
	if chiSquare(biased) < 100*limit {
		t.Fatal("the statistic does not notice a spread that is not even")
	}
	lopsided := make([]int, 256)
	for i := range lopsided {
		lopsided[i] = 160 + i/8 // a gentle slope from 160 up to 191, nothing like a gap
	}
	if chiSquare(lopsided) > limit {
		t.Fatal("the statistic is so tight that it would call a slight slope a failure")
	}
}

// Two shares of a 3-of-3 split are noise together: the pairs of their values are
// spread evenly, so two holders out of three learn nothing from comparing them.
// The pairs are counted by their high four bits each, 256 cells, over the 1024
// bytes of 60 splits, and all three pairs of shares come from the same splits.
func TestTwoSharesOfThreeLookLikeNoiseTogether(t *testing.T) {
	pairsOf := [][2]int{{0, 1}, {1, 2}, {0, 2}}
	histograms := func(secret []byte) [][]int {
		out := make([][]int, len(pairsOf))
		for k := range out {
			out[k] = make([]int, 256)
		}
		for range 60 {
			shares := mustSplit(t, secret, 3, 3)
			bodies := [][]byte{bodyOf(t, shares[0]), bodyOf(t, shares[1]), bodyOf(t, shares[2])}
			for k, pair := range pairsOf {
				x, y := bodies[pair[0]], bodies[pair[1]]
				for i := range maxSplitSecret {
					out[k][int(x[i]>>4)<<4|int(y[i]>>4)]++
				}
			}
		}
		return out
	}
	limit := chiSquareLimit(256)
	zeros := histograms(make([]byte, maxSplitSecret))
	ones := histograms(bytes.Repeat([]byte{0xff}, maxSplitSecret))
	for k, pair := range pairsOf {
		for name, h := range map[string][]int{"all zeros": zeros[k], "all ones": ones[k]} {
			if stat := chiSquare(h); stat > limit {
				t.Fatalf("shares %v, %s: the pairs of values are not evenly spread (%.0f, limit %.0f)", pair, name, stat, limit)
			}
		}
		if stat := chiSquareSame(zeros[k], ones[k]); stat > limit {
			t.Fatalf("shares %v: two shares of all zeros and of all ones are told apart (%.0f, limit %.0f)", pair, stat, limit)
		}
	}
}

// What is split does not show up in what is handed out: no run of eight bytes of
// the secret is in any share, in any of the shapes.
func TestNoShareContainsTheSecret(t *testing.T) {
	id := newTestIdentity(t)
	text, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	for _, shape := range []struct{ threshold, n int }{{2, 2}, {2, 3}, {3, 5}, {16, 16}} {
		for _, s := range mustSplit(t, text, shape.threshold, shape.n) {
			b := mustExportShare(t, s)
			for i := 0; i+8 <= len(text); i++ {
				if bytes.Contains(b, text[i:i+8]) {
					t.Fatalf("%d-of-%d: a share contains part of the secret (offset %d)", shape.threshold, shape.n, i)
				}
			}
		}
	}
}

// Two splits never get the same identifier, which is what keeps their shares from
// being mixed up.
func TestEverySplitHasItsOwnIdentifier(t *testing.T) {
	seen := map[string]bool{}
	secret := patterned(minSplitSecret)
	for range 500 {
		id := string(setOf(mustExportShare(t, mustSplit(t, secret, 2, 2)[0])))
		if seen[id] {
			t.Fatal("two splits have the same identifier")
		}
		seen[id] = true
	}
}
