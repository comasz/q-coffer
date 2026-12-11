package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// shareErrors are all the errors Split, Combine and the share parser can return.
// Like the others they are constants, so none can hold the secret or a share.
var shareErrors = []error{
	ErrBadSplit, ErrTooLarge, ErrMalformedShare, ErrUnsupportedFormat, ErrNoShare,
	ErrNotEnoughShares, ErrMismatchedShares, ErrDuplicateShare, ErrInconsistentShares,
	ErrSplitFailed, ErrCombineFailed,
}

// requireShareError fails unless err is exactly one of shareErrors, compared by
// value and not with errors.Is, because a wrapped error could carry extra text.
func requireShareError(tb testing.TB, err error) {
	tb.Helper()
	if !slices.Contains(shareErrors, err) {
		tb.Fatalf("error is not one of the package's own error values: %T", err)
	}
}

// requireError fails unless err is exactly want.
func requireError(tb testing.TB, what string, err, want error) {
	tb.Helper()
	if err != want { //nolint:errorlint // the error must be the constant itself, not one that wraps it
		tb.Fatalf("%s: got %v, want %v", what, err, want)
	}
	requireShareError(tb, err)
}

func mustSplit(tb testing.TB, secret []byte, threshold, shares int) []*Share {
	tb.Helper()
	out, err := Split(secret, threshold, shares)
	if err != nil {
		tb.Fatalf("Split(%d bytes, %d, %d): %v", len(secret), threshold, shares, err)
	}
	return out
}

func mustCombine(tb testing.TB, shares []*Share) []byte {
	tb.Helper()
	secret, err := Combine(shares)
	if err != nil {
		tb.Fatalf("Combine: %v", err)
	}
	return secret
}

func mustExportShare(tb testing.TB, s *Share) []byte {
	tb.Helper()
	b, err := s.Export()
	if err != nil {
		tb.Fatalf("Export: %v", err)
	}
	return b
}

// forgeShare returns a share made from s with its bytes changed by edit. The
// result must still be a share that ParseShare accepts, which is what a person
// who changes a stored share without breaking its shape would have.
func forgeShare(tb testing.TB, s *Share, edit func(b []byte)) *Share {
	tb.Helper()
	b := mustExportShare(tb, s)
	edit(b)
	forged, err := ParseShare(b)
	if err != nil {
		tb.Fatalf("the forged share was refused: %v", err)
	}
	return forged
}

// at returns the items at the given places.
func at[T any](all []T, places []int) []T {
	out := make([]T, len(places))
	for i, p := range places {
		out[i] = all[p]
	}
	return out
}

// setOf returns the random identifier of the split that an exported share is from.
func setOf(exported []byte) []byte { return exported[headerLen+3 : shareHeaderLen] }

// bodyOf returns the library's part of a share: the values, then x.
func bodyOf(tb testing.TB, s *Share) []byte {
	tb.Helper()
	return mustExportShare(tb, s)[shareHeaderLen:]
}

func TestSplitAndCombineEveryShape(t *testing.T) {
	secret := []byte(fakeSecret)
	for threshold := 2; threshold <= maxShares; threshold++ {
		for n := threshold; n <= maxShares; n++ {
			shares := mustSplit(t, secret, threshold, n)
			if len(shares) != n {
				t.Fatalf("%d-of-%d made %d shares", threshold, n, len(shares))
			}
			for i, s := range shares {
				if s.Threshold() != threshold {
					t.Fatalf("%d-of-%d: share %d says threshold %d", threshold, n, i, s.Threshold())
				}
				if got, want := len(mustExportShare(t, s)), len(secret)+shareHeaderLen+shareTagLen; got != want {
					t.Fatalf("%d-of-%d: share %d is %d bytes, want %d", threshold, n, i, got, want)
				}
			}
			// The first and the last threshold of the shares, and all of them.
			for name, chosen := range map[string][]*Share{
				"first": shares[:threshold], "last": shares[n-threshold:], "all": shares,
			} {
				if got := mustCombine(t, chosen); !bytes.Equal(got, secret) {
					t.Fatalf("%d-of-%d, %s shares: wrong secret", threshold, n, name)
				}
			}
			// Every share short of the threshold is refused, so no count of shares
			// below it can slip through for any shape.
			if _, err := Combine(shares[:threshold-1]); err != ErrNotEnoughShares { //nolint:errorlint // constants
				t.Fatalf("%d-of-%d: %d shares gave %v", threshold, n, threshold-1, err)
			}
			for _, s := range shares {
				s.Destroy()
			}
		}
	}
}

func TestEverySubsetOfSharesCombines(t *testing.T) {
	secret := []byte(fakeSecret)
	for _, shape := range []struct{ threshold, n int }{{2, 2}, {2, 3}, {3, 3}, {2, 4}, {3, 4}, {3, 5}, {4, 6}} {
		shares := mustSplit(t, secret, shape.threshold, shape.n)
		for k := 1; k <= shape.n; k++ {
			subsets(shape.n, k, func(chosen []int) {
				got, err := Combine(at(shares, chosen))
				if k < shape.threshold {
					requireError(t, fmt.Sprintf("%d-of-%d with %v", shape.threshold, shape.n, chosen), err, ErrNotEnoughShares)
					return
				}
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("%d-of-%d with %v: %v", shape.threshold, shape.n, chosen, err)
				}
			})
		}
	}
}

func TestCombineDoesNotDependOnTheOrder(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 3, 4)
	count := 0
	var permute func(chosen []int, rest []int)
	permute = func(chosen, rest []int) {
		if len(chosen) == 4 {
			count++
			if got := mustCombine(t, at(shares, chosen)); !bytes.Equal(got, secret) {
				t.Fatalf("order %v gave the wrong secret", chosen)
			}
			return
		}
		for i, r := range rest {
			next := slices.Concat(rest[:i], rest[i+1:])
			permute(append(slices.Clone(chosen), r), next)
		}
	}
	permute(nil, []int{0, 1, 2, 3})
	if count != 24 {
		t.Fatalf("tried %d orders", count)
	}
}

func TestSplitSecretsOfEverySize(t *testing.T) {
	for _, size := range []int{minSplitSecret, minSplitSecret + 1, 31, 32, 33, 77, 255, 256, 257, 1023, maxSplitSecret} {
		secret := patterned(size)
		shares := mustSplit(t, secret, 2, 3)
		if got := mustCombine(t, shares[1:]); !bytes.Equal(got, secret) {
			t.Fatalf("a secret of %d bytes did not come back", size)
		}
	}
	// Secrets that are all one value, which a scheme that mixed values up would
	// give away.
	for _, fill := range []byte{0x00, 0x01, 0x80, 0xff} {
		secret := bytes.Repeat([]byte{fill}, 32)
		shares := mustSplit(t, secret, 2, 2)
		if got := mustCombine(t, shares); !bytes.Equal(got, secret) {
			t.Fatalf("a secret of 32 bytes of %#x did not come back", fill)
		}
	}
}

func TestSplitRefusals(t *testing.T) {
	secret := []byte(fakeSecret)
	tests := []struct {
		name              string
		secret            []byte
		threshold, shares int
		want              error
	}{
		{"nothing to split", nil, 2, 3, ErrBadSplit},
		{"an empty secret", []byte{}, 2, 3, ErrBadSplit},
		{"a secret of one byte", []byte{'x'}, 2, 3, ErrBadSplit},
		{"a secret one byte too short", make([]byte, minSplitSecret-1), 2, 3, ErrBadSplit},
		{"threshold zero", secret, 0, 3, ErrBadSplit},
		{"threshold one", secret, 1, 3, ErrBadSplit},
		{"a negative threshold", secret, -2, 3, ErrBadSplit},
		{"one share", secret, 1, 1, ErrBadSplit},
		{"no shares", secret, 0, 0, ErrBadSplit},
		{"more needed than made", secret, 3, 2, ErrBadSplit},
		{"too many shares", secret, 2, maxShares + 1, ErrBadSplit},
		{"255 shares", secret, 2, 255, ErrBadSplit},
		{"256 shares", secret, 2, 256, ErrBadSplit},
		{"a huge number of shares", secret, 2, math.MaxInt, ErrBadSplit},
		{"a huge threshold", secret, math.MaxInt, math.MaxInt, ErrBadSplit},
		{"the smallest number", secret, math.MinInt, math.MinInt, ErrBadSplit},
		{"a secret one byte too large", make([]byte, maxSplitSecret+1), 2, 3, ErrTooLarge},
		{"a very large secret", make([]byte, 1<<20), 2, 3, ErrTooLarge},
		// The shape is judged first, so a program with both wrong is told about the
		// shape, which is the mistake of the program.
		{"a bad shape and a large secret", make([]byte, maxSplitSecret+1), 1, 1, ErrBadSplit},
	}
	for _, tc := range tests {
		got, err := Split(tc.secret, tc.threshold, tc.shares)
		requireError(t, tc.name, err, tc.want)
		if got != nil {
			t.Fatalf("%s: shares were returned with the error", tc.name)
		}
	}
}

func TestSplitIsFreshEveryTime(t *testing.T) {
	secret := []byte(fakeSecret)
	a := mustSplit(t, secret, 2, 3)
	b := mustSplit(t, secret, 2, 3)
	if bytes.Equal(setOf(mustExportShare(t, a[0])), setOf(mustExportShare(t, b[0]))) {
		t.Fatal("two splits have the same identifier")
	}
	for i := range a {
		for j := range b {
			if bytes.Equal(bodyOf(t, a[i]), bodyOf(t, b[j])) {
				t.Fatalf("share %d of one split equals share %d of another", i, j)
			}
		}
	}
}

func TestSharesOfOneSplitAgreeOnTheirHeader(t *testing.T) {
	shares := mustSplit(t, patterned(40), 3, 5)
	first := mustExportShare(t, shares[0])
	xs := map[byte]bool{}
	bodies := map[string]bool{}
	for i, s := range shares {
		b := mustExportShare(t, s)
		if !bytes.Equal(b[:shareHeaderLen], first[:shareHeaderLen]) {
			t.Fatalf("share %d has another header", i)
		}
		if b[0] != formatV1 || b[1] != algShamirGF256 || b[2] != 3 {
			t.Fatalf("share %d starts %v", i, b[:3])
		}
		x := b[len(b)-1]
		if x == 0 || xs[x] {
			t.Fatalf("share %d has x %d, which is zero or taken", i, x)
		}
		xs[x] = true
		bodies[string(b[shareHeaderLen:])] = true
	}
	if len(bodies) != len(shares) {
		t.Fatal("two shares have the same body")
	}
}

func TestSplitNeitherChangesNorKeepsTheSecret(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3)
	if !bytes.Equal(secret, []byte(fakeSecret)) {
		t.Fatal("Split changed the secret it was given")
	}
	// Erasing the secret afterwards, as callers must, leaves the shares as they
	// were, so they hold no reference to it.
	clear(secret)
	if got := mustCombine(t, shares[:2]); !bytes.Equal(got, []byte(fakeSecret)) {
		t.Fatal("the shares changed when the secret was erased")
	}
}

func TestCombineLeavesTheSharesAloneAndReturnsItsOwnMemory(t *testing.T) {
	shares := mustSplit(t, []byte(fakeSecret), 2, 3)
	before := make([][]byte, len(shares))
	for i, s := range shares {
		before[i] = mustExportShare(t, s)
	}
	got := mustCombine(t, shares)
	clear(got)
	for i, s := range shares {
		if !bytes.Equal(mustExportShare(t, s), before[i]) {
			t.Fatalf("share %d changed", i)
		}
	}
	// And they can be used again.
	if again := mustCombine(t, shares[1:]); !bytes.Equal(again, []byte(fakeSecret)) {
		t.Fatal("the shares gave another answer the second time")
	}
}

func TestCombineRefusals(t *testing.T) {
	secret := []byte(fakeSecret)
	a := mustSplit(t, secret, 2, 3)
	b := mustSplit(t, secret, 2, 3)
	triple := mustSplit(t, secret, 3, 5)
	destroyed := mustSplit(t, secret, 2, 2)
	destroyed[1].Destroy()
	longer := mustSplit(t, append(bytes.Clone(secret), 'x'), 2, 3)

	// A share made like a real one with one thing changed.
	otherSplit := forgeShare(t, a[1], func(x []byte) { x[headerLen+3] ^= 1 })
	otherThreshold := forgeShare(t, a[1], func(x []byte) { x[headerLen] = 3 })
	copyOfFirst, err := ParseShare(mustExportShare(t, a[0]))
	if err != nil {
		t.Fatal(err)
	}
	// A share of the same split that claims a secret one byte longer, with one
	// more value: it is a share on its own, and not one that fits the others.
	resized := func() *Share {
		b := mustExportShare(t, a[1])
		b = append(b[:len(b)-1], 0x5a, b[len(b)-1])
		binary.BigEndian.PutUint16(b[headerLen+1:], uint16(len(secret)+1)) //nolint:gosec // 29
		s, err := ParseShare(b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}()

	tests := []struct {
		name   string
		shares []*Share
		want   error
	}{
		{"nil", nil, ErrNotEnoughShares},
		{"an empty list", []*Share{}, ErrNotEnoughShares},
		{"one share of two needed", a[:1], ErrNotEnoughShares},
		{"two shares of three needed", triple[:2], ErrNotEnoughShares},
		{"the same share twice", []*Share{a[0], a[0]}, ErrDuplicateShare},
		{"a copy of a share", []*Share{a[0], copyOfFirst}, ErrDuplicateShare},
		{"the same share three times of three needed", []*Share{triple[0], triple[0], triple[0]}, ErrDuplicateShare},
		{"a duplicate among enough", []*Share{a[0], a[1], a[0]}, ErrDuplicateShare},
		{"shares of two splits", []*Share{a[0], b[1]}, ErrMismatchedShares},
		{"a share whose split identifier changed", []*Share{a[0], otherSplit}, ErrMismatchedShares},
		{"a share whose threshold changed", []*Share{a[0], otherThreshold}, ErrMismatchedShares},
		{"shares of different thresholds", []*Share{a[0], triple[1], triple[2]}, ErrMismatchedShares},
		{"shares of different sizes", []*Share{a[0], longer[1]}, ErrMismatchedShares},
		{"shares of one split of different sizes", []*Share{a[0], resized}, ErrMismatchedShares},
		{"a nil share", []*Share{a[0], nil}, ErrNoShare},
		{"only a nil share", []*Share{nil}, ErrNoShare},
		{"the zero share", []*Share{a[0], {}}, ErrNoShare},
		{"a destroyed share", destroyed, ErrNoShare},
		{"more shares than any split makes", slices.Repeat([]*Share{a[0]}, maxShares+1), ErrMismatchedShares},
	}
	for _, tc := range tests {
		got, err := Combine(tc.shares)
		requireError(t, tc.name, err, tc.want)
		if got != nil {
			t.Fatalf("%s: a secret was returned with the error", tc.name)
		}
	}
}

// With more shares than the threshold, every one of them is checked. A change to
// any share is noticed wherever it sits in the list.
func TestCombineChecksTheSharesItDoesNotNeed(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 4)
	for which := range shares {
		for _, place := range []int{0, 5, len(secret) - 1} { // inside the values
			changed := slices.Clone(shares)
			changed[which] = forgeShare(t, shares[which], func(b []byte) { b[shareHeaderLen+place] ^= 0x20 })
			got, err := Combine(changed)
			requireError(t, fmt.Sprintf("share %d changed at byte %d", which, place), err, ErrInconsistentShares)
			if got != nil {
				t.Fatal("a secret was returned with the error")
			}
		}
	}
	// And a share that is exactly as good as the others is no problem.
	if got := mustCombine(t, shares); !bytes.Equal(got, secret) {
		t.Fatal("four good shares gave the wrong secret")
	}
}

// What cannot be noticed. With exactly the threshold number of shares, any shares
// at all lead to some secret, and a changed share gives a wrong one and no error.
// The documentation says so, and this test keeps it true: a caller who relies on
// Combine to notice would be wrong, so the caller must check the result.
func TestCombineCannotNoticeAChangedShareWhenNoneIsToSpare(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3)
	changed := forgeShare(t, shares[1], func(b []byte) { b[shareHeaderLen+3] ^= 0x01 })
	got, err := Combine([]*Share{shares[0], changed})
	if err != nil {
		t.Fatalf("the change was noticed (%v): the documentation must now say how", err)
	}
	if bytes.Equal(got, secret) || len(got) != len(secret) {
		t.Fatal("a changed share gave the secret, or an answer of the wrong size")
	}
	// The change is confined to one byte of the answer, which shows what is going on:
	// each byte of the secret has a polynomial of its own.
	diff := 0
	for i := range got {
		if got[i] != secret[i] {
			diff++
		}
	}
	if diff != 1 {
		t.Fatalf("%d bytes of the answer differ, want exactly 1", diff)
	}
}

// Combine takes copies and holds no lock while the library works: a share that is
// destroyed from inside the library call neither deadlocks it nor changes its
// answer.
func TestCombineHoldsNoLockWhileTheLibraryRuns(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3)
	lib := &fakeLibrary{}
	lib.combine = func(parts [][]byte) ([]byte, error) {
		for _, s := range shares {
			s.Destroy()
		}
		return shamirGF256{}.Combine(parts)
	}
	done := make(chan struct{})
	var got []byte
	var err error
	go func() {
		defer close(done)
		got, err = combine(lib, shares)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Combine did not return: a lock is held while the library runs")
	}
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("a share destroyed meanwhile changed the answer: %v", err)
	}
	for _, s := range shares {
		if s.held() {
			t.Fatal("the shares were not destroyed")
		}
	}
}

func TestSplitAndCombineAreSafeForConcurrentUse(t *testing.T) {
	secret := []byte(fakeSecret)
	shared := mustSplit(t, secret, 2, 3)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			// Failures are reported with Error: these run outside the test's own
			// goroutine, where the helpers that stop the test cannot be used.
			for range 4 {
				mine, err := Split(secret, 2, 3)
				if err != nil {
					t.Errorf("a concurrent Split failed: %v", err)
					return
				}
				if got, err := Combine(mine[1:]); err != nil || !bytes.Equal(got, secret) {
					t.Errorf("a concurrent split gave the wrong secret: %v", err)
				}
				// Many readers of one set of shares at once, while it is destroyed.
				if got, err := Combine(shared); err == nil && !bytes.Equal(got, secret) {
					t.Error("a concurrent Combine gave the wrong secret")
				} else if err != nil && err != ErrNoShare { //nolint:errorlint // constants
					t.Errorf("a concurrent Combine failed with %v", err)
				}
				_, _ = shared[0].Export()
				_ = shared[1].Threshold()
				_ = shared[2].String()
			}
		})
	}
	wg.Go(func() {
		time.Sleep(time.Millisecond)
		for _, s := range shared {
			s.Destroy()
		}
	})
	wg.Wait()
}

func TestTheNumberInTheErrorIsTheLimit(t *testing.T) {
	// Errors are constants, so a number in one is written out by hand. It must
	// say what the code does.
	if !bytes.Contains([]byte(ErrBadSplit.Error()), []byte("at most "+strconv.Itoa(maxShares)+" ")) {
		t.Fatalf("ErrBadSplit does not name the limit of %d shares: %q", maxShares, ErrBadSplit)
	}
	if maxShares > 255 {
		t.Fatal("an x coordinate is one byte, so no split can have more than 255 shares")
	}
}

// ---- A library that misbehaves ----

// fakeLibrary stands in for the secret sharing library. Whatever it does not
// override is the real library's, and it records what it was given and what it
// returned, so that a test can look for anything left behind in memory.
type fakeLibrary struct {
	split   func(secret []byte, parts, threshold int) ([][]byte, error)
	combine func(parts [][]byte) ([]byte, error)

	mu       sync.Mutex
	returned [][]byte // everything handed out, to be checked for erasure
	given    [][]byte // everything handed in by Combine, likewise
	seen     [][]byte // what the given slices held at the time
}

func (f *fakeLibrary) Split(secret []byte, parts, threshold int) ([][]byte, error) {
	out, err := f.splitter()(secret, parts, threshold)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.returned = append(f.returned, out...)
	return out, err
}

func (f *fakeLibrary) Combine(parts [][]byte) ([]byte, error) {
	f.mu.Lock()
	for _, p := range parts {
		f.given = append(f.given, p)
		f.seen = append(f.seen, bytes.Clone(p))
	}
	f.mu.Unlock()
	out, err := f.combiner()(parts)
	f.mu.Lock()
	defer f.mu.Unlock()
	if out != nil {
		f.returned = append(f.returned, out)
	}
	return out, err
}

func (f *fakeLibrary) splitter() func([]byte, int, int) ([][]byte, error) {
	if f.split != nil {
		return f.split
	}
	return shamirGF256{}.Split
}

func (f *fakeLibrary) combiner() func([][]byte) ([]byte, error) {
	if f.combine != nil {
		return f.combine
	}
	return shamirGF256{}.Combine
}

// requireErased fails unless every slice the library handed out and was given has
// been wiped, and what it was given held something to begin with (or the check
// would pass for a reason that means nothing).
func (f *fakeLibrary) requireErased(tb testing.TB, what string, kept ...[]byte) {
	tb.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, s := range f.returned {
		if slices.ContainsFunc(kept, func(k []byte) bool { return len(k) > 0 && len(s) > 0 && &k[0] == &s[0] }) {
			continue // handed on to the caller on purpose
		}
		if !isZero(s) {
			tb.Fatalf("%s: slice %d that the library returned was not erased", what, i)
		}
	}
	for i, s := range f.given {
		if isZero(f.seen[i]) {
			tb.Fatalf("%s: what the library was given (%d) held nothing", what, i)
		}
		if !isZero(s) {
			tb.Fatalf("%s: slice %d that the library was given was not erased", what, i)
		}
	}
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

var errFault = errors.New("a fault inside the library")

func TestSplitNeverHandsOutSharesTheLibraryGotWrong(t *testing.T) {
	secret := []byte(fakeSecret)
	genuine := shamirGF256{}

	// Each case is asked for threshold of n shares, and the library gets it wrong
	// in the way the name says. The tests of the library show that it does what is
	// asked, so every one of these has to be caught here.
	type splitFunc = func(secret []byte, parts, threshold int) ([][]byte, error)
	edited := func(edit func(parts [][]byte)) splitFunc {
		return func(secret []byte, parts, threshold int) ([][]byte, error) {
			out, err := genuine.Split(secret, parts, threshold)
			edit(out)
			return out, err
		}
	}
	otherShape := func(parts, threshold int) splitFunc {
		return func(secret []byte, _, _ int) ([][]byte, error) {
			return genuine.Split(secret, parts, threshold)
		}
	}
	last := func(p []byte) int { return len(p) - 1 }

	tests := []struct {
		name         string
		threshold, n int
		lib          splitFunc
	}{
		{"an error", 2, 3, func([]byte, int, int) ([][]byte, error) { return nil, errFault }},
		{"the library's own stop", 2, 3, func([]byte, int, int) ([][]byte, error) { return nil, errLibraryStopped }},
		{"nothing", 2, 3, func([]byte, int, int) ([][]byte, error) { return nil, nil }},
		{"an error with shares", 2, 3, func(s []byte, p, th int) ([][]byte, error) {
			out, _ := genuine.Split(s, p, th)
			return out, errFault
		}},
		{"one share too few", 2, 3, otherShape(2, 2)},
		{"one share too many", 2, 3, otherShape(4, 2)},
		{"a share one byte short", 2, 3, edited(func(p [][]byte) { p[1] = p[1][:len(p[1])-1] })},
		{"a share one byte long", 2, 3, edited(func(p [][]byte) { p[1] = append(p[1], 7) })},
		{"an empty share", 2, 3, edited(func(p [][]byte) { p[2] = nil })},
		{"a share at x = 0", 2, 3, edited(func(p [][]byte) { p[0][last(p[0])] = 0 })},
		{"a share at x = 0, none to spare", 2, 2, edited(func(p [][]byte) { p[1][last(p[1])] = 0 })},
		{"two shares with one x", 2, 3, edited(func(p [][]byte) { p[1][last(p[1])] = p[0][last(p[0])] })},
		{"a changed value, one to spare", 2, 3, edited(func(p [][]byte) { p[0][2] ^= 0x10 })},
		{"a changed value, none to spare", 2, 2, edited(func(p [][]byte) { p[1][2] ^= 0x10 })},
		{"a changed value, two to spare", 3, 5, edited(func(p [][]byte) { p[4][2] ^= 0x10 })},
		{"a changed x", 2, 3, edited(func(p [][]byte) { p[2][last(p[2])] ^= 0x55 })},
		{"shares that need three, not two", 2, 3, otherShape(3, 3)},
		{"shares that need two, not three", 3, 3, otherShape(3, 2)},
		{"shares that need two, not four", 4, 5, otherShape(5, 2)},
		{"shares that need three, not four", 4, 4, otherShape(4, 3)},
		{"shares that are the secret itself", 2, 3, func(s []byte, p, th int) ([][]byte, error) {
			out := make([][]byte, p)
			for i := range out {
				out[i] = append(bytes.Clone(s), byte(i+1))
			}
			return out, nil
		}},
		{"shares of another secret", 2, 3, func(s []byte, p, th int) ([][]byte, error) {
			return genuine.Split(bytes.Repeat([]byte{'z'}, len(s)), p, th)
		}},
		{"shares of a longer secret", 2, 3, func(s []byte, p, th int) ([][]byte, error) {
			return genuine.Split(append(bytes.Clone(s), 'z'), p, th)
		}},
		{"shares of a shorter secret", 2, 3, func(s []byte, p, th int) ([][]byte, error) {
			return genuine.Split(s[:len(s)-1], p, th)
		}},
	}
	for _, tc := range tests {
		lib := &fakeLibrary{split: tc.lib}
		got, err := split(lib, secret, tc.threshold, tc.n)
		requireError(t, tc.name, err, ErrSplitFailed)
		if got != nil {
			t.Fatalf("%s: shares were handed out", tc.name)
		}
		lib.requireErased(t, tc.name)
		if !bytes.Equal(secret, []byte(fakeSecret)) {
			t.Fatalf("%s: the secret was changed", tc.name)
		}
	}
}

// The check that fewer shares than the threshold do not give the secret asks the
// library to combine fewer shares than it was made for. A library that cannot, or
// will not, is a library whose answer is not known, so nothing is handed out.
func TestSplitFailsClosedWhenTheLibraryWillNotCombineFewShares(t *testing.T) {
	secret := []byte(fakeSecret)
	genuine := shamirGF256{}
	for _, threshold := range []int{3, 4, 5} {
		lib := &fakeLibrary{combine: func(parts [][]byte) ([]byte, error) {
			if len(parts) < threshold {
				return nil, errFault
			}
			return genuine.Combine(parts)
		}}
		got, err := split(lib, secret, threshold, threshold)
		requireError(t, fmt.Sprintf("threshold %d", threshold), err, ErrSplitFailed)
		if got != nil {
			t.Fatal("shares were handed out")
		}
		lib.requireErased(t, "a library that will not combine few shares")
	}
}

func TestSplitErasesTheLibrarysCopiesWhenItSucceeds(t *testing.T) {
	secret := []byte(fakeSecret)
	lib := &fakeLibrary{}
	shares, err := split(lib, secret, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	lib.requireErased(t, "a good split")
	if len(lib.returned) == 0 {
		t.Fatal("the fake library recorded nothing")
	}
	// The shares themselves are not erased, and are right.
	if got := mustCombine(t, shares[:2]); !bytes.Equal(got, secret) {
		t.Fatal("the shares made through the fake library do not give the secret")
	}
}

func TestCombineNeverReturnsWhatTheLibraryGotWrong(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3) // two needed, so the third is checked
	genuine := shamirGF256{}
	calls := func(f func(call int, parts [][]byte) ([]byte, error)) func([][]byte) ([]byte, error) {
		n := 0
		return func(parts [][]byte) ([]byte, error) {
			n++
			return f(n, parts)
		}
	}
	tests := []struct {
		name string
		lib  func([][]byte) ([]byte, error)
		want error
	}{
		{"an error at the first call", func([][]byte) ([]byte, error) { return nil, errFault }, ErrCombineFailed},
		{"the library's own stop", func([][]byte) ([]byte, error) { return nil, errLibraryStopped }, ErrCombineFailed},
		{"an answer that is too short", func(p [][]byte) ([]byte, error) { return make([]byte, len(secret)-1), nil }, ErrCombineFailed},
		{"an answer that is too long", func(p [][]byte) ([]byte, error) { return make([]byte, len(secret)+1), nil }, ErrCombineFailed},
		{"no answer and no error", func(p [][]byte) ([]byte, error) { return nil, nil }, ErrCombineFailed},
		{"an answer with an error", func(p [][]byte) ([]byte, error) { return bytes.Clone(secret), errFault }, ErrCombineFailed},
		{"an error at the check", calls(func(n int, p [][]byte) ([]byte, error) {
			if n == 2 {
				return nil, errFault
			}
			return genuine.Combine(p)
		}), ErrCombineFailed},
		{"a good answer with an error at the check", calls(func(n int, p [][]byte) ([]byte, error) {
			out, err := genuine.Combine(p)
			if n == 2 {
				return out, errFault
			}
			return out, err
		}), ErrCombineFailed},
		{"another answer at the check", calls(func(n int, p [][]byte) ([]byte, error) {
			out, err := genuine.Combine(p)
			if n == 2 {
				out[0] ^= 1
			}
			return out, err
		}), ErrInconsistentShares},
		{"an answer of another size at the check", calls(func(n int, p [][]byte) ([]byte, error) {
			out, err := genuine.Combine(p)
			if n == 2 {
				out = out[:len(out)-1]
			}
			return out, err
		}), ErrInconsistentShares},
		{"no answer at the check", calls(func(n int, p [][]byte) ([]byte, error) {
			if n == 2 {
				return nil, nil
			}
			return genuine.Combine(p)
		}), ErrInconsistentShares},
	}
	for _, tc := range tests {
		lib := &fakeLibrary{combine: tc.lib}
		got, err := combine(lib, shares)
		requireError(t, tc.name, err, tc.want)
		if got != nil {
			t.Fatalf("%s: a secret was returned with the error", tc.name)
		}
		lib.requireErased(t, tc.name)
	}
}

func TestCombineErasesItsCopiesWhenItSucceeds(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 4)
	lib := &fakeLibrary{}
	got, err := combine(lib, shares)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("combine through the fake library: %v", err)
	}
	// The slice that is returned is the first answer, and it is the caller's.
	lib.requireErased(t, "a good combine", got)
	// Two shares for the answer, then one check of two shares for each of the two
	// shares that were not needed.
	if len(lib.given) != 2+2*2 {
		t.Fatalf("the library was given %d shares in all, want 6", len(lib.given))
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("the answer was erased")
	}
}
