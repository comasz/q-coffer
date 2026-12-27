package crypto

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

// These tests play the part of the people who could hold shares and want more
// than they were given: the server that keeps one share, a person who changes
// what is stored, and a program that mixes up what it was handed.

// ownErrors is every error this package returns, from any function.
func ownErrors() []error {
	return slices.Concat(knownErrors, sealErrors, signErrors, shareErrors)
}

func requireOwnError(tb testing.TB, err error) {
	tb.Helper()
	if !slices.Contains(ownErrors(), err) {
		tb.Fatalf("error is not one of the package's own error values: %T", err)
	}
}

// ---- One share, or too few, say nothing ----

// Given the shares below the threshold, every possible secret is just as likely as
// the real one. That is shown here exactly and not by counting: hold fixed the
// shares a forger has, let the one share they do not have take every value, and
// the answer takes every value, once. For any secret the forger might be
// guessing, there is a missing share that would make it so, and nothing they hold
// tells them which of the 256 it is.
func TestFewerSharesThanTheThresholdAreConsistentWithEverySecret(t *testing.T) {
	for _, shape := range []struct{ threshold, n int }{{2, 2}, {2, 3}, {3, 3}, {3, 5}, {4, 4}} {
		secret := patterned(32)
		shares := mustSplit(t, secret, shape.threshold, shape.n)
		held := shares[:shape.threshold-1] // what the forger has
		missing := shares[shape.threshold-1]
		for _, k := range []int{0, 7, 31} { // some of the bytes of the secret
			seen := map[byte]int{}
			for v := range 256 {
				guess := forgeShare(t, missing, func(b []byte) { b[shareHeaderLen+k] = byte(v) }) //nolint:gosec // range 256
				got, err := Combine(append(slices.Clone(held), guess))
				if err != nil {
					t.Fatalf("%d-of-%d: %v", shape.threshold, shape.n, err)
				}
				seen[got[k]]++
			}
			if len(seen) != 256 {
				t.Fatalf("%d-of-%d, byte %d: the answer took %d values for 256 guesses, so some secrets are ruled out by what the forger holds", shape.threshold, shape.n, k, len(seen))
			}
			for value, count := range seen {
				if count != 1 {
					t.Fatalf("%d-of-%d, byte %d: the answer %#x came %d times", shape.threshold, shape.n, k, value, count)
				}
			}
		}
	}
}

// A holder of one share who writes a share of their own gets an answer, and
// it is not the secret and not one they can choose: it moves with every value they
// write, and which value would give the secret depends on shares they do not hold.
func TestAShareWrittenByHandDoesNotGiveTheSecret(t *testing.T) {
	secret := patterned(32)
	shares := mustSplit(t, secret, 2, 3)
	held := shares[0]
	// The best guesses a forger has: their own share again, shifted or copied.
	for name, forged := range map[string]*Share{
		"a copy at another x": forgeShare(t, held, func(b []byte) { b[len(b)-1] ^= 0x80 }),
		"a copy at x = 1":     forgeShare(t, held, func(b []byte) { b[len(b)-1] = 1 }),
		"all zero values":     forgeShare(t, held, func(b []byte) { clear(b[shareHeaderLen : len(b)-1]) }),
		"all 0xff values":     forgeShare(t, held, func(b []byte) { copy(b[shareHeaderLen:len(b)-1], bytes.Repeat([]byte{0xff}, len(secret))) }),
		"the header as values": forgeShare(t, held, func(b []byte) {
			copy(b[shareHeaderLen:len(b)-1], b[:len(secret)])
		}),
	} {
		got, err := Combine([]*Share{held, forged})
		switch {
		case err == ErrDuplicateShare: //nolint:errorlint // constants
			continue // the same x: refused outright
		case err != nil:
			t.Fatalf("%s: %v", name, err)
		case bytes.Equal(got, secret):
			t.Fatalf("%s: a share written by hand gave the secret", name)
		}
	}
}

// ---- Shares of different splits ----

func TestSharesOfDifferentSplitsNeverCombine(t *testing.T) {
	secret := []byte(fakeSecret)
	for _, other := range map[string][]byte{"the same secret": secret, "another secret": patterned(len(secret))} {
		a := mustSplit(t, other, 2, 3)
		b := mustSplit(t, secret, 2, 3)
		for i := range a {
			for j := range b {
				got, err := Combine([]*Share{a[i], b[j]})
				requireError(t, fmt.Sprintf("share %d of one split and %d of another", i, j), err, ErrMismatchedShares)
				if got != nil {
					t.Fatal("a secret came out of shares of two splits")
				}
			}
		}
		// Mixed in with enough good ones, the stranger still spoils it, and says so.
		for _, mixed := range [][]*Share{{a[0], a[1], b[2]}, {b[2], a[0], a[1]}, {a[0], b[1], a[2]}} {
			_, err := Combine(mixed)
			requireError(t, "a share of another split among good ones", err, ErrMismatchedShares)
		}
	}
}

// What was split again leaves the old shares behind, on a server or in a backup.
// They go on working together, and never with the new ones.
func TestSplittingAgainLeavesOldSharesWorkingOnlyTogether(t *testing.T) {
	secret := []byte(fakeSecret)
	old := mustSplit(t, secret, 2, 3)
	renewed := mustSplit(t, secret, 2, 3)
	if got := mustCombine(t, old[1:]); !bytes.Equal(got, secret) {
		t.Fatal("old shares no longer combine with each other")
	}
	if got := mustCombine(t, renewed[:2]); !bytes.Equal(got, secret) {
		t.Fatal("new shares do not combine")
	}
	for i := range old {
		for j := range renewed {
			if _, err := Combine([]*Share{old[i], renewed[j]}); err != ErrMismatchedShares { //nolint:errorlint // constants
				t.Fatalf("old share %d and new share %d: %v", i, j, err)
			}
		}
	}
}

// ---- Changed shares ----

// A share with one bit changed anywhere, as a damaged disk or a person with an
// editor would make it. With a share to spare, nothing gets through: either the
// share is not a share, or the shares are refused together. This is for every bit
// of every one of the three shares of a 2-of-3 split, and for a secret of 28 bytes
// so that all of the header, the values and the x coordinate are there.
func TestEveryChangedBitIsNoticedWhenThereIsAShareToSpare(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3)
	refused := map[string]int{}
	for which := range shares {
		original := mustExportShare(t, shares[which])
		for i := range original {
			for bit := range 8 {
				b := bytes.Clone(original)
				b[i] ^= 1 << bit
				changed, err := ParseShare(b)
				if err != nil {
					requireShareError(t, err)
					refused["by the parser"]++
					continue
				}
				list := slices.Clone(shares)
				list[which] = changed
				got, err := Combine(list)
				if err == nil {
					t.Fatalf("share %d with byte %d bit %d changed was combined, and gave %v", which, i, bit, bytes.Equal(got, secret))
				}
				requireShareError(t, err)
				if got != nil {
					t.Fatal("a secret was returned with an error")
				}
				refused[err.Error()]++
			}
		}
	}
	// Every kind of refusal that has to happen did, so the test looked at all the
	// ways in. (A change that makes one x the same as another share's happens only by
	// chance, so that one has a test of its own below.)
	for _, want := range []string{"by the parser", ErrMismatchedShares.Error(), ErrInconsistentShares.Error()} {
		if refused[want] == 0 {
			t.Errorf("no change was ever refused with %q, so that path was not tested (%v)", want, refused)
		}
	}
}

// Two different shares at one x cannot be told apart by the library, and are
// refused whatever their values are, with or without shares to spare.
func TestTwoSharesAtOneXAreRefused(t *testing.T) {
	secret := []byte(fakeSecret)
	for _, n := range []int{2, 3, 4} {
		shares := mustSplit(t, secret, 2, n)
		x := mustExportShare(t, shares[0])
		sameX := forgeShare(t, shares[1], func(b []byte) { b[len(b)-1] = x[len(x)-1] })
		list := slices.Clone(shares)
		list[1] = sameX
		got, err := Combine(list)
		requireError(t, fmt.Sprintf("two shares at one x of %d", n), err, ErrDuplicateShare)
		if got != nil {
			t.Fatal("a secret was returned with the error")
		}
	}
}

// With no share to spare, the header is still all checked, and the values are not
// and cannot be. Nothing that is changed in a share gives the right secret, and
// nothing in the header gets through.
func TestAChangedShareNeverGivesTheRightSecretAndTheHeaderIsAlwaysChecked(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 2)
	original := mustExportShare(t, shares[1])
	silent := 0 // changes to the values that give a wrong secret and no error, as documented
	for i := range original {
		for bit := range 8 {
			b := bytes.Clone(original)
			b[i] ^= 1 << bit
			changed, err := ParseShare(b)
			if err != nil {
				requireShareError(t, err)
				continue
			}
			got, err := Combine([]*Share{shares[0], changed})
			switch {
			case err != nil:
				requireShareError(t, err)
			case i < shareHeaderLen:
				t.Fatalf("a change to byte %d of the header, bit %d, was combined", i, bit)
			case bytes.Equal(got, secret):
				t.Fatalf("a change to byte %d bit %d still gave the right secret", i, bit)
			default:
				silent++
			}
		}
	}
	// The values of the share, 28 bytes of 8 bits, are all silent changes, and so
	// are the x coordinates that are not zero or the other share's.
	if want := len(secret) * 8; silent < want {
		t.Fatalf("%d silent changes, at least %d expected: the documentation says changes to the values are not noticed", silent, want)
	}
}

// Values taken from another split and put under a good header: the shape is right,
// and only a share to spare notices.
func TestValuesFromAnotherSplitUnderAGoodHeader(t *testing.T) {
	secret := []byte(fakeSecret)
	shares := mustSplit(t, secret, 2, 3)
	stranger := mustSplit(t, secret, 2, 3)
	// Only the values come from the other split. The share keeps its own x
	// coordinate: a share's x is chosen at random, so one taken from another split
	// is, one time in about fifty, the x of a share that is already in the set, and
	// Combine then (rightly) says that a share was given twice instead.
	strangerBody := bodyOf(t, stranger[2])
	spliced := forgeShare(t, shares[2], func(b []byte) {
		copy(b[shareHeaderLen:len(b)-1], strangerBody[:len(strangerBody)-1])
	})

	if _, err := Combine([]*Share{shares[0], spliced}); err != nil {
		t.Fatalf("with none to spare the splice is not noticeable, and the answer is wrong: %v", err)
	}
	_, err := Combine([]*Share{shares[0], shares[1], spliced})
	requireError(t, "a spliced share and one to spare", err, ErrInconsistentShares)
}

// ---- Every header field has to agree, in every share ----

func TestEveryFieldOfTheHeaderMustAgree(t *testing.T) {
	a := mustSplit(t, []byte(fakeSecret), 2, 3)
	exported := mustExportShare(t, a[1])
	fields := map[string][2]int{ // first byte, last byte
		"version": {0, 1}, "algorithm": {1, 2}, "threshold": {headerLen, headerLen + 1},
		"size": {headerLen + 1, headerLen + 3}, "split": {headerLen + 3, shareHeaderLen},
	}
	for name, span := range fields {
		for i := span[0]; i < span[1]; i++ {
			for bit := range 8 {
				b := bytes.Clone(exported)
				b[i] ^= 1 << bit
				changed, err := ParseShare(b)
				if err != nil {
					requireShareError(t, err)
					continue // not a share at all
				}
				if _, err := Combine([]*Share{a[0], changed}); err == nil {
					t.Fatalf("a change to the %s, byte %d bit %d, was combined", name, i, bit)
				}
			}
		}
	}
}

// ---- Shares are not other things, and other things are not shares ----

func TestSharesAndOtherObjectsAreNeverTakenForEachOther(t *testing.T) {
	share := mustExportShare(t, mustSplit(t, []byte(fakeSecret), 2, 3)[0])
	key := newTestSigningKey(t)
	signature := mustSign(t, key, PurposeGrant, signedRecord)
	id := newTestIdentity(t)
	sealed := mustSeal(t, []byte(fakeSecret), id.Recipient())

	objects := map[string][]byte{
		"a share":                share,
		"a signing key":          mustExport(t, key),
		"a verifying key":        key.VerifyingKey().Bytes(),
		"a signature":            signature,
		"a sealed file":          sealed,
		"an identity":            []byte(exportString(t, id)),
		"a recipient":            []byte(id.Recipient().String()),
		"a verifying key (text)": []byte(key.VerifyingKey().String()),
		"nothing":                nil,
		"one byte":               {1},
		"the share, doubled":     append(bytes.Clone(share), share...),
	}
	parsers := map[string]func(b []byte) (ok bool, err error){
		"ParseShare":        func(b []byte) (bool, error) { s, err := ParseShare(b); return s != nil, err },
		"ParseSigningKey":   func(b []byte) (bool, error) { k, err := ParseSigningKey(b); return k != nil, err },
		"ParseVerifyingKey": func(b []byte) (bool, error) { k, err := ParseVerifyingKey(b); return !k.IsZero(), err },
		"ParseVerifyingKeyText": func(b []byte) (bool, error) {
			k, err := ParseVerifyingKeyText(string(b))
			return !k.IsZero(), err
		},
		"ParseIdentity":  func(b []byte) (bool, error) { i, err := ParseIdentity(b); return i != nil, err },
		"ParseRecipient": func(b []byte) (bool, error) { r, err := ParseRecipient(string(b)); return !r.IsZero(), err },
		"Verify": func(b []byte) (bool, error) {
			err := Verify(key.VerifyingKey(), PurposeGrant, signedRecord, b)
			return err == nil, err
		},
		"Open": func(b []byte) (bool, error) {
			p, err := Open(b, id, testLimits)
			return p != nil, err
		},
	}
	// The one parser each kind of object is for.
	owner := map[string]string{
		"a share": "ParseShare", "a signing key": "ParseSigningKey", "a verifying key": "ParseVerifyingKey",
		"a signature": "Verify", "a sealed file": "Open", "an identity": "ParseIdentity",
		"a recipient": "ParseRecipient", "a verifying key (text)": "ParseVerifyingKeyText",
	}
	for objectName, object := range objects {
		for parserName, parse := range parsers {
			ok, err := parse(bytes.Clone(object))
			if owner[objectName] == parserName {
				if !ok || err != nil {
					t.Fatalf("%s was not accepted by %s: %v", objectName, parserName, err)
				}
				continue
			}
			if ok || err == nil {
				t.Fatalf("%s was accepted by %s", objectName, parserName)
			}
			requireOwnError(t, err)
			assertNoSeedPart(t, fmt.Sprintf("the error of %s for %s", parserName, objectName), err.Error(), sharePart(share))
		}
	}
}

// ---- What a caller does with the answer ----

// This is how break glass uses it: split the text of an identity, combine two
// shares, and check what came out by reading it as an identity, comparing its
// public key with the one on record, and opening something with it. A wrong
// share cannot get through the first of those, which is what stands between a
// changed share and a wrong key.
func TestACallerChecksTheAnswerWithTheKeyItself(t *testing.T) {
	id := newTestIdentity(t)
	onRecord := id.Recipient()
	message := []byte(fakeSecret)
	sealed := mustSeal(t, message, onRecord)

	text, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	shares := mustSplit(t, text, 2, 3)
	clear(text)
	id.Destroy()

	// The honest case, with each pair of shares.
	subsets(3, 2, func(chosen []int) {
		answer := mustCombine(t, at(shares, chosen))
		defer clear(answer)
		got, err := ParseIdentity(answer)
		if err != nil {
			t.Fatalf("the shares %v did not give an identity: %v", chosen, err)
		}
		if got.Recipient() != onRecord {
			t.Fatalf("the shares %v gave another identity", chosen)
		}
		if opened := mustOpen(t, sealed, got); !bytes.Equal(opened, message) {
			t.Fatalf("the shares %v gave an identity that does not open the message", chosen)
		}
	})

	// A changed share, with no share to spare: no error from Combine, and the
	// answer is not an identity, for any bit of any value.
	original := mustExportShare(t, shares[1])
	noticed := 0
	for i := shareHeaderLen; i < len(original)-shareTagLen; i++ { // the values
		for bit := range 8 {
			b := bytes.Clone(original)
			b[i] ^= 1 << bit
			changed, err := ParseShare(b)
			if err != nil {
				t.Fatal(err)
			}
			answer, err := Combine([]*Share{shares[0], changed})
			if err != nil {
				t.Fatalf("Combine refused a change of the values: %v", err)
			}
			if got, err := ParseIdentity(answer); err == nil {
				t.Fatalf("a changed share gave an identity (%v) that the caller would have used", got.Recipient() == onRecord)
			}
			clear(answer)
			noticed++
		}
	}
	if noticed != 77*8 {
		t.Fatalf("looked at %d changes, want 77 bytes of 8 bits", noticed)
	}
}

// ---- Cost ----

// The most work there is: the most shares of the largest secret. It is bounded,
// and quick enough that shares from somewhere untrusted cannot tie anything up.
func TestTheMostWorkThereIsIsSmall(t *testing.T) {
	secret := patterned(maxSplitSecret)
	shares := mustSplit(t, secret, maxShares, maxShares)
	if got := mustCombine(t, shares); !bytes.Equal(got, secret) {
		t.Fatal("the largest split did not come back")
	}
	shares = mustSplit(t, secret, maxShares/2, maxShares)
	if got := mustCombine(t, shares); !bytes.Equal(got, secret) {
		t.Fatal("the largest split with shares to spare did not come back")
	}
}
