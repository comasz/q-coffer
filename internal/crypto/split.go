package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"slices"
)

// Split divides secret into shares, any threshold of which give it back with
// [Combine] and fewer of which say nothing about it. Split(secret, 2, 3) makes
// three shares of which any two are enough, and Split(secret, 2, 2) makes two
// that are both needed.
//
// It is Shamir's secret sharing, from a library that is not written here. It
// does not depend on a computer being unable to try every possibility, so it
// stays secure against quantum computers. What it needs is good randomness, and
// that comes from the operating system.
//
// Split refuses, with an error and nothing returned: a threshold below 2, more
// shares needed than are made, more than 16 shares, and a secret shorter than 16
// bytes, which is shorter than any key ([ErrBadSplit], a mistake of the program
// that asked); and a secret over 1024 bytes ([ErrTooLarge]; what is split is a
// key, such as an identity of 77 bytes, and never a user's data).
//
// Before the shares are handed over they are tried, with the code that will be
// used on them, in both directions that matter. All of them together must give
// the secret back, and every share must lie on the same polynomial as the others.
// And fewer than the threshold must not give it back, and no share may hold the
// secret itself, which is what shares look like when the library divided the
// secret for a lower threshold than was asked for, and would give it away without
// a word. A fault or a bug that fails either test produces no shares
// ([ErrSplitFailed]).
//
// Every share has the same size, 22 bytes more than the secret, and carries the
// threshold, the size of the secret and a random identifier of this split, so that
// [Combine] can tell shares of one split from another. Every call uses fresh
// randomness: splitting the same secret twice gives two sets of shares that cannot
// be mixed. Split does not change secret and does not keep it. The caller erases
// secret when it is done with it, and destroys the shares ([Share.Destroy]) when
// they are no longer needed.
//
// Split is safe for concurrent use.
func Split(secret []byte, threshold, shares int) ([]*Share, error) {
	return split(shamirGF256{}, secret, threshold, shares)
}

// split is Split with the library passed in, so that a test can give it one that
// misbehaves.
func split(lib sharer, secret []byte, threshold, shares int) ([]*Share, error) {
	if threshold < minThreshold || shares < threshold || shares > maxShares || len(secret) < minSplitSecret {
		return nil, ErrBadSplit
	}
	if len(secret) > maxSplitSecret {
		return nil, ErrTooLarge
	}
	var set [shareSetLen]byte
	if _, err := rand.Read(set[:]); err != nil {
		return nil, ErrSplitFailed
	}

	parts, err := lib.Split(secret, shares, threshold)
	// The library's own copies are erased whatever happens: the shares made from
	// them below have memory of their own.
	defer wipeAll(parts)
	if err != nil || len(parts) != shares {
		return nil, ErrSplitFailed
	}

	made := make([]*Share, 0, shares)
	fail := func() ([]*Share, error) {
		for _, s := range made {
			s.Destroy()
		}
		return nil, ErrSplitFailed
	}
	for _, p := range parts {
		if len(p) != len(secret)+shareTagLen {
			return fail()
		}
		b := make([]byte, 0, shareHeaderLen+len(p))
		b = append(b, formatV1, algShamirGF256, byte(threshold))  //nolint:gosec // threshold is between 2 and 16
		b = binary.BigEndian.AppendUint16(b, uint16(len(secret))) //nolint:gosec // the size is between 16 and 1024
		b = append(b, set[:]...)
		b = append(b, p...)
		made = append(made, newShare(b))
	}

	// Try what is about to be handed over, with the code that will be used on it:
	// all the shares, so that every one of them is checked, must give the secret.
	// That also refuses shares that are malformed or repeat an x coordinate.
	got, err := combine(lib, made)
	agrees := err == nil && subtle.ConstantTimeCompare(got, secret) == 1
	clear(got)
	if !agrees || tooGenerous(lib, parts, secret, threshold) {
		return fail()
	}
	return made, nil
}

// tooGenerous reports whether fewer shares than the threshold give the secret,
// which is the wrong way for a split to be wrong: the library made shares that
// need fewer holders than were asked for, or that are the secret itself, and
// nothing else would notice. For an honest split the chance of this is one in
// 2^128 or less, which is why secrets shorter than 16 bytes are not split. A fault
// in the library's answer counts as too generous: no answer is a refusal.
func tooGenerous(lib sharer, parts [][]byte, secret []byte, threshold int) bool {
	if threshold == minThreshold {
		// One share is all there is below the threshold, and the library will not
		// combine a single share, so look at what each of them holds: the values of a
		// share must not be the secret.
		for _, p := range parts {
			if subtle.ConstantTimeCompare(p[:len(p)-shareTagLen], secret) == 1 {
				return true
			}
		}
		return false
	}
	short, err := lib.Combine(parts[:threshold-1])
	generous := err != nil || subtle.ConstantTimeCompare(short, secret) == 1
	clear(short)
	return generous
}

// Combine gives back the secret that [Split] divided, from at least as many of its
// shares as its threshold. The order of the shares does not matter. The result is
// a new slice that the caller owns, and should erase with clear when done.
//
// Combine refuses, with an error and no result:
//
//   - too few shares ([ErrNotEnoughShares]);
//   - shares that do not belong together, because they come from different splits
//     or differ in size or threshold ([ErrMismatchedShares]);
//   - one share given more than once ([ErrDuplicateShare]);
//   - a nil, empty or destroyed share ([ErrNoShare]);
//   - more shares than any split makes (16, [ErrMismatchedShares]).
//
// If more shares than the threshold are given, the secret is recovered from the
// first threshold of them and every other share must lead to the same secret
// ([ErrInconsistentShares] if one does not), so a share that was changed or damaged
// is noticed when there is one to spare, and a share given in excess cannot spoil
// a result that the others agree on.
//
// With exactly the threshold number of shares nothing can be checked: any set of
// that many shares leads to some secret, so a share that was changed gives a wrong
// secret and no error, and nothing in the shares says so (it is not authenticated,
// and could not be without giving a share alone something to say about the
// secret). The caller must therefore check what Combine returns against something
// it already trusts: for a key, that it parses and is the one on record, or that it
// opens what it was meant to open.
//
// Combine does not change the shares, and does not hold their locks while it works,
// so a share destroyed meanwhile makes this call fail or finish, never go wrong.
// It is safe for concurrent use.
func Combine(shares []*Share) ([]byte, error) {
	return combine(shamirGF256{}, shares)
}

// combine is Combine with the library passed in, so that a test can give it one
// that misbehaves.
func combine(lib sharer, shares []*Share) ([]byte, error) {
	if len(shares) == 0 {
		return nil, ErrNotEnoughShares
	}
	// No split makes this many, so at least one of them is not what it should be.
	if len(shares) > maxShares {
		return nil, ErrMismatchedShares
	}

	// Work on copies: nothing is held locked while the library runs, and a share
	// destroyed meanwhile cannot change what is being combined. The copies are
	// erased when this is done.
	copies := make([][]byte, len(shares))
	defer wipeAll(copies)
	parts := make([]shareParts, len(shares))
	for i, s := range shares {
		b, err := s.read()
		if err != nil {
			return nil, err
		}
		copies[i] = b
		// The share was checked when it was made or parsed, and it is checked again:
		// what the library is given must never be unchecked.
		if parts[i], err = readShare(b); err != nil {
			return nil, err
		}
	}

	first := parts[0]
	for _, p := range parts[1:] {
		if p.threshold != first.threshold || len(p.body) != len(first.body) || !bytes.Equal(p.set, first.set) {
			return nil, ErrMismatchedShares
		}
	}
	var taken [256]bool
	for _, p := range parts {
		if taken[p.x()] {
			return nil, ErrDuplicateShare
		}
		taken[p.x()] = true
	}
	if len(parts) < first.threshold {
		return nil, ErrNotEnoughShares
	}

	bodies := make([][]byte, len(parts))
	for i, p := range parts {
		bodies[i] = p.body
	}
	need := first.threshold
	secret, err := lib.Combine(bodies[:need])
	if err != nil || len(secret) != len(first.body)-shareTagLen {
		clear(secret)
		return nil, ErrCombineFailed
	}

	// Every share beyond the threshold must lie on the same polynomial as the
	// ones used. Swapping it for the last of those and combining again gives the
	// same secret exactly when it does: two polynomials of this degree that agree
	// on the other shares and on the secret (the point at x = 0) are one and the
	// same.
	for _, extra := range bodies[need:] {
		probe := append(slices.Clone(bodies[:need-1]), extra)
		again, err := lib.Combine(probe)
		agrees := err == nil && subtle.ConstantTimeCompare(secret, again) == 1
		clear(again)
		if !agrees {
			clear(secret)
			if err != nil {
				return nil, ErrCombineFailed
			}
			return nil, ErrInconsistentShares
		}
	}
	return secret, nil
}
