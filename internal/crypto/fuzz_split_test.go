package crypto

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// FuzzParseShare checks what must hold for any input: no panic, a refusal is one
// of the constant errors (so it cannot repeat the input), and anything accepted is
// a share of the one shape there is, which writes out as it was read.
func FuzzParseShare(f *testing.F) {
	for _, shape := range []struct{ threshold, n, size int }{{2, 2, minSplitSecret}, {2, 3, 28}, {3, 5, 77}, {16, 16, 40}} {
		for _, s := range mustSplit(f, patterned(shape.size), shape.threshold, shape.n)[:2] {
			b := mustExportShare(f, s)
			f.Add(b)
			f.Add(b[:len(b)-1])
			f.Add(append(bytes.Clone(b), 0))
			f.Add(b[:shareHeaderLen])
		}
	}
	f.Add([]byte(nil))
	f.Add([]byte{1})
	f.Add([]byte{1, 1})
	f.Add([]byte{2, 1, 2, 0, 16})
	f.Add(buildShare(2, minSplitSecret, minSplitSecret, 0))
	f.Add(buildShare(2, maxSplitSecret, maxSplitSecret, 9))
	f.Add(buildShare(2, maxSplitSecret+1, maxSplitSecret+1, 9))

	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseShare(data)
		if err != nil {
			requireShareError(t, err)
			if s != nil {
				t.Fatal("a refused share must be nil")
			}
			return
		}
		out, err := s.Export()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatal("an accepted share does not write out as it was read")
		}
		size := int(binary.BigEndian.Uint16(data[headerLen+1:]))
		if len(data) != shareHeaderLen+size+shareTagLen || size < minSplitSecret || size > maxSplitSecret {
			t.Fatal("accepted a share whose size is not the size it says")
		}
		if th := s.Threshold(); th < minThreshold || th > maxShares || th != int(data[headerLen]) {
			t.Fatalf("accepted a share with threshold %d", th)
		}
		if data[len(data)-1] == 0 {
			t.Fatal("accepted a share at x = 0")
		}
		again, err := ParseShare(out)
		if err != nil || !bytes.Equal(mustExportShare(t, again), data) {
			t.Fatalf("an accepted share does not parse again: %v", err)
		}
	})
}

// shareList reads shares one after another from data, each as long as its own
// size field says, and skips a byte where there is no share. It is how the fuzzer
// gets whole lists of well-formed shares, and many that are nearly so.
func shareList(t *testing.T, data []byte) []*Share {
	var list []*Share
	for len(data) >= shareHeaderLen+minSplitSecret+shareTagLen && len(list) < maxShares+2 {
		size := int(binary.BigEndian.Uint16(data[headerLen+1:]))
		n := shareHeaderLen + size + shareTagLen
		if size >= minSplitSecret && size <= maxSplitSecret && n <= len(data) {
			if s, err := ParseShare(data[:n]); err == nil {
				list = append(list, s)
				data = data[n:]
				continue
			}
		}
		data = data[1:]
	}
	return list
}

// FuzzCombine checks that Combine never panics, only returns the package's own
// errors, and, when it does return a secret, that the shares really were ones that
// belong together: the same threshold, size and split, distinct x coordinates, and
// as many as the threshold. That is checked here again from the bytes alone.
func FuzzCombine(f *testing.F) {
	join := func(shares ...*Share) []byte {
		var out []byte
		for _, s := range shares {
			out = append(out, mustExportShare(f, s)...)
		}
		return out
	}
	a := mustSplit(f, []byte(fakeSecret), 2, 3)
	b := mustSplit(f, []byte(fakeSecret), 2, 3)
	c := mustSplit(f, patterned(maxSplitSecret), 3, 4)
	f.Add(join(a...))
	f.Add(join(a[0], a[1]))
	f.Add(join(a[0]))
	f.Add(join(a[0], a[0]))
	f.Add(join(a[0], b[1]))
	f.Add(join(a[0], a[1], b[2]))
	f.Add(join(c...))
	f.Add(join(c[:3]...))
	f.Add(join(c[:2]...))
	f.Add(append(join(a[0]), join(c[0])...))
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		list := shareList(t, data)
		secret, err := Combine(list)
		if err != nil {
			requireShareError(t, err)
			if secret != nil {
				t.Fatal("a secret was returned with an error")
			}
			return
		}
		defer clear(secret)

		// It worked, so the shares must have been fit to work, which is checked from
		// their bytes and not from the code that said so.
		if len(list) == 0 {
			t.Fatal("a secret from no shares at all")
		}
		raw := make([][]byte, len(list))
		for i, s := range list {
			raw[i] = mustExportShare(t, s)
		}
		threshold := int(raw[0][headerLen])
		if len(list) < threshold {
			t.Fatalf("%d shares of a split that needs %d gave a secret", len(list), threshold)
		}
		xs := map[byte]bool{}
		for i, r := range raw {
			if !bytes.Equal(r[:shareHeaderLen], raw[0][:shareHeaderLen]) || len(r) != len(raw[0]) {
				t.Fatalf("shares with different headers or sizes were combined (%d)", i)
			}
			x := r[len(r)-1]
			if x == 0 || xs[x] {
				t.Fatalf("shares at x = 0 or at one x were combined (%d)", i)
			}
			xs[x] = true
		}
		if len(secret) != len(raw[0])-shareHeaderLen-shareTagLen {
			t.Fatalf("the secret has %d bytes, the shares say %d", len(secret), len(raw[0])-shareHeaderLen-shareTagLen)
		}
		// And the same shares in the other order give the same answer.
		slices.Reverse(list)
		again, err := Combine(list)
		if err != nil || !bytes.Equal(again, secret) {
			t.Fatalf("the shares in the other order gave %v", err)
		}
	})
}

// FuzzSplitAndCombine splits whatever secret and shape the fuzzer comes up with.
// What Split refuses is exactly what its documentation says, and what it makes
// comes back whole and in no other way.
func FuzzSplitAndCombine(f *testing.F) {
	f.Add([]byte(fakeSecret), uint8(2), uint8(3))
	f.Add(patterned(minSplitSecret), uint8(2), uint8(2))
	f.Add(patterned(77), uint8(16), uint8(16))
	f.Add(patterned(maxSplitSecret), uint8(3), uint8(5))
	f.Add(patterned(maxSplitSecret+1), uint8(2), uint8(3))
	f.Add(patterned(minSplitSecret-1), uint8(2), uint8(3))
	f.Add([]byte(nil), uint8(0), uint8(0))
	f.Add(patterned(40), uint8(1), uint8(3))
	f.Add(patterned(40), uint8(5), uint8(4))
	f.Add(patterned(40), uint8(2), uint8(17))

	f.Fuzz(func(t *testing.T, secret []byte, t8, n8 uint8) {
		threshold, n := int(t8%20), int(n8%20)
		kept := bytes.Clone(secret)
		shares, err := Split(secret, threshold, n)
		if !bytes.Equal(secret, kept) {
			t.Fatal("Split changed the secret")
		}

		shapeOK := threshold >= minThreshold && n >= threshold && n <= maxShares
		switch {
		case !shapeOK || len(secret) < minSplitSecret:
			requireError(t, "a shape or secret that is not allowed", err, ErrBadSplit)
		case len(secret) > maxSplitSecret:
			requireError(t, "a secret that is too large", err, ErrTooLarge)
		case err != nil:
			t.Fatalf("a split that is allowed failed: %v", err)
		}
		if err != nil {
			if shares != nil {
				t.Fatal("shares were returned with an error")
			}
			return
		}
		if len(shares) != n {
			t.Fatalf("%d shares made, %d asked for", len(shares), n)
		}

		// The last threshold shares, and then all of them, give the secret back.
		for _, chosen := range [][]*Share{shares[n-threshold:], shares} {
			got, err := Combine(chosen)
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("%d shares of %d-of-%d: %v", len(chosen), threshold, n, err)
			}
		}
		// One fewer than the threshold is refused.
		if _, err := Combine(shares[:threshold-1]); err != ErrNotEnoughShares { //nolint:errorlint // constants
			t.Fatalf("%d shares of %d-of-%d: %v", threshold-1, threshold, n, err)
		}
		// Every share writes out and reads in again.
		for _, s := range shares {
			if again, err := ParseShare(mustExportShare(t, s)); err != nil || !bytes.Equal(mustExportShare(t, again), mustExportShare(t, s)) {
				t.Fatalf("a share does not survive being written and read: %v", err)
			}
		}
	})
}
