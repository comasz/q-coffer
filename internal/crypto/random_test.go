package crypto

import (
	"bytes"
	"sync"
	"testing"
)

func TestRandomBytesGivesTheSizeAsked(t *testing.T) {
	for _, n := range []int{1, 2, 16, 17, 255, 1023, MaxRandomBytes} {
		b, err := RandomBytes(n)
		if err != nil {
			t.Fatalf("RandomBytes(%d): %v", n, err)
		}
		if len(b) != n {
			t.Fatalf("RandomBytes(%d) gave %d bytes", n, len(b))
		}
	}
}

func TestRandomBytesRefusesOddSizes(t *testing.T) {
	for _, n := range []int{0, -1, MaxRandomBytes + 1, 1 << 30, -1 << 62} {
		b, err := RandomBytes(n)
		if err != ErrBadRandomSize { //nolint:errorlint // sentinel returned as is
			t.Errorf("RandomBytes(%d): got %v, want ErrBadRandomSize", n, err)
		}
		if b != nil {
			t.Errorf("RandomBytes(%d) returned bytes with its error", n)
		}
	}
}

// Two calls must never agree, and the bytes must not be mostly one value. This
// cannot prove randomness; it catches a stuck, zeroed or repeating generator,
// and a result that shares memory between calls.
func TestRandomBytesDiffer(t *testing.T) {
	const calls = 200
	seen := map[string]bool{}
	var count [256]int
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range calls / 4 {
				b, err := RandomBytes(16)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				if seen[string(b)] {
					t.Error("two calls gave the same 16 bytes")
				}
				seen[string(b)] = true
				for _, c := range b {
					count[c]++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	// 3200 bytes over 256 values is 12.5 each; a value seen over 60 times, or
	// fewer than 100 distinct values, would mean something is badly wrong.
	distinct := 0
	for v, c := range count {
		if c > 0 {
			distinct++
		}
		if c > 60 {
			t.Errorf("byte value %d came up %d times in 3200", v, c)
		}
	}
	if distinct < 200 {
		t.Errorf("only %d of 256 byte values came up", distinct)
	}
}

func TestRandomBytesAreNotShared(t *testing.T) {
	a, _ := RandomBytes(32)
	b, _ := RandomBytes(32)
	saved := bytes.Clone(b)
	clear(a)
	if !bytes.Equal(b, saved) {
		t.Fatal("clearing one result changed another")
	}
}
