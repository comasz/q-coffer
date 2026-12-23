package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

var nonceNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

const nonceTTL = 5 * time.Minute

func testNonce(n byte) [crypto.RequestNonceSize]byte {
	var out [crypto.RequestNonceSize]byte
	for i := range out {
		out[i] = n + byte(i)
	}
	return out
}

// addSigner stores a key entry for an agent, which nonces belong to.
func addSigner(t *testing.T, s *Store, n byte) ID {
	t.Helper()
	vk, _, _ := newTestKeys(t)
	id := testID(n)
	if err := s.AddPublicKey(context.Background(), PublicKey{ID: id, Kind: KeyAgent, Signing: vk, AddedAt: nonceNow}); err != nil {
		t.Fatal(err)
	}
	return id
}

func countNonces(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM request_nonces`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestANonceIsAcceptedOnceAndThenRefused(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow, nonceTTL, 100); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow.Add(time.Duration(i)*time.Second), nonceTTL, 100)
		if !errors.Is(err, ErrReplayed) {
			t.Fatalf("a repeated nonce (try %d) gave %v", i, err)
		}
	}
	// Another nonce of the same key, and the same nonce of another key, are not
	// repeats.
	if err := s.UseRequestNonce(ctx, a, testNonce(2), nonceNow, nonceTTL, 100); err != nil {
		t.Fatalf("another nonce: %v", err)
	}
	b := addSigner(t, s, 50)
	if err := s.UseRequestNonce(ctx, b, testNonce(1), nonceNow, nonceTTL, 100); err != nil {
		t.Fatalf("the same nonce from another key: %v", err)
	}
	if got := countNonces(t, s); got != 3 {
		t.Fatalf("%d nonces are kept, want 3", got)
	}
}

func TestANonceIsKeptForExactlyItsLifetime(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow, nonceTTL, 100); err != nil {
		t.Fatal(err)
	}
	// One second before it may be forgotten, it is still known.
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow.Add(nonceTTL-time.Second), nonceTTL, 100); !errors.Is(err, ErrReplayed) {
		t.Fatalf("a nonce one second before its end: %v", err)
	}
	// At the end of its life it is forgotten, and the same nonce is new again.
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow.Add(nonceTTL), nonceTTL, 100); err != nil {
		t.Fatalf("a nonce at the end of its life: %v", err)
	}
	// Expired nonces are deleted by later calls, so the list does not grow.
	for i := byte(10); i < 20; i++ {
		if err := s.UseRequestNonce(ctx, a, testNonce(i), nonceNow.Add(nonceTTL), nonceTTL, 100); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UseRequestNonce(ctx, a, testNonce(99), nonceNow.Add(3*nonceTTL), nonceTTL, 100); err != nil {
		t.Fatal(err)
	}
	if got := countNonces(t, s); got != 1 {
		t.Fatalf("%d nonces are kept after the others ran out, want 1", got)
	}
}

func TestTheLifetimeIsCountedInWholeSecondsFromTheRequest(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow, 10*time.Second, 100); err != nil {
		t.Fatal(err)
	}
	var expires int64
	if err := s.db.QueryRow(`SELECT expires_at FROM request_nonces`).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if want := nonceNow.Unix() + 10; expires != want {
		t.Fatalf("expires_at is %d, want %d", expires, want)
	}
}

func TestAFullListRefusesAndForgetsNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	for i := byte(1); i <= 3; i++ {
		if err := s.UseRequestNonce(ctx, a, testNonce(i), nonceNow, nonceTTL, 3); err != nil {
			t.Fatal(err)
		}
	}
	// The fourth is refused: the list does not drop the oldest to make room,
	// which would let that request be accepted again.
	if err := s.UseRequestNonce(ctx, a, testNonce(4), nonceNow, nonceTTL, 3); !errors.Is(err, ErrTooManyNonces) {
		t.Fatalf("a full list gave %v", err)
	}
	if got := countNonces(t, s); got != 3 {
		t.Fatalf("a refused request changed the list: %d kept", got)
	}
	for i := byte(1); i <= 3; i++ {
		if err := s.UseRequestNonce(ctx, a, testNonce(i), nonceNow, nonceTTL, 3); !errors.Is(err, ErrReplayed) {
			t.Fatalf("nonce %d was forgotten by a full list: %v", i, err)
		}
	}
	// A repeat is reported as a repeat even when the list is full.
	// Once they expire the room is back.
	if err := s.UseRequestNonce(ctx, a, testNonce(4), nonceNow.Add(nonceTTL), nonceTTL, 3); err != nil {
		t.Fatalf("after the others expired: %v", err)
	}
	// One more than the limit allows is the limit exactly: two kept, max 2.
	if err := s.UseRequestNonce(ctx, a, testNonce(5), nonceNow.Add(nonceTTL), nonceTTL, 2); err != nil {
		t.Fatalf("the second of two: %v", err)
	}
	if err := s.UseRequestNonce(ctx, a, testNonce(6), nonceNow.Add(nonceTTL), nonceTTL, 2); !errors.Is(err, ErrTooManyNonces) {
		t.Fatalf("the third of two: %v", err)
	}
}

func TestANonceOfAKeyThatIsNotInTheListIsRefused(t *testing.T) {
	s, _ := openTemp(t)
	err := s.UseRequestNonce(context.Background(), testID(9), testNonce(1), nonceNow, nonceTTL, 100)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if got := countNonces(t, s); got != 0 {
		t.Fatalf("%d nonces were written for an unknown key", got)
	}
}

func TestNonceArgumentsAreChecked(t *testing.T) {
	s, _ := openTemp(t)
	a := addSigner(t, s, 1)
	cases := map[string]func() error{
		"no signer": func() error {
			return s.UseRequestNonce(context.Background(), ID{}, testNonce(1), nonceNow, nonceTTL, 10)
		},
		"zero nonce": func() error {
			return s.UseRequestNonce(context.Background(), a, [crypto.RequestNonceSize]byte{}, nonceNow, nonceTTL, 10)
		},
		"zero time": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), time.Time{}, nonceTTL, 10)
		},
		"time before 1970": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), time.Unix(-1, 0), nonceTTL, 10)
		},
		"time too far on": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), time.Unix(1<<51, 0), nonceTTL, 10)
		},
		"no lifetime": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), nonceNow, 0, 10)
		},
		"half a second": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), nonceNow, time.Second/2, 10)
		},
		"no room": func() error {
			return s.UseRequestNonce(context.Background(), a, testNonce(1), nonceNow, nonceTTL, 0)
		},
	}
	for name, call := range cases {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if got := countNonces(t, s); got != 0 {
		t.Fatalf("%d nonces were written by refused calls", got)
	}
	// A lifetime of exactly one second is allowed.
	if err := s.UseRequestNonce(context.Background(), a, testNonce(1), nonceNow, time.Second, 10); err != nil {
		t.Fatalf("one second: %v", err)
	}
}

// A restart gives an old request no second chance: the nonce is in the file.
func TestNoncesSurviveAReopen(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow, nonceTTL, 100); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close() //nolint:errcheck // test
	if err := again.UseRequestNonce(ctx, a, testNonce(1), nonceNow.Add(time.Minute), nonceTTL, 100); !errors.Is(err, ErrReplayed) {
		t.Fatalf("after a restart: %v", err)
	}
}

// Copies of one request that arrive together, through several handles on the
// same file, are accepted once.
func TestRacingCopiesOfOneRequestAreAcceptedOnce(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	a := addSigner(t, s, 1)
	handles := []*Store{s}
	for range 3 {
		h, err := Open(ctx, path, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		handles = append(handles, h)
	}
	for round := byte(1); round <= 5; round++ {
		var accepted, replayed, other atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := handles[i%len(handles)].UseRequestNonce(ctx, a, testNonce(round), nonceNow, nonceTTL, 100)
				switch {
				case err == nil:
					accepted.Add(1)
				case errors.Is(err, ErrReplayed):
					replayed.Add(1)
				default:
					other.Add(1)
					t.Errorf("unexpected: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if accepted.Load() != 1 || replayed.Load() != 15 {
			t.Fatalf("round %d: %d accepted, %d replayed, %d other; want 1 and 15", round, accepted.Load(), replayed.Load(), other.Load())
		}
	}
}

func TestACancelledCallWritesNothing(t *testing.T) {
	s, _ := openTemp(t)
	a := addSigner(t, s, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.UseRequestNonce(ctx, a, testNonce(1), nonceNow, nonceTTL, 10); err == nil {
		t.Fatal("a cancelled call was accepted")
	}
	if got := countNonces(t, s); got != 0 {
		t.Fatalf("%d nonces kept", got)
	}
	// And the nonce is still new for the next call.
	if err := s.UseRequestNonce(context.Background(), a, testNonce(1), nonceNow, nonceTTL, 10); err != nil {
		t.Fatal(err)
	}
}

func TestTheNonceTableHoldsNothingButNonces(t *testing.T) {
	s, _ := openTemp(t)
	cols, strict, _ := readSchema(t, s.db)
	var names []string
	for _, c := range cols {
		if c.table == "request_nonces" {
			names = append(names, c.name+" "+c.typ)
		}
	}
	if len(names) != 3 || !strict["request_nonces"] {
		t.Fatalf("columns %v, strict %v", names, strict["request_nonces"])
	}
	// The table cannot hold a nonce of the wrong size, or a key that is not there.
	a := addSigner(t, s, 1)
	if _, err := s.db.Exec(`INSERT INTO request_nonces (signer, nonce, expires_at) VALUES (?, ?, 1)`, a[:], []byte{1, 2, 3}); err == nil {
		t.Error("a short nonce was stored")
	}
	missing := testID(9)
	if _, err := s.db.Exec(`INSERT INTO request_nonces (signer, nonce, expires_at) VALUES (?, ?, 1)`, missing[:], make([]byte, 16)); err == nil {
		t.Error("a nonce of a key that is not in the list was stored")
	}
}
