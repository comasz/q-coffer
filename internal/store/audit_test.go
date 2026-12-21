package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
)

// auditor plays the server: it holds the server's signing key and makes signed
// entries that follow the end of a log.
type auditor struct {
	key *crypto.SigningKey
	pub crypto.VerifyingKey
}

func newAuditor(t testing.TB) auditor {
	t.Helper()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sk.Destroy)
	return auditor{key: sk, pub: sk.VerifyingKey()}
}

// entry makes entry number seq, linked to prev, with a different action and item
// for each number so that no two entries look alike.
func (a auditor) entry(t testing.TB, seq uint64, prev AuditHead, change ...func(*crypto.AuditEntry)) AuditRecord {
	t.Helper()
	e := crypto.AuditEntry{
		Seq:       seq,
		Time:      1_700_000_000 + int64(seq), //nolint:gosec // small test numbers
		ActorKind: crypto.ActorAgent,
		Actor:     [crypto.AuditIDSize]byte(testID(byte(seq))), //nolint:gosec // small test numbers
		Action:    uint16(100 + seq),                           //nolint:gosec // small
		Result:    1,
		Item:      [crypto.AuditIDSize]byte(testID(byte(seq + 50))), //nolint:gosec // small test numbers
		Prev:      prev.Hash,
		Host:      "api.example.com",
	}
	for _, c := range change {
		c(&e)
	}
	sig, err := crypto.SignAuditEntry(a.key, e)
	if err != nil {
		t.Fatalf("SignAuditEntry for entry %d: %v", seq, err)
	}
	return AuditRecord{Entry: e, Signature: sig}
}

// next makes the entry that follows head.
func (a auditor) next(t testing.TB, head AuditHead, change ...func(*crypto.AuditEntry)) AuditRecord {
	t.Helper()
	return a.entry(t, head.Seq+1, head, change...)
}

// logOf appends n entries to s and returns them with the head after each, where
// heads[0] is the head of the empty log.
func (a auditor) logOf(t testing.TB, s *Store, n int) (recs []AuditRecord, heads []AuditHead) {
	t.Helper()
	heads = []AuditHead{{}}
	for range n {
		rec := a.next(t, heads[len(heads)-1])
		if err := s.AppendAudit(context.Background(), a.pub, rec); err != nil {
			t.Fatalf("entry %d: %v", rec.Entry.Seq, err)
		}
		h, err := headOf(rec)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
		heads = append(heads, h)
	}
	return recs, heads
}

func countAudit(t testing.TB, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_entries`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// readAll reads the whole log in pages of the given size, the way a verifier
// does, and returns what it found or the first error.
func readAllAudit(s *Store, server crypto.VerifyingKey, page int) ([]AuditRecord, error) {
	var all []AuditRecord
	head := AuditHead{}
	for {
		recs, err := s.AuditEntries(context.Background(), server, head, page)
		if err != nil {
			return nil, err
		}
		if len(recs) == 0 {
			return all, nil
		}
		all = append(all, recs...)
		if head, err = headOf(recs[len(recs)-1]); err != nil {
			return nil, err
		}
	}
}

func sameAudit(a, b AuditRecord) bool {
	return a.Entry == b.Entry && bytes.Equal(a.Signature, b.Signature)
}

func TestAnEmptyAuditLogHasTheZeroHead(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	head, err := s.AuditHead(context.Background(), a.pub)
	if err != nil || head != (AuditHead{}) {
		t.Fatalf("head = %+v, %v", head, err)
	}
	recs, err := s.AuditEntries(context.Background(), a.pub, AuditHead{}, 10)
	if err != nil || len(recs) != 0 {
		t.Fatalf("entries = %v, %v", recs, err)
	}
}

func TestEntriesComeBackAsTheServerSignedThem(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	ctx := context.Background()

	// Every shape of entry: each kind of actor, with and without an item, a
	// request, a host and a program, and the edges of the numbers.
	var heads = []AuditHead{{}}
	var want []AuditRecord
	add := func(change ...func(*crypto.AuditEntry)) {
		rec := a.next(t, heads[len(heads)-1], change...)
		if err := s.AppendAudit(ctx, a.pub, rec); err != nil {
			t.Fatalf("entry %d: %v", rec.Entry.Seq, err)
		}
		h, _ := headOf(rec)
		want = append(want, rec)
		heads = append(heads, h)
	}
	add() // an agent, with an item and a host
	add(func(e *crypto.AuditEntry) { e.ActorKind, e.Actor = crypto.ActorServer, [crypto.AuditIDSize]byte{} })
	add(func(e *crypto.AuditEntry) {
		e.ActorKind = crypto.ActorOwner
		e.Item = [crypto.AuditIDSize]byte{}
		e.Host = ""
	})
	add(func(e *crypto.AuditEntry) {
		e.ActorKind = crypto.ActorDevice
		e.Request[7] = 9
		e.Command = "/usr/bin/deploy"
	})
	add(func(e *crypto.AuditEntry) { e.Action, e.Result, e.Time = math.MaxUint16, math.MaxUint8, 0 })
	add(func(e *crypto.AuditEntry) {
		e.Host = strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
		e.Command = "/" + strings.Repeat("b", 254)
	})
	add(func(e *crypto.AuditEntry) { e.Time = math.MaxInt64 })

	for _, page := range []int{1, 2, 3, 100} {
		got, err := readAllAudit(s, a.pub, page)
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		if len(got) != len(want) {
			t.Fatalf("page %d: %d entries, want %d", page, len(got), len(want))
		}
		for i := range want {
			if !sameAudit(got[i], want[i]) {
				t.Errorf("page %d: entry %d came back different:\n got %+v\nwant %+v", page, i+1, got[i].Entry, want[i].Entry)
			}
		}
	}
	head, err := s.AuditHead(ctx, a.pub)
	if err != nil || head != heads[len(heads)-1] {
		t.Fatalf("head = %+v, %v; want %+v", head, err, heads[len(heads)-1])
	}
}

func TestAPageStartsWhereTheCallerSaysAndStopsAtTheLimit(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	_, heads := a.logOf(t, s, 6)
	ctx := context.Background()

	got, err := s.AuditEntries(ctx, a.pub, heads[2], 3)
	if err != nil || len(got) != 3 || got[0].Entry.Seq != 3 || got[2].Entry.Seq != 5 {
		t.Fatalf("a page of 3 after entry 2: %v, %v", got, err)
	}
	got, err = s.AuditEntries(ctx, a.pub, heads[5], 10)
	if err != nil || len(got) != 1 || got[0].Entry.Seq != 6 {
		t.Fatalf("after entry 5: %v, %v", got, err)
	}
	got, err = s.AuditEntries(ctx, a.pub, heads[6], 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("after the last entry: %v, %v", got, err)
	}

	// A head that does not match the log is not silently accepted: the first
	// entry has to follow it exactly.
	wrong := heads[2]
	wrong.Hash[0] ^= 1
	if _, err := s.AuditEntries(ctx, a.pub, wrong, 3); !errors.Is(err, ErrAuditChain) {
		t.Errorf("a head with a changed hash: %v", err)
	}
	if _, err := s.AuditEntries(ctx, a.pub, AuditHead{}, 3); err != nil {
		t.Errorf("from the start: %v", err)
	}
	// A head that is not one.
	for name, h := range map[string]AuditHead{
		"a number with no hash": {Seq: 3},
		"a hash with no number": {Hash: heads[3].Hash},
		"a number too large":    {Seq: math.MaxInt64 + 1, Hash: heads[3].Hash},
	} {
		if _, err := s.AuditEntries(ctx, a.pub, h, 3); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, limit := range []int{0, -1} {
		if _, err := s.AuditEntries(ctx, a.pub, AuditHead{}, limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("limit %d: %v", limit, err)
		}
	}
}

func TestOnlyTheNextEntryIsAppended(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	ctx := context.Background()

	// An empty log takes entry 1 and nothing else.
	for name, rec := range map[string]AuditRecord{
		"entry 2 first": a.entry(t, 2, AuditHead{Seq: 1, Hash: fakeLink(1)}),
		"entry 5 first": a.entry(t, 5, AuditHead{Seq: 4, Hash: fakeLink(1)}),
	} {
		if err := s.AppendAudit(ctx, a.pub, rec); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := countAudit(t, s); n != 0 {
		t.Fatalf("%d entries after refusals", n)
	}

	recs, heads := a.logOf(t, s, 3)
	for name, rec := range map[string]AuditRecord{
		"entry 1 again":             a.next(t, AuditHead{}),
		"entry 3 again":             recs[2],
		"entry 4 skipped to 5":      a.entry(t, 5, heads[3]),
		"entry 4 with a bad link":   a.entry(t, 4, AuditHead{Seq: 3, Hash: fakeLink(9)}),
		"entry 4 linked to entry 2": a.entry(t, 4, heads[2]),
	} {
		if err := s.AppendAudit(ctx, a.pub, rec); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := countAudit(t, s); n != 3 {
		t.Fatalf("%d entries after refusals, want 3", n)
	}
	// And the next one is taken.
	if err := s.AppendAudit(ctx, a.pub, a.next(t, heads[3])); err != nil {
		t.Fatal(err)
	}
}

func fakeLink(b byte) crypto.AuditHash {
	var h crypto.AuditHash
	for i := range h {
		h[i] = b
	}
	return h
}

func TestOnlyTheServersWholeEntriesAreAppended(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	ctx := context.Background()
	_, heads := a.logOf(t, s, 2)
	head := heads[2]
	good := a.next(t, head)

	other := newAuditor(t)
	tampered := good
	tampered.Entry.Result = 2
	moved := good
	moved.Entry.Seq, moved.Entry.Prev = 9, fakeLink(3) // signed for entry 3, claims entry 9
	cases := map[string]struct {
		server crypto.VerifyingKey
		rec    AuditRecord
		want   error
	}{
		"signed by another key":          {a.pub, other.next(t, head), ErrBadAuditSignature},
		"checked with another key":       {other.pub, good, ErrBadAuditSignature},
		"no signature":                   {a.pub, AuditRecord{Entry: good.Entry}, ErrBadAuditSignature},
		"a signature for another entry":  {a.pub, AuditRecord{Entry: good.Entry, Signature: a.next(t, heads[1]).Signature}, ErrBadAuditSignature},
		"an entry changed after signing": {a.pub, tampered, ErrBadAuditSignature},
		"an entry moved":                 {a.pub, moved, ErrBadAuditSignature},
		"a cut signature":                {a.pub, AuditRecord{Entry: good.Entry, Signature: good.Signature[:100]}, ErrBadAuditSignature},
		"no server key":                  {crypto.VerifyingKey{}, good, ErrInvalid},
	}
	for name, tc := range cases {
		if err := s.AppendAudit(ctx, tc.server, tc.rec); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	// A request signed as a request, or an item record signed as an entry, is
	// not an audit signature: the purpose is part of what is signed.
	msg := []byte("not an audit entry")
	if sig, err := crypto.Sign(a.key, crypto.PurposeAudit, msg); err == nil {
		if err := s.AppendAudit(ctx, a.pub, AuditRecord{Entry: good.Entry, Signature: sig}); !errors.Is(err, ErrBadAuditSignature) {
			t.Errorf("a signature of other bytes: %v", err)
		}
	}

	// Entries that are not whole are refused as invalid, not as unsigned.
	for name, change := range map[string]func(*crypto.AuditEntry){
		"no action":        func(e *crypto.AuditEntry) { e.Action = 0 },
		"no actor":         func(e *crypto.AuditEntry) { e.Actor = [crypto.AuditIDSize]byte{} },
		"a bad host":       func(e *crypto.AuditEntry) { e.Host = "API.example.com" },
		"a negative time":  func(e *crypto.AuditEntry) { e.Time = -1 },
		"a number too big": func(e *crypto.AuditEntry) { e.Seq = math.MaxInt64 + 1 },
	} {
		rec := good
		change(&rec.Entry)
		if err := s.AppendAudit(ctx, a.pub, rec); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := countAudit(t, s); n != 2 {
		t.Fatalf("%d entries after refusals, want 2", n)
	}
	if err := s.AppendAudit(ctx, a.pub, good); err != nil {
		t.Fatalf("the good entry: %v", err)
	}
}

func TestAnAppendThatFailsLeavesNothingAndHonoursTheContext(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	rec := a.next(t, AuditHead{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.AppendAudit(ctx, a.pub, rec); err == nil {
		t.Fatal("a cancelled context appended an entry")
	}
	if _, err := s.AuditHead(ctx, a.pub); err == nil {
		t.Fatal("a cancelled context read the head")
	}
	if _, err := s.AuditEntries(ctx, a.pub, AuditHead{}, 5); err == nil {
		t.Fatal("a cancelled context read the entries")
	}
	if n := countAudit(t, s); n != 0 {
		t.Fatalf("%d entries", n)
	}
	if err := s.AppendAudit(context.Background(), a.pub, rec); err != nil {
		t.Fatal(err)
	}
}

// Several handles on one file each read the end of the log and write the next
// entry. Each number has one winner, and the losers get a conflict, read the end
// again and write the number after.
func TestRacingWritersOfOneEntryHaveOneWinner(t *testing.T) {
	s, path := openTemp(t)
	a := newAuditor(t)
	ctx := context.Background()
	const racers = 4
	handles := []*Store{s}
	for range racers - 1 {
		h, err := Open(ctx, path, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		handles = append(handles, h)
	}
	head := AuditHead{}
	for seq := 1; seq <= 8; seq++ {
		var wg sync.WaitGroup
		results := make([]error, racers)
		for i, h := range handles {
			rec := a.next(t, head, func(e *crypto.AuditEntry) { e.Host = fmt.Sprintf("racer%d.example.com", i) })
			wg.Go(func() { results[i] = h.AppendAudit(ctx, a.pub, rec) })
		}
		wg.Wait()
		var won int
		for _, err := range results {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrConflict):
				t.Fatalf("entry %d: %v", seq, err)
			}
		}
		if won != 1 {
			t.Fatalf("entry %d had %d winners", seq, won)
		}
		var err error
		if head, err = s.AuditHead(ctx, a.pub); err != nil || head.Seq != uint64(seq) { //nolint:gosec // small
			t.Fatalf("head after entry %d: %+v, %v", seq, head, err)
		}
	}
	if got, err := readAllAudit(s, a.pub, 3); err != nil || len(got) != 8 {
		t.Fatalf("the log after the race: %d entries, %v", len(got), err)
	}
}

func TestAnotherServersKeyDoesNotReadTheLog(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	a.logOf(t, s, 3)
	other := newAuditor(t)
	ctx := context.Background()
	if _, err := s.AuditHead(ctx, other.pub); !errors.Is(err, ErrBadAuditSignature) {
		t.Errorf("head: %v", err)
	}
	if _, err := s.AuditEntries(ctx, other.pub, AuditHead{}, 5); !errors.Is(err, ErrBadAuditSignature) {
		t.Errorf("entries: %v", err)
	}
	if _, err := s.AuditEntries(ctx, crypto.VerifyingKey{}, AuditHead{}, 5); !errors.Is(err, ErrInvalid) {
		t.Errorf("no key: %v", err)
	}
	if err := s.AppendAudit(ctx, other.pub, other.next(t, AuditHead{Seq: 3, Hash: fakeLink(1)})); !errors.Is(err, ErrBadAuditSignature) {
		t.Errorf("append with the wrong key onto a log it did not sign: %v", err)
	}
}

func TestAuditErrorsHoldNoData(t *testing.T) {
	s, _ := openTemp(t)
	a := newAuditor(t)
	rec := a.next(t, AuditHead{})
	rec.Entry.Host = "test-value-not-a-real-secret!"
	err := s.AppendAudit(context.Background(), a.pub, rec)
	if err == nil || strings.Contains(err.Error(), "not-a-real-secret") {
		t.Fatalf("the error must not repeat what it was given: %v", err)
	}
}
