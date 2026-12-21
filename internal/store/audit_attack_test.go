package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
)

// These tests play someone who holds the vault file. They change, remove, move
// and add rows of the audit log directly, the way a hostile or a damaged file
// would hold them, and check that the chain says so. Everything here is done
// without the server's signing key, except where a test says it has it.

// readAudit asks every way there is to read the log, and returns the errors.
func readAudit(s *Store, server crypto.VerifyingKey) (entries, head, appendNext error) {
	ctx := context.Background()
	_, entries = readAllAudit(s, server, 2)
	_, head = s.AuditHead(ctx, server)
	return entries, head, nil
}

func requireAuditErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

const updateAudit = `UPDATE audit_entries SET %s = ? WHERE seq = ?`

// Every column of a stored entry is part of what the server signed, so changing
// any one of them, with the checks of the table satisfied, is noticed: in the
// middle of the log by reading it, and at its end also when the log is read for
// its head and when something is written onto it.
func TestChangingAnyColumnOfAStoredEntryIsNoticed(t *testing.T) {
	a := newAuditor(t)
	ctx := context.Background()
	columns := map[string]func(rec AuditRecord) any{
		"created_at": func(r AuditRecord) any { return r.Entry.Time + 1 },
		"actor_kind": func(r AuditRecord) any { return int(crypto.ActorOwner) },
		"actor":      func(r AuditRecord) any { b := r.Entry.Actor; b[0] ^= 1; return b[:] },
		"action":     func(r AuditRecord) any { return int(r.Entry.Action) + 1 },
		"result":     func(r AuditRecord) any { return int(r.Entry.Result) + 1 },
		"item_id":    func(r AuditRecord) any { b := r.Entry.Item; b[0] ^= 1; return b[:] },
		"request":    func(r AuditRecord) any { b := r.Entry.Request; b[0] ^= 1; return b[:] },
		"prev":       func(r AuditRecord) any { b := r.Entry.Prev; b[0] ^= 1; return b[:] },
		"host":       func(r AuditRecord) any { return []byte("api.example.org") },
		"command":    func(r AuditRecord) any { return []byte("/usr/bin/other") },
		"signature":  nil, // another entry's signature, below
	}
	for column, change := range columns {
		for _, seq := range []uint64{1, 3, 5} {
			s, _ := openTemp(t)
			recs, _ := a.logOf(t, s, 5)
			rec := recs[seq-1]
			var value any
			if change == nil {
				value = recs[(seq)%5].Signature // the signature of the next entry
			} else {
				value = change(rec)
			}
			damage(t, s, fmt.Sprintf(updateAudit, column), value, int64(seq)) //nolint:gosec // small test numbers

			what := fmt.Sprintf("%s of entry %d", column, seq)
			want := ErrBadAuditSignature
			if column == "prev" && seq == 1 {
				want = ErrCorrupt // entry 1 with a link is not an entry at all
			}
			entries, head, _ := readAudit(s, a.pub)
			requireAuditErr(t, what+", reading the log", entries, want)
			if seq == 5 {
				requireAuditErr(t, what+", reading the head", head, want)
				err := s.AppendAudit(ctx, a.pub, a.entry(t, 6, AuditHead{Seq: 5, Hash: fakeLink(1)}))
				requireAuditErr(t, what+", writing onto it", err, want)
				if n := countAudit(t, s); n != 5 {
					t.Errorf("%s: %d entries after a refused write", what, n)
				}
			}
		}
	}
}

// An entry that is removed, moved, repeated or added shows as a break in the
// chain, wherever it is.
func TestRemovingMovingOrAddingEntriesBreaksTheChain(t *testing.T) {
	a := newAuditor(t)
	ctx := context.Background()
	other := newAuditor(t)

	type attack struct {
		name string
		do   func(t *testing.T, s *Store, recs []AuditRecord, heads []AuditHead)
		want error
	}
	attacks := []attack{
		{"an entry in the middle removed", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 3`)
		}, ErrAuditChain},
		{"two entries in the middle removed", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq IN (2, 3)`)
		}, ErrAuditChain},
		{"the first entry removed", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 1`)
		}, ErrAuditChain},
		{"the entry before the newest removed", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 4`)
		}, ErrAuditChain},
		{"an entry removed and the ones after it renumbered", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 2`)
			damage(t, s, `UPDATE audit_entries SET seq = seq - 1 WHERE seq > 2`)
		}, ErrBadAuditSignature},
		{"two entries swapped", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `UPDATE audit_entries SET seq = 99 WHERE seq = 2`)
			damage(t, s, `UPDATE audit_entries SET seq = 2 WHERE seq = 3`)
			damage(t, s, `UPDATE audit_entries SET seq = 3 WHERE seq = 99`)
		}, ErrBadAuditSignature},
		{"an old entry copied to the end", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `INSERT INTO audit_entries SELECT 6, created_at, actor_kind, actor, action, result, item_id, request, prev, host, command, signature FROM audit_entries WHERE seq = 2`)
		}, ErrBadAuditSignature},
		{"an entry signed by another key added at the end, with the right link", func(t *testing.T, s *Store, _ []AuditRecord, heads []AuditHead) {
			insertAudit(t, s, other.next(t, heads[5]))
		}, ErrBadAuditSignature},
		{"an entry signed by another key put in the middle", func(t *testing.T, s *Store, recs []AuditRecord, heads []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 3`)
			insertAudit(t, s, other.entry(t, 3, heads[2]))
		}, ErrBadAuditSignature},
		{"the log cut at its front and entry 1 made up", func(t *testing.T, s *Store, _ []AuditRecord, _ []AuditHead) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 1`)
			insertAudit(t, s, other.entry(t, 1, AuditHead{}))
		}, ErrBadAuditSignature},
	}
	for _, at := range attacks {
		s, _ := openTemp(t)
		recs, heads := a.logOf(t, s, 5)
		at.do(t, s, recs, heads)
		entries, _, _ := readAudit(s, a.pub)
		requireAuditErr(t, at.name+", reading the log", entries, at.want)
	}

	// What stops a write onto a log that is broken near its end: the newest
	// entry, the one before it, and the first entry of the log are checked.
	for name, do := range map[string]func(t *testing.T, s *Store){
		"the first entry removed": func(t *testing.T, s *Store) { damage(t, s, `DELETE FROM audit_entries WHERE seq = 1`) },
		"the entry before the newest removed": func(t *testing.T, s *Store) {
			damage(t, s, `DELETE FROM audit_entries WHERE seq = 4`)
		},
		"the newest entry changed": func(t *testing.T, s *Store) {
			damage(t, s, fmt.Sprintf(updateAudit, "result"), 2, 5)
		},
	} {
		s, _ := openTemp(t)
		_, heads := a.logOf(t, s, 5)
		do(t, s)
		_, head, _ := readAudit(s, a.pub)
		if head == nil {
			t.Errorf("%s: the head was read from a broken log", name)
		}
		before := countAudit(t, s)
		err := s.AppendAudit(ctx, a.pub, a.next(t, heads[5]))
		if err == nil || errors.Is(err, ErrConflict) {
			t.Errorf("%s: an entry was written onto a broken log: %v", name, err)
		}
		if n := countAudit(t, s); n != before {
			t.Errorf("%s: %d entries, there were %d: one was added", name, n, before)
		}
	}
}

// insertAudit writes an entry straight into the table, as someone with the file
// would, without any of the store's checks.
func insertAudit(t *testing.T, s *Store, rec AuditRecord) {
	t.Helper()
	e := rec.Entry
	damage(t, s,
		`INSERT INTO audit_entries (seq, created_at, actor_kind, actor, action, result, item_id, request, prev, host, command, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		int64(e.Seq), e.Time, int(e.ActorKind), e.Actor[:], int(e.Action), int(e.Result), e.Item[:], e.Request[:], e.Prev[:], []byte(e.Host), []byte(e.Command), rec.Signature) //nolint:gosec // small test numbers
}

// A hole deep in the log is not looked for when something is appended, because
// that would mean reading the whole log for every entry: it is found when the
// log is read, and the read says which entry is missing.
func TestAHoleDeepInTheLogIsFoundByReadingAndNotByAppending(t *testing.T) {
	a := newAuditor(t)
	s, _ := openTemp(t)
	_, heads := a.logOf(t, s, 6)
	damage(t, s, `DELETE FROM audit_entries WHERE seq = 3`)

	err := s.AppendAudit(context.Background(), a.pub, a.next(t, heads[6]))
	if err != nil {
		t.Fatalf("appending is not meant to look that deep: %v", err)
	}
	_, readErr := readAllAudit(s, a.pub, 4)
	if !errors.Is(readErr, ErrAuditChain) || !strings.Contains(readErr.Error(), "entry 3 is missing") {
		t.Fatalf("reading the log: %v", readErr)
	}
}

// What a signature chain cannot show, pinned so that nobody assumes it can: the
// newest entries of a log can be cut off and the log is still a good chain, and
// someone who holds the server's own key can write a different history that
// holds together. Only a head that was kept earlier shows either.
func TestWhatTheChainCannotShowOnItsOwn(t *testing.T) {
	a := newAuditor(t)
	ctx := context.Background()

	t.Run("the newest entries cut off", func(t *testing.T) {
		s, _ := openTemp(t)
		_, heads := a.logOf(t, s, 5)
		damage(t, s, `DELETE FROM audit_entries WHERE seq > 3`)
		recs, err := readAllAudit(s, a.pub, 10)
		if err != nil || len(recs) != 3 {
			t.Fatalf("a log cut at its end is still a good chain: %d entries, %v", len(recs), err)
		}
		head, err := s.AuditHead(ctx, a.pub)
		if err != nil || head != heads[3] {
			t.Fatalf("head = %+v, %v", head, err)
		}
		if head == heads[5] {
			t.Fatal("the head of the cut log is the head that was kept")
		}
		// Entries can even be written again over the cut: the log goes on from entry 3.
		if err := s.AppendAudit(ctx, a.pub, a.next(t, head, func(e *crypto.AuditEntry) { e.Host = "elsewhere.example.com" })); err != nil {
			t.Fatal(err)
		}
		if h, _ := s.AuditHead(ctx, a.pub); h.Seq != 4 || h.Hash == heads[4].Hash {
			t.Fatalf("the new entry 4 must differ from the old entry 4: %+v", h)
		}
	})

	t.Run("the whole log emptied", func(t *testing.T) {
		s, _ := openTemp(t)
		a.logOf(t, s, 3)
		damage(t, s, `DELETE FROM audit_entries`)
		head, err := s.AuditHead(ctx, a.pub)
		if err != nil || head != (AuditHead{}) {
			t.Fatalf("an emptied log looks new: %+v, %v", head, err)
		}
	})

	t.Run("a history rewritten with the server's own key", func(t *testing.T) {
		s, _ := openTemp(t)
		_, heads := a.logOf(t, s, 5)
		damage(t, s, `DELETE FROM audit_entries WHERE seq > 2`)
		// Someone with the server's key writes entries 3 to 5 again, differently.
		head := heads[2]
		for range 3 {
			rec := a.next(t, head, func(e *crypto.AuditEntry) { e.Result = 3; e.Host = "rewritten.example.com" })
			if err := s.AppendAudit(ctx, a.pub, rec); err != nil {
				t.Fatal(err)
			}
			head, _ = headOf(rec)
		}
		if _, err := readAllAudit(s, a.pub, 10); err != nil {
			t.Fatalf("a rewritten chain with the right key holds together: %v", err)
		}
		if head == heads[5] {
			t.Fatal("the rewritten log has the head of the old one")
		}
		if head.Seq != heads[5].Seq {
			t.Fatalf("both logs have %d entries", heads[5].Seq)
		}
	})
}

// Someone who holds the server's own key can sign what they like, but the chain
// still has to hold together at its end when something is written onto it, and
// the head says so when it does not.
func TestTheEndOfTheLogMustFollowTheEntryBeforeIt(t *testing.T) {
	a := newAuditor(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		remove string
		forged func(heads []AuditHead) AuditRecord
		want   string
	}{
		"a newest entry that links to the wrong entry": {
			remove: `DELETE FROM audit_entries WHERE seq = 5`,
			forged: func(h []AuditHead) AuditRecord { return a.entry(t, 5, h[3]) }, // links to entry 3, not 4
			want:   "does not follow entry 4",
		},
		"a newest entry that skips the one before it": {
			remove: `DELETE FROM audit_entries WHERE seq IN (4, 5)`,
			forged: func(h []AuditHead) AuditRecord { return a.entry(t, 5, h[3]) }, // 5 right after 3
			want:   "entry 4 is missing",
		},
	} {
		s, _ := openTemp(t)
		_, heads := a.logOf(t, s, 5)
		damage(t, s, tc.remove)
		insertAudit(t, s, tc.forged(heads))
		entries, head, _ := readAudit(s, a.pub)
		requireAuditErr(t, name+", reading the log", entries, ErrAuditChain)
		requireAuditErr(t, name+", reading the head", head, ErrAuditChain)
		if head != nil && !strings.Contains(head.Error(), tc.want) {
			t.Errorf("%s: the message does not say what is wrong (%q): %v", name, tc.want, head)
		}
		before := countAudit(t, s)
		err := s.AppendAudit(ctx, a.pub, a.entry(t, 6, heads[5]))
		requireAuditErr(t, name+", writing onto it", err, ErrAuditChain)
		if countAudit(t, s) != before {
			t.Errorf("%s: an entry was written onto a broken end", name)
		}
	}

	// The entry before the newest is checked on its own too: a change in it is
	// a bad signature, not only a link that no longer fits.
	s, _ := openTemp(t)
	a.logOf(t, s, 5)
	damage(t, s, fmt.Sprintf(updateAudit, "result"), 2, 4)
	_, head, _ := readAudit(s, a.pub)
	requireAuditErr(t, "entry 4 changed, reading the head", head, ErrBadAuditSignature)
}

// A row that no entry could have been, or that the signature check refuses for
// being incomplete, is reported as damaged, never as a good entry.
func TestDamagedAuditRowsAreReportedAsDamaged(t *testing.T) {
	a := newAuditor(t)
	long := strings.Repeat("a", 256)
	// The entry that is damaged is entry 3, the newest. The values below are made
	// from its real fields, so that the only thing wrong is the one named.
	probe, _ := func() (AuditRecord, error) {
		s, _ := openTemp(t)
		recs, _ := a.logOf(t, s, 3)
		return recs[2], nil
	}()
	e := probe.Entry
	plus := func(b []byte) []byte { return append(append([]byte{}, b...), 7) }
	cases := map[string]struct {
		column string
		value  any
	}{
		"negative time":                    {"created_at", -1},
		"actor kind 0":                     {"actor_kind", 0},
		"actor kind 5":                     {"actor_kind", 5},
		"actor kind that wraps to its own": {"actor_kind", int(e.ActorKind) + 256},
		"negative actor kind that wraps":   {"actor_kind", int(e.ActorKind) - 256},
		"actor of 15 bytes":                {"actor", e.Actor[:15]},
		"actor with a byte added":          {"actor", plus(e.Actor[:])},
		"action 0":                         {"action", 0},
		"action 65536 more":                {"action", int(e.Action) + 65536},
		"action that wraps to its own":     {"action", int(e.Action) - 65536},
		"result 0":                         {"result", 0},
		"result 256":                       {"result", 256},
		"result that wraps to its own":     {"result", int(e.Result) + 256},
		"negative result that wraps":       {"result", int(e.Result) - 256},
		"item of 15 bytes":                 {"item_id", e.Item[:15]},
		"item with a byte added":           {"item_id", plus(e.Item[:])},
		"request of 63 bytes":              {"request", e.Request[:63]},
		"request with a byte added":        {"request", plus(e.Request[:])},
		"prev of 63 bytes":                 {"prev", e.Prev[:63]},
		"prev with a byte added":           {"prev", plus(e.Prev[:])},
		"host of 256 bytes":                {"host", []byte(long)},
		"command of 256 bytes":             {"command", []byte(long)},
		"a host in capitals":               {"host", []byte("API.example.com")},
		"a host with a port":               {"host", []byte("api.example.com:443")},
		"a relative command":               {"command", []byte("../bin/deploy")},
		"an agent with no id":              {"actor", make([]byte, 16)},
		"a later entry with no link":       {"prev", make([]byte, 64)},
	}
	for name, tc := range cases {
		// The newest entry, so that every way of reading meets it.
		s, _ := openTemp(t)
		a.logOf(t, s, 3)
		damage(t, s, fmt.Sprintf(updateAudit, tc.column), tc.value, 3)
		entries, head, _ := readAudit(s, a.pub)
		requireAuditErr(t, name+", reading the log", entries, ErrCorrupt)
		requireAuditErr(t, name+", reading the head", head, ErrCorrupt)
	}

	// Entry 1 with a link, and a server with an id, cannot be an entry either.
	s, _ := openTemp(t)
	a.logOf(t, s, 1)
	damage(t, s, fmt.Sprintf(updateAudit, "prev"), func() []byte { h := fakeLink(4); return h[:] }(), 1)
	entries, head, _ := readAudit(s, a.pub)
	requireAuditErr(t, "entry 1 with a link, reading the log", entries, ErrCorrupt)
	requireAuditErr(t, "entry 1 with a link, reading the head", head, ErrCorrupt)

	// A damaged signature is a bad signature, not a damaged row, and so is none.
	badSignatures := map[string][]byte{
		"cut":          {1, 1, 2, 3},
		"padded":       make([]byte, 4000),
		"wrong header": append([]byte{9, 9}, make([]byte, 3309)...),
	}
	for name, sig := range badSignatures {
		s, _ := openTemp(t)
		a.logOf(t, s, 2)
		damage(t, s, fmt.Sprintf(updateAudit, "signature"), sig, 2)
		entries, head, _ := readAudit(s, a.pub)
		requireAuditErr(t, name+" signature, reading the log", entries, ErrBadAuditSignature)
		requireAuditErr(t, name+" signature, reading the head", head, ErrBadAuditSignature)
	}
}

// What the table refuses by itself, whoever writes to it.
func TestTheAuditTableRefusesWhatNoEntryCouldBe(t *testing.T) {
	a := newAuditor(t)
	s, _ := openTemp(t)
	good := a.next(t, AuditHead{})
	e := good.Entry
	insert := func(seq int64, mutate func(args []any)) error {
		args := []any{seq, e.Time, int(e.ActorKind), e.Actor[:], int(e.Action), int(e.Result), e.Item[:], e.Request[:], e.Prev[:], []byte(e.Host), []byte(e.Command), good.Signature}
		mutate(args)
		_, err := s.db.ExecContext(context.Background(),
			`INSERT INTO audit_entries (seq, created_at, actor_kind, actor, action, result, item_id, request, prev, host, command, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, args...)
		return err
	}
	bad := map[string]func(args []any){
		"number 0":          func(a []any) { a[0] = 0 },
		"negative time":     func(a []any) { a[1] = -1 },
		"actor kind 0":      func(a []any) { a[2] = 0 },
		"actor kind 5":      func(a []any) { a[2] = 5 },
		"short actor":       func(a []any) { a[3] = []byte{1} },
		"action 0":          func(a []any) { a[4] = 0 },
		"action 65536":      func(a []any) { a[4] = 65536 },
		"result 0":          func(a []any) { a[5] = 0 },
		"result 256":        func(a []any) { a[5] = 256 },
		"short item":        func(a []any) { a[6] = []byte{1} },
		"short request":     func(a []any) { a[7] = []byte{1} },
		"short link":        func(a []any) { a[8] = []byte{1} },
		"long host":         func(a []any) { a[9] = make([]byte, 256) },
		"long command":      func(a []any) { a[10] = make([]byte, 256) },
		"no signature":      func(a []any) { a[11] = []byte{} },
		"text in a column":  func(a []any) { a[9] = "api.example.com" }, // STRICT: a blob column takes no text
		"a null link":       func(a []any) { a[8] = nil },
		"text for a number": func(a []any) { a[4] = "one" },
	}
	for name, mutate := range bad {
		if err := insert(1, mutate); err == nil {
			t.Errorf("%s: the table took it", name)
		}
	}
	if n := countAudit(t, s); n != 0 {
		t.Fatalf("%d rows", n)
	}
	if err := insert(1, func([]any) {}); err != nil {
		t.Fatalf("the good row: %v", err)
	}
	if err := insert(1, func([]any) {}); err == nil {
		t.Fatal("a number was taken twice")
	}
}
