package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

var testOpts = store.Options{BusyTimeout: 5 * time.Second}

// fixture is a vault with an empty audit log and the server that writes to it.
type fixture struct {
	st   *store.Store
	path string
	key  *crypto.SigningKey
	pub  crypto.VerifyingKey
	log  *Log
	// clock is the time the next entry is stamped with; each Append moves it on.
	mu    sync.Mutex
	clock time.Time
}

func (f *fixture) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(time.Second)
	return f.clock
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault", "vault.db")
	st, err := store.Open(context.Background(), path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	f := &fixture{st: st, path: path, key: key, pub: key.VerifyingKey(), clock: time.Unix(1_700_000_000, 0)}
	f.log, err = New(st, key, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func id(n byte) store.ID {
	var out store.ID
	for i := range out {
		out[i] = n + byte(i) //nolint:gosec // small test numbers
	}
	return out
}

// event is a complete event; each number gives a different one.
func event(n int) Event {
	return Event{
		ActorKind: crypto.ActorAgent,
		Actor:     id(byte(n)), //nolint:gosec // small test numbers
		Action:    SecretUsedHTTP,
		Result:    OK,
		Item:      id(byte(n + 100)), //nolint:gosec // small test numbers
		Host:      "api.example.com",
	}
}

// fill writes n events and returns the head after each, where heads[0] is the
// head of the empty log.
func (f *fixture) fill(t testing.TB, n int) []Head {
	t.Helper()
	heads := []Head{{}}
	for i := 1; i <= n; i++ {
		h, err := f.log.Append(context.Background(), event(i))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		heads = append(heads, h)
	}
	return heads
}

func (f *fixture) verify(opts VerifyOptions) (Report, error) {
	if opts.PageSize == 0 {
		opts.PageSize = 4
	}
	return Verify(context.Background(), f.st, f.pub, opts)
}

// tamper changes the file the way someone who holds it would, through a second
// connection that knows nothing about the store.
func (f *fixture) tamper(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // nothing is left to lose
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestAnEventBecomesASignedLinkedEntry(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	h1, err := f.log.Append(ctx, event(1))
	if err != nil {
		t.Fatal(err)
	}
	h2, err := f.log.Append(ctx, Event{
		ActorKind: crypto.ActorServer, Action: BreakGlassCancelled, Result: Cancelled,
		Command: "/usr/bin/deploy", Request: [crypto.AuditHashSize]byte{9},
	})
	if err != nil {
		t.Fatal(err)
	}
	if h1.Seq != 1 || h2.Seq != 2 || h1.Hash == h2.Hash || h1.Hash.IsZero() {
		t.Fatalf("heads: %+v %+v", h1, h2)
	}
	recs, err := f.st.AuditEntries(ctx, f.pub, Head{}, 10)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%d entries, %v", len(recs), err)
	}
	e1, e2 := recs[0].Entry, recs[1].Entry
	ev := event(1)
	if e1.Seq != 1 || !e1.Prev.IsZero() || e1.Time != 1_700_000_001 || e1.ActorKind != crypto.ActorAgent ||
		e1.Actor != ev.Actor || e1.Action != uint16(SecretUsedHTTP) || e1.Result != uint8(OK) ||
		e1.Item != ev.Item || e1.Host != "api.example.com" || e1.Command != "" {
		t.Errorf("entry 1 = %+v", e1)
	}
	if e2.Seq != 2 || e2.Prev != h1.Hash || e2.Time != 1_700_000_002 || e2.ActorKind != crypto.ActorServer ||
		e2.Command != "/usr/bin/deploy" || e2.Request[0] != 9 || e2.Item != ([crypto.AuditIDSize]byte{}) {
		t.Errorf("entry 2 = %+v", e2)
	}
	end, err := f.st.AuditHead(ctx, f.pub)
	if err != nil || end != h2 {
		t.Fatalf("the head the log returned is not the one in the vault: %+v vs %+v (%v)", h2, end, err)
	}
	if f.log.VerifyingKey() != f.pub {
		t.Fatal("the log reports a different key")
	}
}

func TestOnlyKnownCompleteEventsAreWritten(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		change func(*Event)
		want   error
	}{
		"no action":              {func(e *Event) { e.Action = 0 }, ErrUnknownEvent},
		"an action nobody knows": {func(e *Event) { e.Action = 9999 }, ErrUnknownEvent},
		"no result":              {func(e *Event) { e.Result = 0 }, ErrUnknownEvent},
		"a result nobody knows":  {func(e *Event) { e.Result = 77 }, ErrUnknownEvent},
		"no actor kind":          {func(e *Event) { e.ActorKind = 0 }, store.ErrInvalid},
		"an agent with no id":    {func(e *Event) { e.Actor = store.ID{} }, store.ErrInvalid},
		"a server with an id":    {func(e *Event) { e.ActorKind = crypto.ActorServer }, store.ErrInvalid},
		"a host with a port":     {func(e *Event) { e.Host = "api.example.com:443" }, store.ErrInvalid},
		"a secret as a host":     {func(e *Event) { e.Host = "test-value-not-a-real-secret!" }, store.ErrInvalid},
		"a relative program":     {func(e *Event) { e.Command = "../deploy" }, store.ErrInvalid},
	} {
		ev := event(1)
		tc.change(&ev)
		_, err := f.log.Append(ctx, ev)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "not-a-real-secret") {
			t.Errorf("%s: the error repeats the data: %v", name, err)
		}
	}
	rep, err := f.verify(VerifyOptions{})
	if err != nil || rep.Entries != 0 {
		t.Fatalf("entries were written by refused events: %+v, %v", rep, err)
	}
}

func TestAClockBeforeNineteenSeventyWritesNothing(t *testing.T) {
	f := newFixture(t)
	log, err := New(f.st, f.key, func() time.Time { return time.Unix(-1, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(context.Background(), event(1)); !errors.Is(err, ErrNoClock) {
		t.Fatalf("got %v", err)
	}
	// 1970 itself is a time.
	log, _ = New(f.st, f.key, func() time.Time { return time.Unix(0, 0) })
	if _, err := log.Append(context.Background(), event(1)); err != nil {
		t.Fatal(err)
	}
}

func TestNewNeedsAVaultAndAKey(t *testing.T) {
	f := newFixture(t)
	if _, err := New(nil, f.key, nil); err == nil {
		t.Error("no vault")
	}
	if _, err := New(f.st, nil, nil); !errors.Is(err, crypto.ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	// A key that is destroyed later is noticed when the log tries to sign.
	dead, _ := crypto.NewSigningKey()
	log, err := New(f.st, dead, nil)
	if err != nil {
		t.Fatal(err)
	}
	dead.Destroy()
	if _, err := log.Append(context.Background(), event(1)); !errors.Is(err, crypto.ErrNoKey) {
		t.Errorf("a destroyed key: %v", err)
	}
	if rep, err := f.verify(VerifyOptions{}); err != nil || rep.Entries != 0 {
		t.Errorf("a destroyed key wrote something: %+v, %v", rep, err)
	}
	log, err = New(f.st, f.key, nil) // the real clock
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().Unix()
	if _, err := log.Append(context.Background(), event(1)); err != nil {
		t.Fatal(err)
	}
	recs, _ := f.st.AuditEntries(context.Background(), f.pub, Head{}, 1)
	if at := recs[0].Entry.Time; at < before || at > time.Now().Unix() {
		t.Fatalf("entry stamped %d, now is about %d", at, before)
	}
}

func TestACancelledContextWritesNothing(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.log.Append(ctx, event(1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if rep, err := f.verify(VerifyOptions{}); err != nil || rep.Entries != 0 {
		t.Fatalf("%+v, %v", rep, err)
	}
}

// Logs in one process and in other handles on the same file write at once: every
// entry gets its own number, and the chain holds.
func TestWritersOnOneFileKeepOneChain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	second, err := store.Open(ctx, f.path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	other, err := New(second, f.key, f.now)
	if err != nil {
		t.Fatal(err)
	}
	const perWriter = 12
	logs := []*Log{f.log, f.log, other, other}
	var wg sync.WaitGroup
	errs := make(chan error, len(logs)*perWriter)
	for w, l := range logs {
		for i := range perWriter {
			wg.Go(func() {
				_, err := l.Append(ctx, event(w*perWriter+i+1))
				errs <- err
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	rep, err := f.verify(VerifyOptions{PageSize: 5})
	if err != nil || rep.Entries != uint64(len(logs)*perWriter) {
		t.Fatalf("%+v, %v", rep, err)
	}
}

func TestALogWithATamperedEndDoesNotGrow(t *testing.T) {
	for name, damage := range map[string]string{
		"the newest entry changed":              `UPDATE audit_entries SET result = 3 WHERE seq = 5`,
		"the entry before the newest removed":   `DELETE FROM audit_entries WHERE seq = 4`,
		"the first entry removed":               `DELETE FROM audit_entries WHERE seq = 1`,
		"the entry before the newest changed":   `UPDATE audit_entries SET action = 31 WHERE seq = 4`,
		"the newest entry's signature replaced": `UPDATE audit_entries SET signature = (SELECT signature FROM audit_entries WHERE seq = 4) WHERE seq = 5`,
	} {
		f := newFixture(t)
		f.fill(t, 5)
		f.tamper(t, damage)
		_, err := f.log.Append(context.Background(), event(6))
		if !errors.Is(err, store.ErrBadAuditSignature) && !errors.Is(err, store.ErrAuditChain) {
			t.Errorf("%s: an entry was written onto it, or the error is wrong: %v", name, err)
		}
		var n int
		f.tamperCount(t, &n)
		if n > 5 {
			t.Errorf("%s: the log grew", name)
		}
	}
}

func (f *fixture) tamperCount(t *testing.T, n *int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // nothing is left to lose
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_entries`).Scan(n); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyChecksTheWholeLogWhateverThePageSize(t *testing.T) {
	f := newFixture(t)
	heads := f.fill(t, 25)
	want := heads[25]
	for _, page := range []int{1, 2, 7, 24, 25, 26, 1000} {
		rep, err := f.verify(VerifyOptions{PageSize: page})
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		if rep.Entries != 25 || rep.Head != want || rep.MatchedKept {
			t.Errorf("page %d: %+v", page, rep)
		}
	}
	if _, err := Verify(context.Background(), f.st, f.pub, VerifyOptions{PageSize: 0}); err == nil {
		t.Error("a page size of 0 was accepted")
	}
	if _, err := Verify(context.Background(), f.st, f.pub, VerifyOptions{PageSize: -3}); err == nil {
		t.Error("a negative page size was accepted")
	}
}

func TestAnEmptyLogChecksOut(t *testing.T) {
	f := newFixture(t)
	rep, err := f.verify(VerifyOptions{})
	if err != nil || rep != (Report{}) {
		t.Fatalf("%+v, %v", rep, err)
	}
	// But it cannot be the log somebody kept an entry of.
	kept := Head{Seq: 1, Hash: crypto.AuditHash{1}}
	if _, err := f.verify(VerifyOptions{Kept: &kept}); !errors.Is(err, ErrBehindHead) {
		t.Fatalf("an emptied log: %v", err)
	}
}

func TestVerifyNamesWhatIsWrongAndWhere(t *testing.T) {
	tests := []struct {
		name   string
		damage string
		want   error
		entry  string
	}{
		{"an entry changed", `UPDATE audit_entries SET result = 3 WHERE seq = 7`, store.ErrBadAuditSignature, "audit entry 7"},
		{"the time of an entry changed", `UPDATE audit_entries SET created_at = created_at + 1 WHERE seq = 2`, store.ErrBadAuditSignature, "audit entry 2"},
		{"the newest entry changed", `UPDATE audit_entries SET host = X'6f74686572' WHERE seq = 10`, store.ErrBadAuditSignature, "audit entry 10"},
		{"an entry removed", `DELETE FROM audit_entries WHERE seq = 5`, store.ErrAuditChain, "entry 5 is missing"},
		{"the first entry removed", `DELETE FROM audit_entries WHERE seq = 1`, store.ErrAuditChain, "entry 1 is missing"},
		{"two entries swapped", `UPDATE audit_entries SET seq = 99 WHERE seq = 4; UPDATE audit_entries SET seq = 4 WHERE seq = 5; UPDATE audit_entries SET seq = 5 WHERE seq = 99`, store.ErrBadAuditSignature, "audit entry"},
		{"an entry copied over another", `UPDATE audit_entries SET (actor, action, result, item_id, request, host, command, signature, prev, created_at) = (SELECT actor, action, result, item_id, request, host, command, signature, prev, created_at FROM audit_entries WHERE seq = 3) WHERE seq = 6`, store.ErrBadAuditSignature, "audit entry 6"},
	}
	for _, tc := range tests {
		f := newFixture(t)
		f.fill(t, 10)
		f.tamper(t, tc.damage)
		_, err := f.verify(VerifyOptions{})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.entry) {
			t.Errorf("%s: the message does not say where (%q): %v", tc.name, tc.entry, err)
		}
	}

	// The wrong key: a log somebody else signed is not this server's.
	f := newFixture(t)
	f.fill(t, 3)
	stranger, _ := crypto.NewSigningKey()
	defer stranger.Destroy()
	_, err := Verify(context.Background(), f.st, stranger.VerifyingKey(), VerifyOptions{PageSize: 4})
	if !errors.Is(err, store.ErrBadAuditSignature) {
		t.Errorf("another key: %v", err)
	}
	_, err = Verify(context.Background(), f.st, crypto.VerifyingKey{}, VerifyOptions{PageSize: 4})
	if !errors.Is(err, store.ErrInvalid) {
		t.Errorf("no key: %v", err)
	}
}

// A good chain can still be the wrong log. Only a head kept from an earlier check
// shows it, and these tests are the proof both that it does and that nothing else
// does.
func TestAKeptHeadShowsWhatTheChainCannot(t *testing.T) {
	// Without it, a log cut at its end is a good log.
	f := newFixture(t)
	heads := f.fill(t, 12)
	kept := heads[12]
	f.tamper(t, `DELETE FROM audit_entries WHERE seq > 8`)
	rep, err := f.verify(VerifyOptions{})
	if err != nil || rep.Entries != 8 || rep.Head != heads[8] {
		t.Fatalf("a cut log without a kept head: %+v, %v", rep, err)
	}
	// With it, it is not.
	if _, err := f.verify(VerifyOptions{Kept: &kept}); !errors.Is(err, ErrBehindHead) {
		t.Fatalf("a cut log with a kept head: %v", err)
	} else if !strings.Contains(err.Error(), "ends at entry 8") || !strings.Contains(err.Error(), "kept entry 12") {
		t.Fatalf("the message should say both numbers: %v", err)
	}
	// An older kept head is still in it, and the report says so.
	old := heads[5]
	rep, err = f.verify(VerifyOptions{Kept: &old})
	if err != nil || !rep.MatchedKept {
		t.Fatalf("an older kept head: %+v, %v", rep, err)
	}

	// The server's own key rewrites the log from entry 6 on, with different
	// content, so that it is as long as before and every signature and link is good.
	f = newFixture(t)
	heads = f.fill(t, 12)
	f.tamper(t, `DELETE FROM audit_entries WHERE seq > 5`)
	for i := 6; i <= 12; i++ {
		ev := event(i)
		ev.Result = Failed
		if _, err := f.log.Append(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	rep, err = f.verify(VerifyOptions{})
	if err != nil || rep.Entries != 12 || rep.MatchedKept || rep.Head == heads[12] {
		t.Fatalf("a rewritten log, no kept head: %+v, %v", rep, err)
	}
	for _, seq := range []int{6, 9, 12} { // the entries the rewrite changed
		kept := heads[seq]
		if _, err := f.verify(VerifyOptions{Kept: &kept}); !errors.Is(err, ErrNotTheKeptHead) {
			t.Errorf("kept entry %d of the old log: %v", seq, err)
		}
	}
	for _, seq := range []int{1, 3, 5} { // the entries before it are the same
		kept := heads[seq]
		rep, err := f.verify(VerifyOptions{Kept: &kept})
		if err != nil || !rep.MatchedKept {
			t.Errorf("kept entry %d: %+v, %v", seq, rep, err)
		}
	}

	// The kept head of the newest entry of an intact log matches.
	f = newFixture(t)
	heads = f.fill(t, 6)
	for seq, h := range heads[1:] {
		kept := h
		rep, err := f.verify(VerifyOptions{Kept: &kept, PageSize: 2})
		if err != nil || !rep.MatchedKept || rep.Entries != 6 {
			t.Errorf("kept entry %d: %+v, %v", seq+1, rep, err)
		}
	}
	// Right number, wrong hash.
	bad := heads[4]
	bad.Hash[10] ^= 1
	if _, err := f.verify(VerifyOptions{Kept: &bad}); !errors.Is(err, ErrNotTheKeptHead) {
		t.Errorf("wrong hash: %v", err)
	}
	// A kept head that is not one.
	for name, h := range map[string]Head{
		"the empty head": {},
		"no hash":        {Seq: 3},
		"no number":      {Hash: heads[3].Hash},
	} {
		if _, err := f.verify(VerifyOptions{Kept: &h}); !errors.Is(err, ErrBadHead) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A log that is broken is reported as broken, kept head or not.
	f.tamper(t, `UPDATE audit_entries SET result = 3 WHERE seq = 2`)
	if _, err := f.verify(VerifyOptions{Kept: &heads[6]}); !errors.Is(err, store.ErrBadAuditSignature) {
		t.Errorf("a broken log with a kept head: %v", err)
	}
}

func TestVerifyHonoursTheContext(t *testing.T) {
	f := newFixture(t)
	f.fill(t, 3)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(ctx, f.st, f.pub, VerifyOptions{PageSize: 2}); err == nil {
		t.Fatal("a cancelled context was ignored")
	}
}

func TestEntriesWrittenForEveryActorKindVerify(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, ev := range []Event{
		{ActorKind: crypto.ActorOwner, Actor: id(1), Action: GrantIssued, Result: OK, Item: id(2)},
		{ActorKind: crypto.ActorAgent, Actor: id(3), Action: SecretUsedRun, Result: Denied, Item: id(2), Command: "deploy"},
		{ActorKind: crypto.ActorDevice, Actor: id(4), Action: BreakGlassApproved, Result: OK},
		{ActorKind: crypto.ActorServer, Action: VaultLocked, Result: OK},
	} {
		if _, err := f.log.Append(ctx, ev); err != nil {
			t.Fatalf("%+v: %v", ev, err)
		}
	}
	if rep, err := f.verify(VerifyOptions{PageSize: 3}); err != nil || rep.Entries != 4 {
		t.Fatalf("%+v, %v", rep, err)
	}
}

func TestTheLogHoldsNothingButIdsAndPlainNames(t *testing.T) {
	f := newFixture(t)
	f.fill(t, 3)
	var raw []byte
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // nothing is left to lose
	rows, err := db.QueryContext(context.Background(), `SELECT host || command FROM audit_entries`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	if got := string(raw); strings.Count(got, "api.example.com") != 3 || len(got) != 3*len("api.example.com") {
		t.Fatalf("the only text in the log is the host: %q", got)
	}
}

func TestEventErrorsAreConstants(t *testing.T) {
	for _, err := range []error{ErrUnknownEvent, ErrNoClock, ErrBehindHead, ErrNotTheKeptHead, ErrBadHead} {
		if strings.ContainsAny(err.Error(), "%") {
			t.Errorf("%v: looks like a format string", err)
		}
	}
	_ = fmt.Sprint() // keep fmt for the table tests above
}
