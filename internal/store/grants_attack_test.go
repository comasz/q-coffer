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
	"github.com/comasz/q-coffer/internal/vault"
)

// These tests play the server. It holds the file and can write any row, with
// the table's own checks in force as for any other writer; it knows every
// public key, but it cannot sign as the owner. A grant that the owner did not
// make, or made differently, must be refused whatever the row says.

// readGrants asks every way there is for the grants of an agent and an item and
// returns the errors, which are the answers.
func readGrants(s *Store, owner crypto.VerifyingKey, agent [crypto.AgentHashSize]byte, item ID) []error {
	ctx := context.Background()
	_, e1 := s.CurrentGrant(ctx, owner, agent, item)
	_, e2 := s.CurrentGrants(ctx, owner, agent)
	_, e3 := s.NewestSerial(ctx, owner, agent, item)
	return []error{e1, e2, e3}
}

func requireEvery(t *testing.T, what string, errs []error, want error) {
	t.Helper()
	for i, err := range errs {
		if !errors.Is(err, want) {
			t.Errorf("%s: read %d gave %v, want %v", what, i, err, want)
		}
	}
}

// damage writes a row the way a damaged or hostile file would hold it: the
// table's checks and the foreign keys are switched off for this one statement.
func damage(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // a connection that cannot close has nothing left to lose
	for _, q := range []string{`PRAGMA ignore_check_constraints = ON`, `PRAGMA foreign_keys = OFF`} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.ExecContext(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

const updateGrant = `UPDATE grants SET %s = ? WHERE agent = ? AND item_id = ? AND serial = ?`

// Every column of a stored grant is part of what the owner signed, so changing
// any one of them, with the checks of the table satisfied, is noticed.
func TestChangingAnyColumnOfAStoredGrantIsNoticed(t *testing.T) {
	g := newGranter(t)
	item, other := testID(40), testID(41)
	for _, name := range []string{"agent", "item_id", "serial", "issued_at", "expires_at", "flags", "hosts", "commands", "signature"} {
		s := vaultWithItems(t, sealerFor(t, g), item, other)
		ctx := context.Background()
		sg := g.issue(item, 1, func(s *vault.GrantSpec) {
			s.Hosts = []string{"api.example.com", "b.example.com"}
			s.Commands = []string{"gh", "git"}
		})
		if err := s.PutGrant(ctx, g.pub, sg); err != nil {
			t.Fatal(err)
		}
		stranger := g.other()
		newSig := bytes.Clone(sg.Signature)
		newSig[len(newSig)/2] ^= 1
		change := map[string]any{
			"agent":      stranger.hash[:],
			"item_id":    other[:],
			"serial":     2,
			"issued_at":  sg.Grant.IssuedAt + 1,
			"expires_at": sg.Grant.ExpiresAt + 1,
			"flags":      flagReveal,
			"hosts":      encodeList([]string{"api.example.com", "c.example.com"}),
			"commands":   encodeList([]string{"gh", "sh"}),
			"signature":  newSig,
		}[name]
		tamper(t, s, fmt.Sprintf(updateGrant, name), change, sg.Grant.Agent[:], item[:], 1)

		// The grant is now filed under what was written; ask for it there.
		agent, id := g.hash, item
		if name == "agent" {
			agent = stranger.hash
		}
		if name == "item_id" {
			id = other
		}
		requireEvery(t, name, readGrants(s, g.pub, agent, id), ErrBadSignature)
	}
}

// A row that the owner signed for one agent or item and that is copied under
// another name keeps its signature and means nothing there.
func TestAGrantMovedToAnotherAgentOrItemIsRefused(t *testing.T) {
	g := newGranter(t)
	item, other := testID(42), testID(43)
	s := vaultWithItems(t, sealerFor(t, g), item, other)
	ctx := context.Background()
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 1, func(s *vault.GrantSpec) { s.Reveal = true })); err != nil {
		t.Fatal(err)
	}
	const copyRow = `INSERT INTO grants (agent, item_id, serial, issued_at, expires_at, flags, hosts, commands, signature)
		SELECT ?, ?, serial, issued_at, expires_at, flags, hosts, commands, signature FROM grants WHERE agent = ? AND item_id = ?`
	stranger := g.other() // an agent the owner never gave anything
	tamper(t, s, copyRow, stranger.hash[:], item[:], g.hash[:], item[:])
	tamper(t, s, copyRow, g.hash[:], other[:], g.hash[:], item[:])

	requireEvery(t, "to another agent", readGrants(s, g.pub, stranger.hash, item), ErrBadSignature)
	requireEvery(t, "to another item", readGrants(s, g.pub, g.hash, other), ErrBadSignature)
	// The original is untouched.
	if _, err := s.CurrentGrant(ctx, g.pub, g.hash, item); err != nil {
		t.Fatalf("the original: %v", err)
	}
}

// If the newest grant is forged, the answer is the error. Handing back the
// older grant under it would give the agent what the owner has since replaced.
func TestAForgedNewestGrantDoesNotFallBackToAnOlderOne(t *testing.T) {
	g := newGranter(t)
	item := testID(44)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()
	for serial := uint64(1); serial <= 2; serial++ {
		if err := s.PutGrant(ctx, g.pub, g.issue(item, serial)); err != nil {
			t.Fatal(err)
		}
	}
	// The server writes a grant of its own, with the next serial, signed by a key
	// of its own.
	forger := newGranter(t)
	forged := forger.issue(item, 3, func(s *vault.GrantSpec) { s.Agent = g.agentK; s.Reveal = true; s.NoExpiry = true })
	if forged.Grant.Agent != g.hash {
		t.Fatal("the test grant is not for the agent")
	}
	tamper(t, s,
		`INSERT INTO grants (agent, item_id, serial, issued_at, expires_at, flags, hosts, commands, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.hash[:], item[:], 3, forged.Grant.IssuedAt, forged.Grant.ExpiresAt, flagReveal|flagNoExpiry,
		encodeList(forged.Grant.Hosts), encodeList(forged.Grant.Commands), forged.Signature)
	requireEvery(t, "forged serial 3", readGrants(s, g.pub, g.hash, item), ErrBadSignature)

	// The same when the newest is the owner's but its signature was damaged.
	tamper(t, s, `DELETE FROM grants WHERE serial = 3`)
	if _, err := s.CurrentGrant(ctx, g.pub, g.hash, item); err != nil {
		t.Fatalf("with the forgery gone: %v", err)
	}
	tamper(t, s, `UPDATE grants SET signature = zeroblob(length(signature)) WHERE serial = 2`)
	requireEvery(t, "damaged serial 2", readGrants(s, g.pub, g.hash, item), ErrBadSignature)
}

// The limit of a signature, stated in the docs and pinned here. Whoever holds the
// file can remove the newest grant and show the one before it, with its own good
// signature. The store cannot tell; the helper has to remember the highest serial
// it has seen, and the audit log shows the change afterwards.
func TestAHiddenNewestGrantShowsAsAnOlderOne(t *testing.T) {
	g := newGranter(t)
	item := testID(45)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 1)); err != nil {
		t.Fatal(err)
	}
	// Serial 2 takes access away.
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 2, func(s *vault.GrantSpec) { s.Hosts, s.Commands = nil, nil })); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `DELETE FROM grants WHERE serial = 2`)
	cur, err := s.CurrentGrant(ctx, g.pub, g.hash, item)
	if err != nil || cur.Grant.Serial != 1 || len(cur.Grant.Hosts) != 1 {
		t.Fatalf("the older grant is shown as current: %+v, %v", cur.Grant, err)
	}
	// A reader that remembers it has seen serial 2 refuses it.
	chk := vault.Checker{Owner: g.pub}
	_, err = chk.Authorize(vault.SignedGrant{Grant: cur.Grant, Signature: cur.Signature}, g.agentK, [crypto.ItemIDSize]byte(item),
		vault.Use{Kind: vault.UseHTTP, Host: "api.example.com"}, 2, grantNow)
	if !errors.Is(err, vault.ErrSuperseded) {
		t.Fatalf("a checker that has seen serial 2 must refuse serial 1: %v", err)
	}
}

// The list of an agent's grants is only as good as its worst entry: one forged
// grant, first, in the middle or last, fails the whole answer.
func TestEveryGrantInAnAgentsListIsChecked(t *testing.T) {
	g := newGranter(t)
	items := []ID{testID(51), testID(52), testID(53)}
	for _, bad := range items {
		s := vaultWithItems(t, sealerFor(t, g), items...)
		for _, item := range items {
			if err := s.PutGrant(context.Background(), g.pub, g.issue(item, 1)); err != nil {
				t.Fatal(err)
			}
		}
		list, err := s.CurrentGrants(context.Background(), g.pub, g.hash)
		if err != nil || len(list) != 3 {
			t.Fatalf("before the change: %d grants, %v", len(list), err)
		}
		tamper(t, s, `UPDATE grants SET flags = 1 WHERE item_id = ?`, bad[:]) // reveal switched on by the server
		if _, err := s.CurrentGrants(context.Background(), g.pub, g.hash); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a forged grant for item %s in a list of three: %v", bad, err)
		}
	}
}

func TestAnotherOwnersKeyDoesNotReadTheGrants(t *testing.T) {
	g := newGranter(t)
	item := testID(46)
	s := vaultWithItems(t, sealerFor(t, g), item)
	if err := s.PutGrant(context.Background(), g.pub, g.issue(item, 1)); err != nil {
		t.Fatal(err)
	}
	requireEvery(t, "another key", readGrants(s, newGranter(t).pub, g.hash, item), ErrBadSignature)
	requireEvery(t, "the agent's key", readGrants(s, g.agentK, g.hash, item), ErrBadSignature)
	requireEvery(t, "no key", readGrants(s, crypto.VerifyingKey{}, g.hash, item), ErrInvalid)
}

// Rows that the table's checks would have stopped, or that no grant could make,
// are reported as damaged and never returned, by every read.
func TestDamagedGrantRowsAreReportedAsDamaged(t *testing.T) {
	g := newGranter(t)
	item := testID(47)
	good := g.issue(item, 1)
	cases := map[string]struct {
		column string
		value  any
	}{
		"flags with a stray bit": {"flags", 8},
		"negative flags":         {"flags", -1},
		"flags that look like 0": {"flags", -8}, // the low three bits are clear, so only the range check sees it
		"serial zero":            {"serial", 0},
		"negative issue time":    {"issued_at", -1},
		"negative expiry":        {"expires_at", -1},
		"no-expiry with a time":  {"flags", flagNoExpiry},
		"hosts: empty":           {"hosts", []byte{}},
		"hosts: truncated":       {"hosts", encodeList(good.Grant.Hosts)[:5]},
		"hosts: extra byte":      {"hosts", append(encodeList(good.Grant.Hosts), 0)},
		"hosts: 65 entries":      {"hosts", append([]byte{65}, bytes.Repeat([]byte{1, 'a'}, 65)...)},
		"hosts: empty entry":     {"hosts", []byte{1, 0}},
		"hosts: upper case":      {"hosts", encodeList([]string{"API.example.com"})},
		"hosts: a port":          {"hosts", encodeList([]string{"api.example.com:443"})},
		"hosts: out of order":    {"hosts", encodeList([]string{"b.example.com", "a.example.com"})},
		"commands: a repeat":     {"commands", encodeList([]string{"gh", "gh"})},
		"commands: relative":     {"commands", encodeList([]string{"./gh"})},
		"commands: truncated":    {"commands", []byte{1, 9, 'g'}},
		"item id: 15 bytes":      {"item_id", item[:15]},
	}
	for name, tc := range cases {
		s := vaultWithItems(t, sealerFor(t, g), item)
		if err := s.PutGrant(context.Background(), g.pub, good); err != nil {
			t.Fatal(err)
		}
		damage(t, s, fmt.Sprintf(updateGrant, tc.column), tc.value, good.Grant.Agent[:], item[:], 1)
		errs := readGrants(s, g.pub, g.hash, item)
		if tc.column == "item_id" {
			// The row is no longer under the item, so only the list of the agent's
			// grants can find it.
			errs = errs[1:2]
		}
		for i, err := range errs {
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("%s: read %d gave %v, want a damaged record", name, i, err)
			}
		}
	}
}

// Two handles on one file race to store a grant with the same serial: one wins.
func TestRacingWritersOfOneSerialHaveOneWinner(t *testing.T) {
	g := newGranter(t)
	item := testID(48)
	s, path := openTemp(t)
	z := sealerFor(t, g)
	ctx := context.Background()
	if err := s.CreateItem(ctx, g.pub, z.version(item, 1, "test-value-not-a-real-secret", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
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
	for serial := uint64(1); serial <= 8; serial++ {
		var wg sync.WaitGroup
		results := make([]error, racers)
		for i, h := range handles {
			// Each racer asks for something different under the same serial.
			sg := g.issue(item, serial, func(s *vault.GrantSpec) { s.Hosts = []string{fmt.Sprintf("racer%d.example.com", i)} })
			wg.Go(func() { results[i] = h.PutGrant(ctx, g.pub, sg) })
		}
		wg.Wait()
		var won int
		for _, err := range results {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrConflict):
				t.Fatalf("serial %d: %v", serial, err)
			}
		}
		if won != 1 {
			t.Fatalf("serial %d had %d winners", serial, won)
		}
	}
	if n := countGrants(t, s); n != 8 {
		t.Fatalf("%d rows for 8 serials", n)
	}
}

// What the table refuses by itself, whoever writes to it.
func TestTheGrantsTableRefusesWhatNoGrantCouldBe(t *testing.T) {
	g := newGranter(t)
	item := testID(49)
	s := vaultWithItems(t, sealerFor(t, g), item)
	sig := bytes.Repeat([]byte{7}, 16)
	list := []byte{0}
	agent := g.hash[:]
	row := func(agent, item []byte, serial, issued, expires, flags int, hosts, commands, sig []byte) error {
		_, err := s.db.Exec(`INSERT INTO grants (agent, item_id, serial, issued_at, expires_at, flags, hosts, commands, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			agent, item, serial, issued, expires, flags, hosts, commands, sig)
		return err
	}
	unknown := testID(200)
	for name, err := range map[string]error{
		"a short agent":     row(agent[:63], item[:], 1, 0, 0, 4, list, list, sig),
		"a short item":      row(agent, item[:15], 1, 0, 0, 4, list, list, sig),
		"an unknown item":   row(agent, unknown[:], 1, 0, 0, 4, list, list, sig),
		"serial 0":          row(agent, item[:], 0, 0, 0, 4, list, list, sig),
		"flags 8":           row(agent, item[:], 1, 0, 0, 8, list, list, sig),
		"empty hosts":       row(agent, item[:], 1, 0, 0, 4, []byte{}, list, sig),
		"empty commands":    row(agent, item[:], 1, 0, 0, 4, list, []byte{}, sig),
		"a short signature": row(agent, item[:], 1, 0, 0, 4, list, list, []byte{1, 1}),
	} {
		if err == nil {
			t.Errorf("%s: the table took it", name)
		}
	}
	if err := row(agent, item[:], 1, 0, 0, 4, list, list, sig); err != nil {
		t.Fatalf("a row of the right shape was refused: %v", err)
	}
	if err := row(agent, item[:], 1, 5, 6, 0, list, list, sig); err == nil {
		t.Error("a serial was stored twice")
	}
}

// The two ends of the clock are grants like any other: the store has no opinion
// about when. They are stored in order of serial, as a store must.
func TestGrantsAtTheEdgesOfTimeAreKept(t *testing.T) {
	g := newGranter(t)
	item := testID(50)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()
	for _, tc := range []crypto.Grant{
		{Serial: 1, IssuedAt: 0, ExpiresAt: 1},
		{Serial: 2, IssuedAt: math.MaxInt64 - 1, ExpiresAt: math.MaxInt64},
		{Serial: 3, IssuedAt: 0, NoExpiry: true},
	} {
		tc.ItemID, tc.Agent = [crypto.ItemIDSize]byte(item), g.hash
		sig, err := crypto.SignGrant(g.owner, tc)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.PutGrant(ctx, g.pub, SignedGrant{Grant: tc, Signature: sig}); err != nil {
			t.Fatalf("serial %d: %v", tc.Serial, err)
		}
		got, err := s.CurrentGrant(ctx, g.pub, g.hash, item)
		if err != nil || !sameGrant(got.Grant, tc) {
			t.Fatalf("serial %d came back as %+v, %v", tc.Serial, got.Grant, err)
		}
	}
}

func TestStoredListsAreRead(t *testing.T) {
	for name, list := range map[string][]string{
		"empty":   nil,
		"one":     {"a"},
		"two":     {"a.example.com", "b"},
		"longest": {strings.Repeat("x", 255)},
		"64":      strings.Fields(strings.Repeat("h ", 64)),
	} {
		b := encodeList(list)
		got, err := decodeList(b)
		if err != nil || len(got) != len(list) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
		for i := range list {
			if got[i] != list[i] {
				t.Errorf("%s: entry %d is %q", name, i, got[i])
			}
		}
	}
	for name, b := range map[string][]byte{
		"nothing":                 nil,
		"65 entries":              append([]byte{65}, bytes.Repeat([]byte{1, 'a'}, 65)...),
		"count without data":      {1},
		"an empty entry":          {1, 0},
		"a cut entry":             {1, 3, 'a', 'b'},
		"one entry too few":       {2, 1, 'a'},
		"a byte left over":        {1, 1, 'a', 0},
		"an empty list with data": {0, 1, 'a'},
	} {
		if got, err := decodeList(b); err == nil {
			t.Errorf("%s: accepted as %q", name, got)
		}
	}
}

// FuzzDecodeList compares the parser with a second, simpler reading of the
// format, and checks that what it accepts is written back exactly as it was
// read: one list has one spelling.
func FuzzDecodeList(f *testing.F) {
	f.Add([]byte{0})
	f.Add(encodeList([]string{"api.example.com", "b.example.com"}))
	f.Add([]byte{1, 255})
	f.Add([]byte{64, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := decodeList(b)
		want, ok := modelList(b)
		if (err == nil) != ok {
			t.Fatalf("% x: the parser said %v, the model said %v", b, err, ok)
		}
		if err != nil {
			if got != nil {
				t.Fatal("a refused list came with entries")
			}
			return
		}
		if len(got) != len(want) {
			t.Fatalf("% x: %q against %q", b, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("% x: entry %d: %q against %q", b, i, got[i], want[i])
			}
		}
		if !bytes.Equal(encodeList(got), b) {
			t.Fatalf("% x was accepted but is written back as % x", b, encodeList(got))
		}
	})
}

// modelList reads the list format in the plainest way: the whole input must be
// consumed, with 1 to 255 bytes per entry and at most 64 entries.
func modelList(b []byte) ([]string, bool) {
	if len(b) < 1 {
		return nil, false
	}
	count, i := int(b[0]), 1
	if count > 64 {
		return nil, false
	}
	var out []string
	for range count {
		if i >= len(b) {
			return nil, false
		}
		n := int(b[i])
		i++
		if n < 1 || i+n > len(b) {
			return nil, false
		}
		out = append(out, string(b[i:i+n]))
		i += n
	}
	return out, i == len(b)
}
