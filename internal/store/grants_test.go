package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/vault"
)

// A fixed clock, so that no test depends on the time it runs at.
var grantNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

var testPolicy = vault.GrantPolicy{
	DefaultExpiry: 8 * time.Hour,
	MaxExpiry:     30 * 24 * time.Hour,
	MaxHosts:      crypto.MaxGrantList,
	MaxCommands:   crypto.MaxGrantList,
}

// granter is the owner's device and one agent, made for a test. Grants are made
// with vault.IssueGrant, the one function that makes them, so these tests keep
// what the real code makes.
type granter struct {
	t      *testing.T
	owner  *crypto.SigningKey
	pub    crypto.VerifyingKey
	agent  *crypto.SigningKey
	hash   [crypto.AgentHashSize]byte
	agentK crypto.VerifyingKey
}

func newGranter(t *testing.T) granter {
	t.Helper()
	mk := func() *crypto.SigningKey {
		k, err := crypto.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	g := granter{t: t, owner: mk(), agent: mk()}
	g.pub = g.owner.VerifyingKey()
	g.agentK = g.agent.VerifyingKey()
	var err error
	if g.hash, err = crypto.AgentKeyHash(g.agentK); err != nil {
		t.Fatal(err)
	}
	return g
}

// other returns a granter for another agent under the same owner.
func (g granter) other() granter {
	g.t.Helper()
	o := newGranter(g.t)
	o.owner, o.pub = g.owner, g.pub
	return o
}

// issue makes the owner's signed grant for the agent and the item. Without a
// change it has one host and one program, lasts the default time and has no
// reveal.
func (g granter) issue(item ID, serial uint64, change ...func(*vault.GrantSpec)) SignedGrant {
	g.t.Helper()
	spec := vault.GrantSpec{
		Agent: g.agentK, ItemID: [crypto.ItemIDSize]byte(item), Serial: serial,
		Hosts: []string{"api.example.com"}, Commands: []string{"gh"},
	}
	for _, c := range change {
		c(&spec)
	}
	sg, err := vault.IssueGrant(g.owner, spec, grantNow, testPolicy)
	if err != nil {
		g.t.Fatal(err)
	}
	return SignedGrant{Grant: sg.Grant, Signature: sg.Signature}
}

// vaultWithItems makes a vault with these items stored, each with a signed
// first version, so that grants have something to refer to.
func vaultWithItems(t *testing.T, owner sealer, items ...ID) *Store {
	t.Helper()
	s, _ := openTemp(t)
	for _, id := range items {
		if err := s.CreateItem(context.Background(), owner.pub, owner.version(id, 1, "test-value-not-a-real-secret", "test-name"), itemLimits); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// sealerFor makes the item sealer share the owner key with a granter, so that
// one owner signs versions and grants alike.
func sealerFor(t *testing.T, g granter) sealer {
	t.Helper()
	z := newSealer(t)
	z.owner, z.pub = g.owner, g.pub
	return z
}

func sameGrant(a, b crypto.Grant) bool {
	return a.ItemID == b.ItemID && a.Agent == b.Agent && a.Serial == b.Serial && a.IssuedAt == b.IssuedAt &&
		a.ExpiresAt == b.ExpiresAt && a.NoExpiry == b.NoExpiry && a.Reveal == b.Reveal && a.AskEveryTime == b.AskEveryTime &&
		slices.Equal(a.Hosts, b.Hosts) && slices.Equal(a.Commands, b.Commands)
}

func countGrants(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM grants`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAGrantComesBackAsTheOwnerMadeIt(t *testing.T) {
	g := newGranter(t)
	item := testID(30)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()

	many := func(prefix string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%s%02d.example.com", prefix, i))
		}
		return out
	}
	cases := map[string][]func(*vault.GrantSpec){
		"plain":          nil,
		"nothing at all": {func(s *vault.GrantSpec) { s.Hosts, s.Commands = nil, nil }},
		"reveal":         {func(s *vault.GrantSpec) { s.Reveal = true }},
		"ask":            {func(s *vault.GrantSpec) { s.AskEveryTime = true }},
		"no expiry":      {func(s *vault.GrantSpec) { s.NoExpiry = true }},
		"all three":      {func(s *vault.GrantSpec) { s.Reveal, s.AskEveryTime, s.NoExpiry = true, true, true }},
		"one second":     {func(s *vault.GrantSpec) { s.Lifetime = time.Second }},
		"longest lists": {func(s *vault.GrantSpec) {
			s.Hosts = many("h", crypto.MaxGrantList)
			s.Commands = []string{"/usr/bin/gh", "C:\\tools\\gh.exe", "gh", "kubectl"}
			for i := len(s.Commands); i < crypto.MaxGrantList; i++ {
				s.Commands = append(s.Commands, fmt.Sprintf("tool%02d", i))
			}
		}},
		"longest names": {func(s *vault.GrantSpec) {
			label := string(bytes.Repeat([]byte("a"), 63))
			s.Hosts = []string{label + "." + label + "." + label + "." + string(bytes.Repeat([]byte("b"), 61))}
			s.Commands = []string{"/" + string(bytes.Repeat([]byte("c"), 254))}
		}},
	}
	serial := uint64(0)
	for name, change := range cases {
		serial++
		want := g.issue(item, serial, change...)
		if err := s.PutGrant(ctx, g.pub, want); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := s.CurrentGrant(ctx, g.pub, g.hash, item)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !sameGrant(got.Grant, want.Grant) || !bytes.Equal(got.Signature, want.Signature) {
			t.Errorf("%s: the grant changed on its way through the store:\n put %+v\n got %+v", name, want.Grant, got.Grant)
		}
		// What comes back must still be good for the owner's signature.
		if err := crypto.VerifyGrant(g.pub, got.Grant, got.Signature, grantNow, 0); err != nil {
			t.Errorf("%s: a reader cannot check the grant that came back: %v", name, err)
		}
	}
}

func TestTheNewestGrantIsTheCurrentOneAndTheOldOnesStay(t *testing.T) {
	g := newGranter(t)
	item, other := testID(31), testID(32)
	s := vaultWithItems(t, sealerFor(t, g), item, other)
	ctx := context.Background()

	if serial, err := s.NewestSerial(ctx, g.pub, g.hash, item); err != nil || serial != 0 {
		t.Fatalf("with no grant the newest serial is 0, got %d, %v", serial, err)
	}
	if _, err := s.CurrentGrant(ctx, g.pub, g.hash, item); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no grant: %v", err)
	}
	if list, err := s.CurrentGrants(ctx, g.pub, g.hash); err != nil || len(list) != 0 {
		t.Fatalf("no grants: %v, %v", list, err)
	}

	// Serials may skip numbers: a grant the owner made may never have reached
	// this store.
	for _, serial := range []uint64{1, 2, 5} {
		if err := s.PutGrant(ctx, g.pub, g.issue(item, serial, func(s *vault.GrantSpec) { s.Hosts = []string{fmt.Sprintf("v%d.example.com", serial)} })); err != nil {
			t.Fatal(err)
		}
	}
	cur, err := s.CurrentGrant(ctx, g.pub, g.hash, item)
	if err != nil || cur.Grant.Serial != 5 || cur.Grant.Hosts[0] != "v5.example.com" {
		t.Fatalf("the current grant is not the newest: %+v, %v", cur.Grant, err)
	}
	if serial, err := s.NewestSerial(ctx, g.pub, g.hash, item); err != nil || serial != 5 {
		t.Fatalf("newest serial %d, %v", serial, err)
	}
	if n := countGrants(t, s); n != 3 {
		t.Fatalf("the older grants are history and stay: %d rows", n)
	}

	// Another item of the same agent, and another agent on the same item, do not
	// share a serial.
	if err := s.PutGrant(ctx, g.pub, g.issue(other, 1)); err != nil {
		t.Fatal(err)
	}
	o := g.other()
	if err := s.PutGrant(ctx, g.pub, o.issue(item, 1)); err != nil {
		t.Fatalf("serial 1 for another agent on the same item: %v", err)
	}
	list, err := s.CurrentGrants(ctx, g.pub, g.hash)
	if err != nil || len(list) != 2 {
		t.Fatalf("the agent has a current grant for each of its two items: %v, %v", len(list), err)
	}
	if bytes.Compare(list[0].Grant.ItemID[:], list[1].Grant.ItemID[:]) >= 0 {
		t.Error("the grants are not in the order of their items")
	}
	for _, sg := range list {
		if sg.Grant.Agent != g.hash {
			t.Error("another agent's grant came back")
		}
		if sg.Grant.ItemID == [crypto.ItemIDSize]byte(item) && sg.Grant.Serial != 5 {
			t.Errorf("the list holds serial %d for the item, not the newest", sg.Grant.Serial)
		}
	}
	if oc, err := s.CurrentGrants(ctx, g.pub, o.hash); err != nil || len(oc) != 1 || oc[0].Grant.Agent != o.hash {
		t.Fatalf("the other agent's grants: %v, %v", oc, err)
	}
}

func TestAGrantThatIsNotNewerIsRefused(t *testing.T) {
	g := newGranter(t)
	item := testID(33)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 3)); err != nil {
		t.Fatal(err)
	}
	before := countGrants(t, s)
	for _, serial := range []uint64{1, 2, 3} {
		// Even a grant that is different from the one stored: this is the owner's
		// own earlier grant, replayed by whoever holds the file.
		err := s.PutGrant(ctx, g.pub, g.issue(item, serial, func(s *vault.GrantSpec) { s.Reveal = true }))
		if !errors.Is(err, ErrConflict) {
			t.Errorf("serial %d after 3: %v", serial, err)
		}
	}
	if countGrants(t, s) != before {
		t.Error("a refused grant was stored")
	}
	cur, _ := s.CurrentGrant(ctx, g.pub, g.hash, item)
	if cur.Grant.Serial != 3 || cur.Grant.Reveal {
		t.Errorf("the current grant changed: %+v", cur.Grant)
	}
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 4)); err != nil {
		t.Fatalf("the next serial: %v", err)
	}
}

func TestOnlyTheOwnersWholeGrantsAreStored(t *testing.T) {
	g := newGranter(t)
	z := sealerFor(t, g)
	item := testID(34)
	s := vaultWithItems(t, z, item)
	ctx := context.Background()
	stranger := newGranter(t)

	good := g.issue(item, 1)
	asAgent := SignedGrant{Grant: good.Grant}
	var err error
	if asAgent.Signature, err = crypto.SignGrant(g.agent, good.Grant); err != nil { // the agent grants itself
		t.Fatal(err)
	}
	widened := good
	widened.Grant.Hosts = []string{"api.example.com", "evil.example.com"} // one host more than was signed
	otherAgent := good
	otherAgent.Grant.Agent = stranger.hash
	cut := good
	cut.Signature = good.Signature[:len(good.Signature)-1]
	noSerial := good
	noSerial.Grant.Serial = 0
	unsorted := good
	unsorted.Grant.Hosts = []string{"b.example.com", "a.example.com"}
	noID := good
	noID.Grant.ItemID = [crypto.ItemIDSize]byte{}
	missing := g.issue(testID(99), 1)
	huge := g.issue(item, 1)
	huge.Grant.Serial = math.MaxInt64 + 1
	if huge.Signature, err = crypto.SignGrant(g.owner, huge.Grant); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		owner crypto.VerifyingKey
		sg    SignedGrant
		want  error
	}{
		"no signature":             {g.pub, SignedGrant{Grant: good.Grant}, ErrUnsigned},
		"another owner's key":      {stranger.pub, good, ErrBadSignature},
		"signed by another owner":  {g.pub, stranger.issue(item, 1), ErrBadSignature},
		"signed by the agent":      {g.pub, asAgent, ErrBadSignature},
		"a host added":             {g.pub, widened, ErrBadSignature},
		"moved to another agent":   {g.pub, otherAgent, ErrBadSignature},
		"a cut signature":          {g.pub, cut, ErrBadSignature},
		"no owner key":             {crypto.VerifyingKey{}, good, ErrInvalid},
		"serial 0":                 {g.pub, noSerial, ErrInvalid},
		"hosts out of order":       {g.pub, unsorted, ErrInvalid},
		"no item":                  {g.pub, noID, ErrInvalid},
		"an item that is not here": {g.pub, missing, ErrNotFound},
		"a serial too large":       {g.pub, huge, ErrInvalid},
	} {
		if err := s.PutGrant(ctx, tc.owner, tc.sg); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if n := countGrants(t, s); n != 0 {
		t.Fatalf("%d grants were stored although every one was refused", n)
	}
	if err := s.PutGrant(ctx, g.pub, good); err != nil {
		t.Fatalf("the good grant: %v", err)
	}
	// The largest serial a column can hold is kept and read back.
	top := g.issue(item, math.MaxInt64)
	if err := s.PutGrant(ctx, g.pub, top); err != nil {
		t.Fatal(err)
	}
	if serial, err := s.NewestSerial(ctx, g.pub, g.hash, item); err != nil || serial != math.MaxInt64 {
		t.Fatalf("the largest serial: %d, %v", serial, err)
	}
	if err := s.PutGrant(ctx, g.pub, g.issue(item, math.MaxInt64)); !errors.Is(err, ErrConflict) {
		t.Fatalf("after the largest serial nothing is newer: %v", err)
	}
}

// The store keeps what the owner made, including a grant that has run out and
// one that ends access at once. Whether a grant may be used is the checker's
// answer, and it is always given the time.
func TestTheStoreDoesNotJudgeTheClock(t *testing.T) {
	g := newGranter(t)
	item := testID(35)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx := context.Background()

	if err := s.PutGrant(ctx, g.pub, g.issue(item, 1, func(s *vault.GrantSpec) { s.Lifetime = time.Second })); err != nil {
		t.Fatal(err)
	}
	// An end of access: a newer grant that allows nothing.
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 2, func(s *vault.GrantSpec) { s.Hosts, s.Commands, s.Lifetime = nil, nil, time.Second })); err != nil {
		t.Fatal(err)
	}
	later := grantNow.Add(24 * time.Hour)
	cur, err := s.CurrentGrant(ctx, g.pub, g.hash, item)
	if err != nil || cur.Grant.Serial != 2 {
		t.Fatalf("a grant that has run out is still the current one: %+v, %v", cur.Grant, err)
	}
	// ...and the checker refuses it, with the time.
	chk := vault.Checker{Owner: g.pub}
	_, err = chk.Authorize(vault.SignedGrant{Grant: cur.Grant, Signature: cur.Signature}, g.agentK, [crypto.ItemIDSize]byte(item),
		vault.Use{Kind: vault.UseHTTP, Host: "api.example.com"}, 2, later)
	if !errors.Is(err, crypto.ErrGrantExpired) {
		t.Fatalf("an expired grant that the store gave back must be refused by the checker: %v", err)
	}
	// And the one still in time is refused for what it does not allow.
	_, err = chk.Authorize(vault.SignedGrant{Grant: cur.Grant, Signature: cur.Signature}, g.agentK, [crypto.ItemIDSize]byte(item),
		vault.Use{Kind: vault.UseHTTP, Host: "api.example.com"}, 2, grantNow)
	if !errors.Is(err, vault.ErrHostNotAllowed) {
		t.Fatalf("a grant that allows nothing: %v", err)
	}
}

func TestAGrantWriteIsAllOrNothingAndHonoursTheContext(t *testing.T) {
	g := newGranter(t)
	item := testID(36)
	s := vaultWithItems(t, sealerFor(t, g), item)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.PutGrant(ctx, g.pub, g.issue(item, 1)); err == nil {
		t.Fatal("a cancelled call stored a grant")
	}
	if n := countGrants(t, s); n != 0 {
		t.Fatalf("%d rows after a cancelled call", n)
	}
	if _, err := s.CurrentGrant(ctx, g.pub, g.hash, item); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("a cancelled read: %v", err)
	}
}
