package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// shareLimits are the limits a sealed share is held to in these tests.
var shareLimits = crypto.Limits{MaxPlaintext: 4096, MaxRecipients: 4}

// glass is a setup made of real keys, all generated at test time: the three
// identities, the owner's signing key, and the break-glass key split into the
// owner's sealed share and the server's share.
type glass struct {
	su       Setup
	owner    *crypto.Identity
	signing  *crypto.SigningKey
	recovery *crypto.Identity
	// text is the whole break-glass identity, kept only to look for it in files.
	text []byte
	// plainOwner and plainServer are the two shares as the split made them.
	plainOwner, plainServer []byte
}

func newGlass(t *testing.T, ownerID, recoveryID, glassID byte) *glass {
	t.Helper()
	g := &glass{}
	var err error
	if g.owner, err = crypto.NewIdentity(); err != nil {
		t.Fatal(err)
	}
	if g.signing, err = crypto.NewSigningKey(); err != nil {
		t.Fatal(err)
	}
	if g.recovery, err = crypto.NewIdentity(); err != nil {
		t.Fatal(err)
	}
	bg, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if g.text, err = bg.Export(); err != nil {
		t.Fatal(err)
	}
	shares, err := crypto.Split(g.text, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if g.plainOwner, err = shares[0].Export(); err != nil {
		t.Fatal(err)
	}
	if g.plainServer, err = shares[1].Export(); err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Seal(g.plainOwner, []crypto.Recipient{g.owner.Recipient()}, shareLimits)
	if err != nil {
		t.Fatal(err)
	}
	g.su = Setup{
		OwnerID: testID(ownerID), OwnerSigning: g.signing.VerifyingKey(), OwnerRecipient: g.owner.Recipient(),
		RecoveryID: testID(recoveryID), RecoveryRecipient: g.recovery.Recipient(),
		BreakGlassID: testID(glassID), BreakGlassRecipient: bg.Recipient(),
		OwnerShare: sealed, ServerShare: shares[1], At: at,
	}
	shares[0].Destroy()
	bg.Destroy()
	g.resign(t)
	t.Cleanup(func() {
		g.owner.Destroy()
		g.signing.Destroy()
		g.recovery.Destroy()
		g.su.ServerShare.Destroy()
		clear(g.text)
	})
	return g
}

// resign signs the setup's two records again with the owner's signing key, after
// a test has changed what they cover.
func (g *glass) resign(t *testing.T) {
	t.Helper()
	records := g.su.recipientRecords()
	var err error
	if g.su.RecoverySignature, err = crypto.SignRecipientRecord(g.signing, records[0].record); err != nil {
		t.Fatal(err)
	}
	if g.su.BreakGlassSignature, err = crypto.SignRecipientRecord(g.signing, records[1].record); err != nil {
		t.Fatal(err)
	}
}

func tableCount(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// requireEmpty fails if the vault holds any key or share: what a refused setup
// must leave behind.
func requireEmpty(t *testing.T, s *Store, what string) {
	t.Helper()
	if k, p, r := tableCount(t, s, "public_keys"), tableCount(t, s, "breakglass_shares"), tableCount(t, s, "recipient_records"); k != 0 || p != 0 || r != 0 {
		t.Fatalf("%s: %d keys, %d shares and %d recipient records were stored", what, k, p, r)
	}
}

func TestASetupIsStoredWhole(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}

	for _, want := range []struct {
		id        ID
		kind      KeyKind
		signing   bool
		recipient crypto.Recipient
	}{
		{g.su.OwnerID, KeyOwner, true, g.su.OwnerRecipient},
		{g.su.RecoveryID, KeyRecovery, false, g.su.RecoveryRecipient},
		{g.su.BreakGlassID, KeyBreakGlass, false, g.su.BreakGlassRecipient},
	} {
		got, err := s.PublicKey(ctx, want.id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Kind != want.kind || got.Recipient != want.recipient || got.Signing.IsZero() == want.signing || !got.AddedAt.Equal(at) {
			t.Errorf("key %s came back as %+v", want.id, got)
		}
		if want.signing && got.Signing != g.su.OwnerSigning {
			t.Errorf("the owner's signing key came back different")
		}
	}

	shares, err := s.BreakGlassShares(ctx, g.su.BreakGlassID)
	if err != nil {
		t.Fatal(err)
	}
	defer shares.Server.Destroy()
	// The server's share is the one it was given, and the owner's share opens
	// with the owner's identity; the two together give the break-glass key.
	gotServer, err := shares.Server.Export()
	if err != nil || !bytes.Equal(gotServer, g.plainServer) {
		t.Fatalf("the server's share came back different: %v", err)
	}
	ownerShare, err := crypto.Open(shares.Owner, g.owner, shareLimits)
	if err != nil || !bytes.Equal(ownerShare, g.plainOwner) {
		t.Fatalf("the owner's share does not open with the owner's identity: %v", err)
	}
	a, err := crypto.ParseShare(ownerShare)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Destroy()
	whole, err := crypto.Combine([]*crypto.Share{a, shares.Server})
	if err != nil || !bytes.Equal(whole, g.text) {
		t.Fatalf("the two shares do not give the break-glass key back: %v", err)
	}
	clear(whole)
	if _, err := crypto.Open(shares.Owner, g.recovery, shareLimits); err == nil {
		t.Error("the recovery identity opened the owner's share: it is sealed to the owner only")
	}
}

func TestASecondSetupChangesNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	first := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, first.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	second := newGlass(t, 11, 12, 13)
	if err := s.Initialize(ctx, second.su, shareLimits); !errors.Is(err, ErrAlreadySetUp) {
		t.Fatalf("a second setup gave %v", err)
	}
	if k, p := tableCount(t, s, "public_keys"), tableCount(t, s, "breakglass_shares"); k != 3 || p != 2 {
		t.Fatalf("%d keys and %d shares after a refused second setup", k, p)
	}
	owners, err := s.PublicKeys(ctx, KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].ID != first.su.OwnerID {
		t.Fatalf("the owner changed: %v %v", owners, err)
	}
}

func TestAnyKeyOfTheThreeRolesMakesAVaultSetUp(t *testing.T) {
	for _, kind := range []KeyKind{KeyOwner, KeyRecovery, KeyBreakGlass} {
		s, _ := openTemp(t)
		ctx := context.Background()
		_, rc, _ := newTestKeys(t)
		if err := s.AddPublicKey(ctx, PublicKey{ID: testID(90), Kind: kind, Recipient: rc, AddedAt: at}); err != nil {
			t.Fatal(err)
		}
		g := newGlass(t, 1, 2, 3)
		if err := s.Initialize(ctx, g.su, shareLimits); !errors.Is(err, ErrAlreadySetUp) {
			t.Errorf("a vault with a key of kind %d was set up again: %v", kind, err)
		}
		if n := tableCount(t, s, "public_keys"); n != 1 {
			t.Errorf("kind %d: %d keys after the refusal", kind, n)
		}
	}
}

func TestAgentAndDeviceKeysDoNotStopASetup(t *testing.T) {
	// A vault can hold agents and devices before the owner's keys exist only in
	// tests, but the rule is about the three roles, and a setup must not be
	// refused because of any other kind of key.
	s, _ := openTemp(t)
	ctx := context.Background()
	_, rc, _ := newTestKeys(t)
	if err := s.AddPublicKey(ctx, PublicKey{ID: testID(90), Kind: KeyAgent, Recipient: rc, AddedAt: at}); err != nil {
		t.Fatal(err)
	}
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
}

func TestARefusedSetupStoresNothing(t *testing.T) {
	ctx := context.Background()
	good := newGlass(t, 1, 2, 3)
	other := newGlass(t, 11, 12, 13)
	destroyed := newGlass(t, 21, 22, 23)
	destroyed.su.ServerShare.Destroy()
	plain, err := crypto.RandomBytes(40)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(su *Setup){
		"no owner id":                  func(su *Setup) { su.OwnerID = ID{} },
		"no recovery id":               func(su *Setup) { su.RecoveryID = ID{} },
		"no break-glass id":            func(su *Setup) { su.BreakGlassID = ID{} },
		"owner and recovery ids equal": func(su *Setup) { su.RecoveryID = su.OwnerID },
		"owner and glass ids equal":    func(su *Setup) { su.BreakGlassID = su.OwnerID },
		"recovery and glass ids equal": func(su *Setup) { su.BreakGlassID = su.RecoveryID },
		"no signing key":               func(su *Setup) { su.OwnerSigning = crypto.VerifyingKey{} },
		"no owner recipient":           func(su *Setup) { su.OwnerRecipient = crypto.Recipient{} },
		"no recovery recipient":        func(su *Setup) { su.RecoveryRecipient = crypto.Recipient{} },
		"no glass recipient":           func(su *Setup) { su.BreakGlassRecipient = crypto.Recipient{} },
		"owner is recovery":            func(su *Setup) { su.RecoveryRecipient = su.OwnerRecipient },
		"owner is glass":               func(su *Setup) { su.BreakGlassRecipient = su.OwnerRecipient },
		"recovery is glass":            func(su *Setup) { su.BreakGlassRecipient = su.RecoveryRecipient },
		"time before 1970":             func(su *Setup) { su.At = time.Unix(-1, 0) },
		"time out of range":            func(su *Setup) { su.At = time.Unix(1<<51, 0) },
		"no owner share":               func(su *Setup) { su.OwnerShare = nil },
		"owner share is a share":       func(su *Setup) { su.OwnerShare = other.plainServer },
		"owner share is text":          func(su *Setup) { su.OwnerShare = []byte("test-value-not-a-real-secret") },
		"owner share is random bytes":  func(su *Setup) { su.OwnerShare = plain },
		"owner share is a bare age file": func(su *Setup) {
			f, err := crypto.AgeFile(su.OwnerShare)
			if err != nil {
				t.Fatal(err)
			}
			su.OwnerShare = f
		},
		"owner share is over the limit": func(su *Setup) {
			// A sealed message may be a few KB over its plaintext limit (headers
			// and recipients), so this one is longer than the largest sealed
			// message the limits allow.
			n := int(shareLimits.MaxSealedSize()) + 1
			big, err := crypto.Seal(make([]byte, n), []crypto.Recipient{su.OwnerRecipient}, crypto.Limits{MaxPlaintext: n, MaxRecipients: 4})
			if err != nil {
				t.Fatal(err)
			}
			su.OwnerShare = big
		},
		"no server share":        func(su *Setup) { su.ServerShare = nil },
		"destroyed server share": func(su *Setup) { su.ServerShare = destroyed.su.ServerShare },
	}
	for name, mutate := range cases {
		s, _ := openTemp(t)
		su := good.su
		mutate(&su)
		err := s.Initialize(ctx, su, shareLimits)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: gave %v, want ErrInvalid", name, err)
		}
		requireEmpty(t, s, name)
	}
	// Zero limits are refused, never read as "no limit".
	s, _ := openTemp(t)
	if err := s.Initialize(ctx, good.su, crypto.Limits{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero limits gave %v", err)
	}
	requireEmpty(t, s, "zero limits")
}

func TestASetupThatFailsHalfWayLeavesNothing(t *testing.T) {
	// A trigger makes the second share's insert fail after the three keys and the
	// first share are in; the whole setup must roll back.
	s, _ := openTemp(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`CREATE TRIGGER stop_the_server_share BEFORE INSERT ON breakglass_shares WHEN NEW.holder = 2 BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err == nil {
		t.Fatal("the setup went through although a share could not be written")
	}
	requireEmpty(t, s, "a setup that failed at its last write")

	// And with the trigger gone the same setup works: nothing was half there.
	if _, err := s.db.Exec(`DROP TRIGGER stop_the_server_share`); err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatalf("a setup after a failed one: %v", err)
	}
}

// The same, with the owner's second record the one that cannot be written: the
// keys and the first record that are already in the transaction must go too.
func TestASetupThatFailsAtItsRecordsLeavesNothing(t *testing.T) {
	for name, trigger := range map[string]string{
		"the first record":  `CREATE TRIGGER stop_a_record BEFORE INSERT ON recipient_records WHEN NEW.role = 1 BEGIN SELECT RAISE(ABORT, 'no'); END`,
		"the second record": `CREATE TRIGGER stop_a_record BEFORE INSERT ON recipient_records WHEN NEW.role = 2 BEGIN SELECT RAISE(ABORT, 'no'); END`,
	} {
		s, _ := openTemp(t)
		ctx := context.Background()
		if _, err := s.db.Exec(trigger); err != nil {
			t.Fatal(err)
		}
		g := newGlass(t, 1, 2, 3)
		if err := s.Initialize(ctx, g.su, shareLimits); err == nil {
			t.Fatalf("%s: the setup went through although a record could not be written", name)
		}
		requireEmpty(t, s, name)
		if _, err := s.db.Exec(`DROP TRIGGER stop_a_record`); err != nil {
			t.Fatal(err)
		}
		if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
			t.Fatalf("%s: a setup after a failed one: %v", name, err)
		}
	}
}

func TestACancelledSetupStoresNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err == nil {
		t.Fatal("a cancelled setup went through")
	}
	requireEmpty(t, s, "a cancelled setup")
}

func TestSetupsThatRaceHaveOneWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	ctx := context.Background()
	const racers = 4
	handles := make([]*Store, racers)
	for i := range handles {
		h, err := Open(ctx, path, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close() //nolint:errcheck // nothing left to lose
		handles[i] = h
	}
	setups := make([]*glass, racers)
	for i := range setups {
		setups[i] = newGlass(t, byte(10*i+1), byte(10*i+2), byte(10*i+3))
	}
	errs := make([]error, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range handles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = handles[i].Initialize(ctx, setups[i].su, shareLimits)
		}()
	}
	close(start)
	wg.Wait()

	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner == -1:
			winner = i
		case err == nil:
			t.Fatalf("two setups won: %d and %d", winner, i)
		case !errors.Is(err, ErrAlreadySetUp):
			t.Errorf("setup %d lost with %v, not ErrAlreadySetUp", i, err)
		}
	}
	if winner == -1 {
		t.Fatal("no setup won")
	}
	owners, err := handles[0].PublicKeys(ctx, KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].ID != setups[winner].su.OwnerID {
		t.Fatalf("the vault does not hold the winner's keys: %v %v", owners, err)
	}
	// Every key and share in the file belongs to the winner and no one else.
	shares, err := handles[0].BreakGlassShares(ctx, setups[winner].su.BreakGlassID)
	if err != nil {
		t.Fatal(err)
	}
	shares.Server.Destroy()
	if k, p := tableCount(t, handles[0], "public_keys"), tableCount(t, handles[0], "breakglass_shares"); k != 3 || p != 2 {
		t.Fatalf("%d keys and %d shares after the race", k, p)
	}
}

func TestSharesAreOnlyReadForABreakGlassKey(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	if _, err := s.BreakGlassShares(ctx, testID(3)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a vault with no keys gave %v", err)
	}
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	// The owner's and the recovery key have no shares and are not asked for any:
	// a share table row that was moved onto another key is not handed out for it.
	for _, id := range []ID{g.su.OwnerID, g.su.RecoveryID, testID(99)} {
		if _, err := s.BreakGlassShares(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("shares of key %s gave %v", id, err)
		}
	}
	damage(t, s, `UPDATE breakglass_shares SET key_id = ?`, g.su.OwnerID[:])
	if _, err := s.BreakGlassShares(ctx, g.su.OwnerID); !errors.Is(err, ErrNotFound) {
		t.Errorf("shares moved onto the owner's key were handed out: %v", err)
	}
}

func TestDamagedSharesAreReportedAsDamaged(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(t *testing.T, s *Store, g *glass){
		"the owner's share is gone": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `DELETE FROM breakglass_shares WHERE holder = 1`)
		},
		"the server's share is gone": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `DELETE FROM breakglass_shares WHERE holder = 2`)
		},
		"the server's share is cut short": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 2`, g.plainServer[:len(g.plainServer)-1])
		},
		"the server's share has a byte too many": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 2`, append(bytes.Clone(g.plainServer), 0))
		},
		"the server's share has another header": func(t *testing.T, s *Store, g *glass) {
			b := bytes.Clone(g.plainServer)
			b[0] = 2
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 2`, b)
		},
		"the server's share is the right size and noise": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 2`, bytes.Repeat([]byte{0xAB}, len(g.plainServer)))
		},
		"the owner's share is not sealed": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 1`, g.plainOwner)
		},
		"the owner's share is one byte": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 1`, []byte{1})
		},
		"the owner's share is a text value in a blob": func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE breakglass_shares SET share = ? WHERE holder = 1`, []byte("test-value-not-a-real-secret"))
		},
	}
	for name, hurt := range cases {
		s, _ := openTemp(t)
		g := newGlass(t, 1, 2, 3)
		if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
			t.Fatal(err)
		}
		hurt(t, s, g)
		sh, err := s.BreakGlassShares(ctx, g.su.BreakGlassID)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: gave %v, want ErrCorrupt", name, err)
		}
		if sh.Owner != nil || sh.Server != nil {
			t.Errorf("%s: a share was handed out with the error", name)
		}
	}

	// Both shares gone is "nothing here", not damage.
	s, _ := openTemp(t)
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	damage(t, s, `DELETE FROM breakglass_shares`)
	if _, err := s.BreakGlassShares(ctx, g.su.BreakGlassID); !errors.Is(err, ErrNotFound) {
		t.Errorf("no shares at all gave %v", err)
	}
}

func TestAShareOfAnotherHolderIsLeftAlone(t *testing.T) {
	// Later versions will keep a third share, for a second approver. This version
	// must read the two it knows and not mistake the third for damage.
	s, _ := openTemp(t)
	ctx := context.Background()
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, 3, ?, 1)`, g.su.BreakGlassID[:], g.su.OwnerShare)
	sh, err := s.BreakGlassShares(ctx, g.su.BreakGlassID)
	if err != nil {
		t.Fatal(err)
	}
	sh.Server.Destroy()
}

func TestTheShareTableRefusesWhatNoShareCouldBe(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	key := g.su.BreakGlassID[:]
	missing, second := testID(99), testID(50)
	insert := func(keyID []byte, holder int, share []byte, created int64) error {
		_, err := s.db.ExecContext(ctx, `INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, ?, ?, ?)`, keyID, holder, share, created)
		return err
	}
	for name, run := range map[string]func() error{
		"a holder twice":                    func() error { return insert(key, 1, g.su.OwnerShare, 1) },
		"a holder twice with another share": func() error { return insert(key, 1, g.su.OwnerShare[:len(g.su.OwnerShare)-1], 1) },
		"holder zero":                       func() error { return insert(key, 0, g.su.OwnerShare, 1) },
		"a negative holder":                 func() error { return insert(key, -1, g.su.OwnerShare, 1) },
		"a key that is not there":           func() error { return insert(missing[:], 3, g.su.OwnerShare, 1) },
		"a short key id":                    func() error { return insert(key[:15], 3, g.su.OwnerShare, 1) },
		"an empty share":                    func() error { return insert(key, 3, []byte{}, 1) },
		"a share of 8193 bytes":             func() error { return insert(key, 3, make([]byte, 8193), 1) },
		"a negative time":                   func() error { return insert(key, 3, g.su.OwnerShare, -1) },
		"text where a share belongs": func() error {
			_, err := s.db.ExecContext(ctx, `INSERT INTO breakglass_shares VALUES (?, 3, 'text', 1)`, key)
			return err
		},
		"text where the time belongs": func() error {
			_, err := s.db.ExecContext(ctx, `INSERT INTO breakglass_shares VALUES (?, 3, x'01', 'now')`, key)
			return err
		},
		"text where the holder belongs": func() error {
			_, err := s.db.ExecContext(ctx, `INSERT INTO breakglass_shares VALUES (?, 'owner', x'01', 1)`, key)
			return err
		},
	} {
		if err := run(); err == nil {
			t.Errorf("%s: the table accepted it", name)
		}
	}
	// The server's share has its own bounds: 38 to 1046 bytes. Holder 2 is the
	// server, so these go to a second break-glass key to avoid the primary key.
	_, rc, _ := newTestKeys(t)
	if err := s.AddPublicKey(ctx, PublicKey{ID: testID(50), Kind: KeyBreakGlass, Recipient: rc, AddedAt: at}); err != nil {
		t.Fatal(err)
	}
	bounds := map[int]bool{37: false, 38: true, 1046: true, 1047: false}
	for size, ok := range bounds {
		tamper(t, s, `DELETE FROM breakglass_shares WHERE key_id = ?`, second[:])
		err := insert(second[:], 2, make([]byte, size), 1)
		if (err == nil) != ok {
			t.Errorf("a server share of %d bytes: accepted=%v, want %v", size, err == nil, ok)
		}
	}
}

func TestTheVaultFileNeverHoldsTheWholeBreakGlassKey(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	// Force everything through the write-ahead log into the main file too.
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	var files [][]byte
	for _, p := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(p) //nolint:gosec // the test's own temporary vault
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		files = append(files, b)
	}
	found := func(needle []byte) bool {
		for _, f := range files {
			if bytes.Contains(f, needle) {
				return true
			}
		}
		return false
	}
	// The key itself, in the form the owner would write it, and its first and
	// last halves: none is in the file. (The server's share is, on purpose: it
	// is the one share the server keeps, and alone it says nothing.)
	for name, needle := range map[string][]byte{
		"the break-glass key":  g.text,
		"half of the key":      g.text[:len(g.text)/2],
		"the other half of it": g.text[len(g.text)/2:],
		"the owner's share":    g.plainOwner,
		"the first half of it": g.plainOwner[:len(g.plainOwner)/2],
	} {
		if found(needle) {
			t.Errorf("the vault file holds %s in the clear", name)
		}
	}
	if !found(g.plainServer) {
		t.Error("the server's share is not in the file: the test cannot see what it looks for")
	}
}

func TestEachBreakGlassKeyHasItsOwnShares(t *testing.T) {
	// Only one break-glass key is made today, but a share is looked up by its key
	// and by nothing else: another key's shares are never handed out for this one.
	s, _ := openTemp(t)
	ctx := context.Background()
	a := newGlass(t, 1, 2, 3)
	if err := s.Initialize(ctx, a.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	b := newGlass(t, 11, 12, 13)
	if err := s.AddPublicKey(ctx, PublicKey{ID: testID(60), Kind: KeyBreakGlass, Recipient: b.su.BreakGlassRecipient, AddedAt: at}); err != nil {
		t.Fatal(err)
	}
	other := testID(60)
	tamper(t, s, `INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, 1, ?, 1)`, other[:], b.su.OwnerShare)
	tamper(t, s, `INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, 2, ?, 1)`, other[:], b.plainServer)

	for _, c := range []struct {
		key    ID
		server []byte
		owner  []byte
	}{{a.su.BreakGlassID, a.plainServer, a.su.OwnerShare}, {other, b.plainServer, b.su.OwnerShare}} {
		got, err := s.BreakGlassShares(ctx, c.key)
		if err != nil {
			t.Fatal(err)
		}
		server, err := got.Server.Export()
		got.Server.Destroy()
		if err != nil || !bytes.Equal(server, c.server) || !bytes.Equal(got.Owner, c.owner) {
			t.Errorf("key %s was given another key's share", c.key)
		}
	}
}

func TestTheShareTableTakesTheSmallestAndLargestShareThereIs(t *testing.T) {
	// The table says a server share is 38 to 1046 bytes. Those are the sizes of a
	// share of the smallest and of the largest secret the split accepts (16 and
	// 1024 bytes, and 22 bytes of header): a change in either place must show.
	s, _ := openTemp(t)
	ctx := context.Background()
	for i, size := range []int{16, 1024} {
		secret, err := crypto.RandomBytes(size)
		if err != nil {
			t.Fatal(err)
		}
		shares, err := crypto.Split(secret, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := shares[0].Export()
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != size+22 {
			t.Fatalf("a share of a %d byte secret is %d bytes, not %d", size, len(raw), size+22)
		}
		_, rc, _ := newTestKeys(t)
		id := testID(byte(100 + i))
		if err := s.AddPublicKey(ctx, PublicKey{ID: id, Kind: KeyBreakGlass, Recipient: rc, AddedAt: at}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO breakglass_shares (key_id, holder, share, created_at) VALUES (?, 2, ?, 1)`, id[:], raw); err != nil {
			t.Errorf("the table refused a share of a %d byte secret: %v", size, err)
		}
		shares[0].Destroy()
		shares[1].Destroy()
	}
}

func TestSharesAreKeptWithTheTimeOfTheSetup(t *testing.T) {
	s, _ := openTemp(t)
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(context.Background(), g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query(`SELECT created_at FROM breakglass_shares`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // read only
	n := 0
	for rows.Next() {
		var got int64
		if err := rows.Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != at.Unix() {
			t.Errorf("a share has time %d, want %d", got, at.Unix())
		}
		n++
	}
	if n != 2 {
		t.Fatalf("%d shares", n)
	}
}
