package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// itemLimits are small on purpose, so that the size tests need little data.
var itemLimits = ItemLimits{
	Value:    crypto.Limits{MaxPlaintext: 100, MaxRecipients: 4},
	Metadata: crypto.Limits{MaxPlaintext: 50, MaxRecipients: 4},
}

// sealer seals fake values to a recipient made for the test and signs them as
// the owner would: pub is the owner's verifying key, the one the store checks
// against.
type sealer struct {
	t     *testing.T
	to    crypto.Recipient
	owner *crypto.SigningKey
	pub   crypto.VerifyingKey
}

func newSealer(t *testing.T) sealer {
	t.Helper()
	_, rc, _ := newTestKeys(t)
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sk.Destroy)
	return sealer{t: t, to: rc, owner: sk, pub: sk.VerifyingKey()}
}

// sign signs v as the owner and returns it with its signature. A test that
// changes a version after it was made signs it again with this.
func (z sealer) sign(v Version) Version {
	z.t.Helper()
	return z.signWith(z.owner, v)
}

// signWith signs v with any key, to play someone who is not the owner.
func (z sealer) signWith(key *crypto.SigningKey, v Version) Version {
	z.t.Helper()
	sig, err := crypto.SignItemRecord(key, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(v.ItemID), Number: v.Number, CreatedAt: v.CreatedAt.Unix(),
		Value: v.Value, Metadata: v.Metadata, Removed: v.Removed,
	})
	if err != nil {
		z.t.Fatal(err)
	}
	v.Signature = sig
	return v
}

func (z sealer) seal(plain string) []byte {
	z.t.Helper()
	b, err := crypto.Seal([]byte(plain), []crypto.Recipient{z.to}, crypto.Limits{MaxPlaintext: 1 << 16, MaxRecipients: 4})
	if err != nil {
		z.t.Fatal(err)
	}
	return b
}

// version makes version n of item id, sealing the value and the name and
// signing them as the owner.
func (z sealer) version(id ID, n int, value, name string) Version {
	return z.sign(z.unsigned(id, n, value, name))
}

// unsigned is version without the signature.
func (z sealer) unsigned(id ID, n int, value, name string) Version {
	return Version{ItemID: id, Number: n, Value: z.seal(value), Metadata: z.seal(name), CreatedAt: at.Add(time.Duration(n) * time.Minute)}
}

func TestCreateAndReadAnItem(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(1)
	v1 := z.version(id, 1, "test-value-not-a-real-secret", "test-name-one")
	if err := s.CreateItem(ctx, z.pub, v1, itemLimits); err != nil {
		t.Fatal(err)
	}
	got, err := s.Latest(ctx, z.pub, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.ItemID != id || got.Number != 1 || !bytes.Equal(got.Value, v1.Value) || !bytes.Equal(got.Metadata, v1.Metadata) ||
		!got.CreatedAt.Equal(v1.CreatedAt) || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("the version came back different: %+v", got)
	}
	again, err := s.Version(ctx, z.pub, id, 1)
	if err != nil || !bytes.Equal(again.Value, v1.Value) {
		t.Fatalf("Version(1): %v", err)
	}
	items, err := s.Items(ctx)
	if err != nil || len(items) != 1 || items[0].ID != id || items[0].Latest != 1 || !items[0].CreatedAt.Equal(v1.CreatedAt) {
		t.Fatalf("Items: %+v, %v", items, err)
	}
}

func TestRotatingKeepsEveryVersion(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(2)
	all := []Version{z.version(id, 1, "test-value-one", "test-name")}
	if err := s.CreateItem(ctx, z.pub, all[0], itemLimits); err != nil {
		t.Fatal(err)
	}
	for n := 2; n <= 5; n++ {
		v := z.version(id, n, "test-value-"+strings.Repeat("x", n), "test-name")
		all = append(all, v)
		if err := s.AddVersion(ctx, z.pub, v, itemLimits); err != nil {
			t.Fatalf("version %d: %v", n, err)
		}
	}
	got, err := s.Versions(ctx, z.pub, id)
	if err != nil || len(got) != 5 {
		t.Fatalf("Versions: %d, %v", len(got), err)
	}
	for i, v := range got {
		if v.Number != i+1 || !bytes.Equal(v.Value, all[i].Value) || !bytes.Equal(v.Metadata, all[i].Metadata) {
			t.Errorf("version %d changed", i+1)
		}
	}
	latest, err := s.Latest(ctx, z.pub, id)
	if err != nil || latest.Number != 5 || !bytes.Equal(latest.Value, all[4].Value) {
		t.Fatalf("Latest: %+v, %v", latest, err)
	}
	old, err := s.Version(ctx, z.pub, id, 2)
	if err != nil || !bytes.Equal(old.Value, all[1].Value) {
		t.Fatalf("an old version was not kept: %v", err)
	}
	items, err := s.Items(ctx)
	if err != nil || len(items) != 1 || items[0].Latest != 5 {
		t.Fatalf("Items: %+v, %v", items, err)
	}
}

func TestVersionNumbersHaveNoGapsAndNoRepeats(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(3)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 3, 4, 100} {
		err := s.AddVersion(ctx, z.pub, z.version(id, n, "test-value", "test-name"), itemLimits)
		if !errors.Is(err, ErrConflict) {
			t.Errorf("version %d after 1: got %v, want ErrConflict", n, err)
		}
	}
	for _, n := range []int{0, -1} {
		if err := s.AddVersion(ctx, z.pub, z.unsigned(id, n, "test-value", "test-name"), itemLimits); !errors.Is(err, ErrInvalid) {
			t.Errorf("version %d: got %v, want ErrInvalid", n, err)
		}
	}
	got, _ := s.Versions(ctx, z.pub, id)
	if len(got) != 1 {
		t.Fatalf("a refused version was stored: %d versions", len(got))
	}
	// 2 is the next one, and then 2 is taken.
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-other", "test-name"), itemLimits); !errors.Is(err, ErrConflict) {
		t.Fatalf("version 2 twice: got %v, want ErrConflict", err)
	}
	// The first version of an item is 1, always.
	for _, n := range []int{0, 2, 7} {
		if err := s.CreateItem(ctx, z.pub, z.unsigned(testID(9), n, "test-value", "test-name"), itemLimits); !errors.Is(err, ErrInvalid) {
			t.Errorf("an item that starts at version %d: got %v, want ErrInvalid", n, err)
		}
	}
	if _, err := s.Latest(ctx, z.pub, testID(9)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused item exists: %v", err)
	}
}

func TestAddVersionToAMissingItem(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	err := s.AddVersion(context.Background(), z.pub, z.version(testID(4), 1, "test-value", "test-name"), itemLimits)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if items, _ := s.Items(context.Background()); len(items) != 0 {
		t.Fatal("an item appeared")
	}
}

func TestCreatingTheSameItemTwiceChangesNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	first := z.version(testID(5), 1, "test-value-first", "test-name")
	if err := s.CreateItem(ctx, z.pub, first, itemLimits); err != nil {
		t.Fatal(err)
	}
	other := z.version(testID(5), 1, "test-value-second", "test-name")
	if err := s.CreateItem(ctx, z.pub, other, itemLimits); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
	got, err := s.Versions(ctx, z.pub, testID(5))
	if err != nil || len(got) != 1 || !bytes.Equal(got[0].Value, first.Value) {
		t.Fatalf("the first version was changed: %v", err)
	}
}

func TestMissingItemsAreNotFound(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	id := testID(6)
	z := newSealer(t)
	if _, err := s.Latest(ctx, z.pub, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("Latest: %v", err)
	}
	if _, err := s.Version(ctx, z.pub, id, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Version: %v", err)
	}
	if _, err := s.Versions(ctx, z.pub, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("Versions: %v", err)
	}
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 2, -3} {
		if _, err := s.Version(ctx, z.pub, id, n); !errors.Is(err, ErrNotFound) {
			t.Errorf("Version %d: %v", n, err)
		}
	}
	// Another item's id finds nothing of this one.
	if _, err := s.Latest(ctx, z.pub, testID(7)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Latest of another id: %v", err)
	}
}

// What the store keeps must be a sealed message and nothing else. A value or a
// name that was handed over in the clear, by mistake, never reaches the file.
func TestPlaintextIsRefused(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	const plain = "test-value-not-a-real-secret"
	sealed := z.seal(plain)
	_, otherKey, _ := newTestKeys(t)
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	sig, err := crypto.Sign(sk, crypto.PurposeItem, []byte("test-record-not-real"))
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]Version{
		"a plain value":          {Value: []byte(plain), Metadata: sealed},
		"a plain name":           {Value: sealed, Metadata: []byte("test-name-in-the-clear")},
		"the age file bare":      {Value: sealed[2:], Metadata: sealed},
		"a recipient as text":    {Value: []byte(otherKey.String()), Metadata: sealed},
		"a signature as a value": {Value: sig, Metadata: sealed},
		"an empty value":         {Value: nil, Metadata: sealed},
		"an empty name":          {Value: sealed, Metadata: nil},
		"the header and text":    {Value: append([]byte{1, 1}, plain...), Metadata: sealed},
	}
	for name, v := range cases {
		v.ItemID, v.Number, v.CreatedAt = testID(8), 1, at
		err := s.CreateItem(ctx, z.pub, v, itemLimits)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), plain) || strings.Contains(err.Error(), "name-in-the-clear")) {
			t.Errorf("%s: the error repeats the data: %v", name, err)
		}
	}
	if items, _ := s.Items(ctx); len(items) != 0 {
		t.Fatalf("a refused item was stored")
	}
	// And the same for a new version of an item that exists.
	if err := s.CreateItem(ctx, z.pub, z.version(testID(8), 1, plain, "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	bad := Version{ItemID: testID(8), Number: 2, Value: []byte(plain), Metadata: sealed, CreatedAt: at}
	if err := s.AddVersion(ctx, z.pub, bad, itemLimits); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a plain new version: got %v, want ErrInvalid", err)
	}
	raw := rawFile(t, s, path)
	if bytes.Contains(raw, []byte(plain)) || bytes.Contains(raw, []byte("name-in-the-clear")) {
		t.Fatal("plaintext reached the file")
	}
}

func TestSizeLimitsApplyToWhatIsWritten(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(10)
	atLimit := z.version(id, 1, strings.Repeat("v", 100), strings.Repeat("n", 50))
	if err := s.CreateItem(ctx, z.pub, atLimit, itemLimits); err != nil {
		t.Fatalf("a value and a name exactly at the limit: %v", err)
	}
	// What the limits allow is judged by the size of the sealed message, which
	// is larger than the plaintext: padding the sealed value past the bound is
	// the plainest way to be over.
	most := int(itemLimits.Value.MaxSealedSize())
	big := z.version(id, 2, "test-value", "test-name")
	big.Value = append(big.Value, make([]byte, most)...)
	if err := s.AddVersion(ctx, z.pub, big, itemLimits); !errors.Is(err, ErrInvalid) {
		t.Errorf("a value over the limit: got %v, want ErrInvalid", err)
	}
	big = z.version(id, 2, "test-value", "test-name")
	big.Metadata = append(big.Metadata, make([]byte, int(itemLimits.Metadata.MaxSealedSize()))...)
	if err := s.AddVersion(ctx, z.pub, big, itemLimits); !errors.Is(err, ErrInvalid) {
		t.Errorf("metadata over the limit: got %v, want ErrInvalid", err)
	}
	// Limits that were left unset never mean "no limit".
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-value", "test-name"), ItemLimits{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unset limits: got %v, want ErrInvalid", err)
	}
	if err := s.CreateItem(ctx, z.pub, z.version(testID(11), 1, "test-value", "test-name"), ItemLimits{Value: itemLimits.Value}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unset metadata limits: got %v, want ErrInvalid", err)
	}
	if got, _ := s.Versions(ctx, z.pub, id); len(got) != 1 {
		t.Fatalf("a refused version was stored")
	}
	// Reading is not held to the limit: a smaller limit today does not hide
	// what was written under a larger one.
	if _, err := s.Latest(ctx, z.pub, id); err != nil {
		t.Fatal(err)
	}
}

// Each of the two limits is applied to its own blob: with limits that differ a
// lot, a value that suits only the larger one is refused, and so is a name.
func TestEachBlobIsHeldToItsOwnLimit(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	small := crypto.Limits{MaxPlaintext: 1, MaxRecipients: 1}
	large := crypto.Limits{MaxPlaintext: 64 * 1024, MaxRecipients: 1}
	// A blob that is over the small bound and well within the large one.
	pad := func(b []byte) []byte { return append(b, make([]byte, int(small.MaxSealedSize()))...) }
	if int64(len(pad(z.seal("x")))) > large.MaxSealedSize() {
		t.Fatal("the test's padding is too large")
	}
	v := z.unsigned(testID(15), 1, "test-value", "test-name")
	v.Value = pad(v.Value)
	v = z.sign(v)
	if err := s.CreateItem(ctx, z.pub, v, ItemLimits{Value: small, Metadata: large}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a large value under the small value limit: got %v", err)
	}
	if err := s.CreateItem(ctx, z.pub, v, ItemLimits{Value: large, Metadata: small}); err != nil {
		t.Errorf("a large value under the large value limit: %v", err)
	}
	m := z.unsigned(testID(16), 1, "test-value", "test-name")
	m.Metadata = pad(m.Metadata)
	m = z.sign(m)
	if err := s.CreateItem(ctx, z.pub, m, ItemLimits{Value: large, Metadata: small}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a large name under the small metadata limit: got %v", err)
	}
	if err := s.CreateItem(ctx, z.pub, m, ItemLimits{Value: small, Metadata: large}); err != nil {
		t.Errorf("a large name under the large metadata limit: %v", err)
	}
}

func TestTheTimesAreKept(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(17)
	first := z.unsigned(id, 1, "test-value", "test-name")
	first.CreatedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	first = z.sign(first)
	later := z.unsigned(id, 2, "test-value", "test-name")
	later.CreatedAt = time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	later = z.sign(later)
	if err := s.CreateItem(ctx, z.pub, first, itemLimits); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, later, itemLimits); err != nil {
		t.Fatal(err)
	}
	got, err := s.Versions(ctx, z.pub, id)
	if err != nil || !got[0].CreatedAt.Equal(first.CreatedAt) || !got[1].CreatedAt.Equal(later.CreatedAt) {
		t.Fatalf("version times: %v %v", got, err)
	}
	items, _ := s.Items(ctx)
	if !items[0].CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("the item's time is not the time of its first version: %v", items[0].CreatedAt)
	}
}

func TestAnItemNeedsAnId(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	err := s.CreateItem(context.Background(), z.pub, z.unsigned(ID{}, 1, "test-value", "test-name"), itemLimits)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
}

// A version that cannot be stored leaves nothing behind, not even the item.
func TestAFailedCreateLeavesNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	id := testID(12)
	// A trigger makes the version insert fail after the item insert went
	// through, which is the case a transaction exists for.
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_versions BEFORE INSERT ON item_versions BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err == nil {
		t.Fatal("the insert should have failed")
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the item row stayed behind: %d, %v", n, err)
	}
	// And an AddVersion that fails changes nothing.
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_versions`); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_versions BEFORE INSERT ON item_versions BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, "test-value", "test-name"), itemLimits); err == nil {
		t.Fatal("the insert should have failed")
	}
	if got, _ := s.Versions(ctx, z.pub, id); len(got) != 1 {
		t.Fatal("a failed version was stored")
	}
}

func TestACancelledCallStoresNothing(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.CreateItem(ctx, z.pub, z.version(testID(13), 1, "test-value", "test-name"), itemLimits); err == nil {
		t.Fatal("a cancelled call went through")
	}
	if items, _ := s.Items(context.Background()); len(items) != 0 {
		t.Fatal("an item was stored")
	}
}

// Many writers race for the same next version, through two handles on one file
// as two processes would. For each number exactly one wins, and the numbers come
// out as 1..n with nothing missing.
func TestRacingForTheNextVersionHasOneWinner(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	s2, err := Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	z := newSealer(t)
	id := testID(14)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	const rounds, racers = 15, 6
	for round := 2; round <= rounds+1; round++ {
		var wins, conflicts atomic.Int32
		var wg sync.WaitGroup
		for i := range racers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st := s
				if i%2 == 1 {
					st = s2
				}
				switch err := st.AddVersion(ctx, z.pub, z.version(id, round, "test-value", "test-name"), itemLimits); {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, ErrConflict):
					conflicts.Add(1)
				default:
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || conflicts.Load() != racers-1 {
			t.Fatalf("round %d: %d winners and %d conflicts", round, wins.Load(), conflicts.Load())
		}
	}
	got, err := s.Versions(ctx, z.pub, id)
	if err != nil || len(got) != rounds+1 {
		t.Fatalf("%d versions, %v", len(got), err)
	}
}

func TestAddingToDifferentItemsDoesNotMix(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	a, b := testID(20), testID(40)
	for _, id := range []ID{a, b} {
		if err := s.CreateItem(ctx, z.pub, z.version(id, 1, "test-value-"+id.String(), "test-name"), itemLimits); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddVersion(ctx, z.pub, z.version(a, 2, "test-value-a2", "test-name"), itemLimits); err != nil {
		t.Fatal(err)
	}
	// b is still at 1, so 3 is a gap for it, and 2 is next.
	if err := s.AddVersion(ctx, z.pub, z.version(b, 3, "test-value", "test-name"), itemLimits); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
	items, err := s.Items(ctx)
	if err != nil || len(items) != 2 {
		t.Fatal(items, err)
	}
	latest := map[ID]int{}
	for _, it := range items {
		latest[it.ID] = it.Latest
	}
	if latest[a] != 2 || latest[b] != 1 {
		t.Fatalf("latest numbers: %v", latest)
	}
}

func TestItemsAreListedOldestFirst(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	for i, n := range []byte{30, 10, 20} {
		v := z.unsigned(testID(n), 1, "test-value", "test-name")
		v.CreatedAt = at.Add(time.Duration(3-i) * time.Hour) // the first call is the newest
		v = z.sign(v)
		if err := s.CreateItem(ctx, z.pub, v, itemLimits); err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.Items(ctx)
	if err != nil || len(items) != 3 {
		t.Fatal(items, err)
	}
	if items[0].ID != testID(20) || items[1].ID != testID(10) || items[2].ID != testID(30) {
		t.Fatalf("order: %v %v %v", items[0].ID, items[1].ID, items[2].ID)
	}
}

func TestNewIDsAreDifferent(t *testing.T) {
	seen := map[ID]bool{}
	for range 500 {
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		if id.IsZero() || seen[id] {
			t.Fatal("a zero or repeated id")
		}
		seen[id] = true
		back, err := ParseID(id.String())
		if err != nil || back != id {
			t.Fatalf("an id did not survive being written: %v", err)
		}
	}
}

// --- damaged files -------------------------------------------------------

// A file that was changed behind the store's back is reported, never half
// read. Each case writes a row the store itself would never write.
func TestDamagedRowsAreReported(t *testing.T) {
	z := newSealer(t)
	good := z.seal("test-value")
	id := testID(50)
	cases := map[string]struct {
		sql  string
		args []any
		run  func(s *Store) error
	}{
		"a value that is not sealed": {
			`UPDATE item_versions SET value = ?`, []any{[]byte("test-value-in-the-clear")},
			func(s *Store) error { _, err := s.Latest(context.Background(), z.pub, id); return err },
		},
		"metadata that is not sealed": {
			`UPDATE item_versions SET metadata = ?`, []any{[]byte("test-name-in-the-clear")},
			func(s *Store) error { _, err := s.Version(context.Background(), z.pub, id, 1); return err },
		},
		"a value of another format": {
			`UPDATE item_versions SET value = ?`, []any{append([]byte{2, 1}, good[2:]...)},
			func(s *Store) error { _, err := s.Versions(context.Background(), z.pub, id); return err },
		},
		"a gap in the numbers": {
			`UPDATE item_versions SET version = 3 WHERE version = 2`, nil,
			func(s *Store) error { _, err := s.Versions(context.Background(), z.pub, id); return err },
		},
		"a gap in the numbers, seen in the list": {
			`UPDATE item_versions SET version = 3 WHERE version = 2`, nil,
			func(s *Store) error { _, err := s.Items(context.Background()); return err },
		},
		"numbers that do not start at 1": {
			`DELETE FROM item_versions WHERE version = 1`, nil,
			func(s *Store) error { _, err := s.Versions(context.Background(), z.pub, id); return err },
		},
		"a version number of zero, written without the table's checks": {
			`UPDATE item_versions SET version = 0 WHERE version = 1`, nil,
			func(s *Store) error { _, err := s.Version(context.Background(), z.pub, id, 0); return err },
		},
		"an item with no versions": {
			`DELETE FROM item_versions`, nil,
			func(s *Store) error { _, err := s.Items(context.Background()); return err },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s, _ := openTemp(t)
			ctx := context.Background()
			for n := 1; n <= 2; n++ {
				v := z.version(id, n, "test-value", "test-name")
				if n == 1 {
					if err := s.CreateItem(ctx, z.pub, v, itemLimits); err != nil {
						t.Fatal(err)
					}
				} else if err := s.AddVersion(ctx, z.pub, v, itemLimits); err != nil {
					t.Fatal(err)
				}
			}
			// A damaged file is one the table's checks did not stop, so they are
			// switched off for this connection while the damage is done.
			conn, err := s.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{`PRAGMA ignore_check_constraints = ON`, `PRAGMA foreign_keys = OFF`} {
				if _, err := conn.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := conn.ExecContext(ctx, tc.sql, tc.args...); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			err = tc.run(s)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("got %v, want ErrCorrupt", err)
			}
			if strings.Contains(err.Error(), "in-the-clear") {
				t.Fatalf("the error repeats stored data: %v", err)
			}
		})
	}
}

// --- the file ------------------------------------------------------------

// rawFile closes the store and returns everything on disk: the database and its
// log. A secret that was stored can be found in neither.
func rawFile(t *testing.T, s *Store, path string) []byte {
	t.Helper()
	var all []byte
	// Read the log before the close folds it into the database, then the
	// database after: both must be free of plaintext.
	for _, p := range []string{path + "-wal", path} {
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // paths of the test's own vault
			all = append(all, b...)
		}
	}
	_ = s.Close()
	for _, p := range []string{path + "-wal", path} {
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // paths of the test's own vault
			all = append(all, b...)
		}
	}
	return all
}

func TestTheFileHoldsNoPlaintext(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	secrets := []string{"test-value-not-a-real-secret", "test-value-rotated-not-real", "test-api-token-not-real-0001"}
	names := []string{"test-name-github-deploy", "test-name-mail-server"}
	notes := []string{"test-note-for-the-vault-owner"}
	id := testID(60)
	if err := s.CreateItem(ctx, z.pub, z.version(id, 1, secrets[0], names[0]), itemLimits); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, z.pub, z.version(id, 2, secrets[1], names[0]), itemLimits); err != nil {
		t.Fatal(err)
	}
	other := testID(61)
	meta := names[1] + " " + notes[0]
	if err := s.CreateItem(ctx, z.pub, z.version(other, 1, secrets[2], meta), itemLimits); err != nil {
		t.Fatal(err)
	}
	raw := rawFile(t, s, path)
	if len(raw) == 0 {
		t.Fatal("read nothing from the file")
	}
	for _, text := range append(append(secrets, names...), notes...) {
		if bytes.Contains(raw, []byte(text)) {
			t.Errorf("%q is in the file in the clear", text)
		}
		// Part of it too: ciphertext shares no run of its plaintext.
		if bytes.Contains(raw, []byte(text[:len(text)/2])) {
			t.Errorf("the start of %q is in the file in the clear", text)
		}
	}
	// The control: the search does find text that is there.
	if !bytes.Contains(raw, []byte("age-encryption.org/v1")) {
		t.Fatal("the search cannot see the age files it should see")
	}
}
