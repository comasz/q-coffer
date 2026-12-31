package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// itemCount is how many items the vault holds, read straight from the file.
func itemCount(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM items`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCreateItemsStoresEveryItemWithItsFirstVersion(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	var batch []Version
	for i := 1; i <= 5; i++ {
		batch = append(batch, z.version(testID(byte(i)), 1, "test-value-not-a-real-secret", "test-name"))
	}
	if err := s.CreateItems(ctx, z.pub, batch, itemLimits); err != nil {
		t.Fatal(err)
	}
	if n := itemCount(t, s); n != 5 {
		t.Fatalf("%d items, want 5", n)
	}
	for _, want := range batch {
		got, err := s.Latest(ctx, z.pub, want.ItemID)
		if err != nil || got.Number != 1 || !bytes.Equal(got.Value, want.Value) || !bytes.Equal(got.Metadata, want.Metadata) {
			t.Fatalf("item %s came back different: %v", want.ItemID, err)
		}
	}
}

// One bad version among good ones leaves the vault as it was: for every way a
// version can be refused, and wherever in the list it stands.
func TestOneBadVersionStoresNone(t *testing.T) {
	z := newSealer(t)
	other := newSealer(t)
	good := func(i byte) Version { return z.version(testID(i), 1, "test-value-not-a-real-secret", "test-name") }
	cases := map[string]struct {
		bad  Version
		want error
	}{
		"signed by another key": {other.signWith(other.owner, good(9)), ErrBadSignature},
		"not signed":            {z.unsigned(testID(9), 1, "test-value", "test-name"), ErrUnsigned},
		"plaintext value":       {Version{ItemID: testID(9), Number: 1, Value: []byte("test-value-not-a-real-secret"), Metadata: z.seal("n"), CreatedAt: at}, ErrInvalid},
		"not the first version": {z.version(testID(9), 2, "test-value", "test-name"), ErrInvalid},
		"no id":                 {z.unsigned(ID{}, 1, "test-value", "test-name"), ErrInvalid},
		"a removal":             {z.removal(testID(9), 1), ErrInvalid},
	}
	for name, c := range cases {
		for _, place := range []string{"first", "middle", "last"} {
			t.Run(name+"/"+place, func(t *testing.T) {
				s, _ := openTemp(t)
				batch := []Version{good(1), good(2), good(3)}
				switch place {
				case "first":
					batch[0] = c.bad
				case "middle":
					batch[1] = c.bad
				case "last":
					batch[2] = c.bad
				}
				if err := s.CreateItems(context.Background(), z.pub, batch, itemLimits); !errors.Is(err, c.want) {
					t.Fatalf("got %v, want %v", err, c.want)
				}
				if n := itemCount(t, s); n != 0 {
					t.Fatalf("%d items were stored by a refused batch", n)
				}
			})
		}
	}
}

func TestACreateItemsWithNothingInItIsRefused(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	for _, batch := range [][]Version{nil, {}} {
		if err := s.CreateItems(context.Background(), z.pub, batch, itemLimits); !errors.Is(err, ErrInvalid) {
			t.Fatalf("got %v, want ErrInvalid", err)
		}
	}
}

// An id that is in the vault already, or is given twice, stops the whole batch,
// and the vault keeps what it had.
func TestCreateItemsRefusesAnIdThatIsUsedAndStoresNone(t *testing.T) {
	ctx := context.Background()
	z := newSealer(t)
	first := z.version(testID(1), 1, "test-value-first", "test-name")

	t.Run("in the vault", func(t *testing.T) {
		s, _ := openTemp(t)
		if err := s.CreateItem(ctx, z.pub, first, itemLimits); err != nil {
			t.Fatal(err)
		}
		batch := []Version{z.version(testID(2), 1, "test-value", "test-name"), z.version(testID(1), 1, "test-value-second", "test-name")}
		if err := s.CreateItems(ctx, z.pub, batch, itemLimits); !errors.Is(err, ErrExists) {
			t.Fatalf("got %v, want ErrExists", err)
		}
		if n := itemCount(t, s); n != 1 {
			t.Fatalf("%d items, want the 1 that was there", n)
		}
		got, err := s.Latest(ctx, z.pub, testID(1))
		if err != nil || !bytes.Equal(got.Value, first.Value) {
			t.Fatalf("the first item was changed: %v", err)
		}
	})
	t.Run("twice in the batch", func(t *testing.T) {
		s, _ := openTemp(t)
		batch := []Version{z.version(testID(3), 1, "test-value", "test-name"), z.version(testID(3), 1, "test-value-again", "test-name")}
		if err := s.CreateItems(ctx, z.pub, batch, itemLimits); !errors.Is(err, ErrExists) {
			t.Fatalf("got %v, want ErrExists", err)
		}
		if n := itemCount(t, s); n != 0 {
			t.Fatalf("%d items were stored", n)
		}
	})
}

// A write that fails half way, after some items went in, takes all of them back.
func TestAFailedBatchLeavesNothing(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	z := newSealer(t)
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_third BEFORE INSERT ON item_versions WHEN NEW.value IS NOT NULL AND (SELECT COUNT(*) FROM item_versions) >= 2 BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	batch := []Version{
		z.version(testID(1), 1, "test-value-one", "test-name"),
		z.version(testID(2), 1, "test-value-two", "test-name"),
		z.version(testID(3), 1, "test-value-three", "test-name"),
	}
	if err := s.CreateItems(ctx, z.pub, batch, itemLimits); err == nil {
		t.Fatal("the third insert should have failed")
	}
	if n := itemCount(t, s); n != 0 {
		t.Fatalf("%d items stayed behind", n)
	}
	var versions, records int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM item_versions), (SELECT COUNT(*) FROM item_records)`).Scan(&versions, &records); err != nil || versions != 0 || records != 0 {
		t.Fatalf("rows stayed behind: %d versions, %d records, %v", versions, records, err)
	}
}

func TestACancelledBatchStoresNothing(t *testing.T) {
	s, _ := openTemp(t)
	z := newSealer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	batch := []Version{z.version(testID(1), 1, "test-value", "test-name"), z.version(testID(2), 1, "test-value", "test-name")}
	if err := s.CreateItems(ctx, z.pub, batch, itemLimits); err == nil {
		t.Fatal("a cancelled call went through")
	}
	if n := itemCount(t, s); n != 0 {
		t.Fatalf("%d items were stored", n)
	}
}
