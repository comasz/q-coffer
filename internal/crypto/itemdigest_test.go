package crypto

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// modelDigest writes the digest the way the spec says, from the model of the
// signed bytes and a label spelled out here, without the code under test.
func modelDigest(r ItemRecord) [64]byte {
	return sha512.Sum512(append([]byte("q-coffer/v1/item-seen\x00"), modelRecord(r)...))
}

func TestTheDigestOfAVersionIsTheSpecifiedHash(t *testing.T) {
	f := newItemFixture(t)
	got, err := ItemRecordDigest(f.record)
	if err != nil {
		t.Fatal(err)
	}
	if want := modelDigest(f.record); [64]byte(got) != want {
		t.Fatalf("the digest is not the hash the spec describes:\n got %x\nwant %x", got, want)
	}
	if len(got) != ItemDigestSize || ItemDigestSize != 64 {
		t.Fatalf("a digest is %d bytes (constant %d), want 64", len(got), ItemDigestSize)
	}
	// The label is part of it: the same bytes hashed without it are another hash.
	if bare := sha512.Sum512(modelRecord(f.record)); [64]byte(got) == bare {
		t.Fatal("the digest is a hash of the signed bytes alone, without its label")
	}
}

// vectorDigestOfARecord was worked out outside this code (Python's hashlib over
// the bytes in the spec), so that a change to the label, the order or the hash
// shows here and not only against the model above. The two blobs are not sealed
// messages: the digest does not look into them.
const vectorDigestOfARecord = "367ecab129f0c3fc2d13951c14e478ea5b7ef0340254dc411808eeb025b76974d77a76ecfacc7af5e804773ff1054592bc8dc58778af08bf3fb55bb62077a577"

func TestTheDigestOfAKnownVersionIsPinned(t *testing.T) {
	r := ItemRecord{
		ItemID:    [ItemIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Number:    3,
		CreatedAt: 1_700_000_000,
		Value:     []byte("test-digest-value-not-sealed"),
		Metadata:  []byte("test-digest-metadata-not-sealed"),
	}
	got, err := ItemRecordDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != vectorDigestOfARecord {
		t.Fatalf("digest %x, want %s", got, vectorDigestOfARecord)
	}
}

// Two versions that differ anywhere have two digests, and the same version has
// the same digest however often and by whomever it was signed: the signature is
// not in it.
func TestEveryPartOfAVersionChangesItsDigestAndTheSignatureDoesNot(t *testing.T) {
	f := newItemFixture(t)
	base, err := ItemRecordDigest(f.record)
	if err != nil {
		t.Fatal(err)
	}
	other := f.sealedFor(t, "test-other-value")
	seen := map[ItemDigest]string{base: "the original"}
	for name, change := range map[string]func(*ItemRecord){
		"id":              func(r *ItemRecord) { r.ItemID[0] ^= 1 },
		"id, last byte":   func(r *ItemRecord) { r.ItemID[ItemIDSize-1] ^= 1 },
		"number up":       func(r *ItemRecord) { r.Number++ },
		"number down":     func(r *ItemRecord) { r.Number-- },
		"number 256 more": func(r *ItemRecord) { r.Number += 256 },
		"time":            func(r *ItemRecord) { r.CreatedAt++ },
		"value":           func(r *ItemRecord) { r.Value = other },
		"metadata":        func(r *ItemRecord) { r.Metadata = other },
		"value and metadata swapped": func(r *ItemRecord) {
			r.Value, r.Metadata = r.Metadata, r.Value
		},
		"a byte moves from the value to the metadata": func(r *ItemRecord) {
			r.Value, r.Metadata = r.Value[:len(r.Value)-1], append([]byte{r.Value[len(r.Value)-1]}, r.Metadata...)
		},
	} {
		got, err := ItemRecordDigest(with(f.record, change))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("%s has the same digest as %s", name, prev)
		}
		seen[got] = name
	}

	// The same record signed again has a new signature and the same digest.
	again, err := SignItemRecord(f.key, f.record)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if got, err := ItemRecordDigest(f.record); err != nil || got != base {
		t.Errorf("signing again changed the digest: %v", err)
	}
}

func TestADigestOfAnIncompleteVersionIsRefused(t *testing.T) {
	f := newItemFixture(t)
	for name, r := range map[string]ItemRecord{
		"no item id": with(f.record, func(r *ItemRecord) { r.ItemID = [ItemIDSize]byte{} }),
		"version 0":  with(f.record, func(r *ItemRecord) { r.Number = 0 }),
		"version -1": with(f.record, func(r *ItemRecord) { r.Number = -1 }),
		"time -1":    with(f.record, func(r *ItemRecord) { r.CreatedAt = -1 }),
	} {
		got, err := ItemRecordDigest(r)
		if err != ErrBadItemRecord { //nolint:errorlint // the constant itself
			t.Errorf("%s: got %v", name, err)
		}
		if got != (ItemDigest{}) {
			t.Errorf("%s: a digest came back with the error", name)
		}
	}
}

// The edges that a version may have are all fine.
func TestTheDigestTakesTheEdgesOfAVersion(t *testing.T) {
	f := newItemFixture(t)
	for name, r := range map[string]ItemRecord{
		"version 1":     with(f.record, func(r *ItemRecord) { r.Number = 1 }),
		"time 0":        with(f.record, func(r *ItemRecord) { r.CreatedAt = 0 }),
		"largest time":  with(f.record, func(r *ItemRecord) { r.CreatedAt = 1<<63 - 1 }),
		"largest count": with(f.record, func(r *ItemRecord) { r.Number = 1<<63 - 1 }),
		"empty blobs":   with(f.record, func(r *ItemRecord) { r.Value, r.Metadata = nil, nil }),
	} {
		got, err := ItemRecordDigest(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got != ItemDigest(modelDigest(r)) {
			t.Errorf("%s: not the specified digest", name)
		}
	}
}

func TestTheDigestDoesNotChangeWhatItIsGiven(t *testing.T) {
	f := newItemFixture(t)
	value, metadata := bytes.Clone(f.record.Value), bytes.Clone(f.record.Metadata)
	if _, err := ItemRecordDigest(f.record); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(value, f.record.Value) || !bytes.Equal(metadata, f.record.Metadata) {
		t.Fatal("an argument was changed")
	}
}

func TestADigestErrorIsOneOfThePackagesOwn(t *testing.T) {
	_, err := ItemRecordDigest(ItemRecord{})
	requireOneOf(t, err, recordErrors)
}

func FuzzItemRecordDigest(f *testing.F) {
	fx := newItemFixture(f)
	r := fx.record
	f.Add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata)
	f.Add(r.ItemID[:], 0, r.CreatedAt, r.Value, r.Metadata)
	f.Add(r.ItemID[:], r.Number, int64(-1), r.Value, r.Metadata)
	f.Add(make([]byte, ItemIDSize), r.Number, r.CreatedAt, r.Value, r.Metadata)
	f.Add([]byte(nil), 0, int64(0), []byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, id []byte, number int, at int64, value, metadata []byte) {
		var rec ItemRecord
		copy(rec.ItemID[:], id)
		rec.Number, rec.CreatedAt, rec.Value, rec.Metadata = number, at, value, metadata
		got, err := ItemRecordDigest(rec)
		complete := rec.ItemID != [ItemIDSize]byte{} && number >= 1 && at >= 0
		if (err == nil) != complete {
			t.Fatalf("complete %v, error %v", complete, err)
		}
		if err == nil && got != ItemDigest(modelDigest(rec)) {
			t.Fatalf("digest %x, model %x", got, modelDigest(rec))
		}
	})
}
