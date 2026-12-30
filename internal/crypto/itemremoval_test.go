package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// removalOf is the record of the fixture's version, as the owner's removal of the
// item: the same fields, signed as a kind of its own.
func (f itemFixture) removal() ItemRecord {
	return with(f.record, func(r *ItemRecord) { r.Removed = true })
}

// The only thing that tells a removal from a live version is the kind byte, and
// that byte is under the signature.
func TestAnItemRemovalIsTheLiveRecordWithAnotherKindByte(t *testing.T) {
	f := newItemFixture(t)
	live, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	gone, err := f.removal().encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelRecord(f.removal()); !bytes.Equal(gone, want) {
		t.Fatalf("a removal is not laid out as the spec says:\n got %x\nwant %x", gone, want)
	}
	if len(gone) != itemRecordLen || len(live) != itemRecordLen {
		t.Fatalf("lengths %d and %d, want %d", len(live), len(gone), itemRecordLen)
	}
	var differ []int
	for i := range live {
		if live[i] != gone[i] {
			differ = append(differ, i)
		}
	}
	if len(differ) != 1 || differ[0] != 1 || live[1] != 1 || gone[1] != 6 {
		t.Fatalf("a removal and a live version differ at %v (kinds %d and %d), want only byte 1 (kinds 1 and 6)", differ, live[1], gone[1])
	}
}

func TestAnItemRemovalSignsAndVerifiesAsARemovalOnly(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()
	sig, err := SignItemRecord(f.key, f.removal())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyItemRecord(pub, f.removal(), sig); err != nil {
		t.Fatalf("the removal does not check out: %v", err)
	}
	// The signature is over the removal's own bytes, with the item purpose.
	msg, _ := f.removal().encode()
	if err := Verify(pub, PurposeItem, msg, sig); err != nil {
		t.Fatalf("the removal's signature is not over the specified bytes: %v", err)
	}

	// A removal is not a live version, and a live version is not a removal, whoever
	// stores it and whatever it says it is.
	if err := VerifyItemRecord(pub, f.record, sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a removal's signature checked as a live version: got %v", err)
	}
	if err := VerifyItemRecord(pub, f.removal(), f.sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a live version's signature checked as a removal: got %v", err)
	}
	// The same bytes under another purpose are no removal either.
	for _, purpose := range allPurposes {
		if purpose == PurposeItem {
			continue
		}
		wrong := mustSign(t, f.key, purpose, msg)
		if err := VerifyItemRecord(pub, f.removal(), wrong); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %s signature over the removal bytes: got %v", purpose, err)
		}
	}
	// Anything else about it that changes breaks it, as for a live version.
	for name, r := range map[string]ItemRecord{
		"another item":   with(f.removal(), func(r *ItemRecord) { r.ItemID[3] ^= 1 }),
		"another number": with(f.removal(), func(r *ItemRecord) { r.Number++ }),
		"another time":   with(f.removal(), func(r *ItemRecord) { r.CreatedAt++ }),
		"another value":  with(f.removal(), func(r *ItemRecord) { r.Value = f.sealedFor(t, "test-other-value") }),
		"another name":   with(f.removal(), func(r *ItemRecord) { r.Metadata = f.sealedFor(t, "test-other-name") }),
	} {
		if err := VerifyItemRecord(pub, r, sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	other := newTestSigningKey(t)
	defer other.Destroy()
	if err := VerifyItemRecord(other.VerifyingKey(), f.removal(), sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key: got %v", err)
	}
}

// A removal is refused for what any record is refused for, and in the same way.
func TestSigningAnItemRemovalRefusesWhatARecordRefuses(t *testing.T) {
	f := newItemFixture(t)
	destroyed := newTestSigningKey(t)
	destroyed.Destroy()
	plain := with(f.removal(), func(r *ItemRecord) { r.Value = []byte("test-value-not-a-real-secret") })
	for name, c := range map[string]struct {
		key  *SigningKey
		rec  ItemRecord
		want error
	}{
		"no item id":      {f.key, with(f.removal(), func(r *ItemRecord) { r.ItemID = [ItemIDSize]byte{} }), ErrBadItemRecord},
		"version 0":       {f.key, with(f.removal(), func(r *ItemRecord) { r.Number = 0 }), ErrBadItemRecord},
		"time -1":         {f.key, with(f.removal(), func(r *ItemRecord) { r.CreatedAt = -1 }), ErrBadItemRecord},
		"a plain value":   {f.key, plain, ErrUnsupportedFormat},
		"no metadata":     {f.key, with(f.removal(), func(r *ItemRecord) { r.Metadata = nil }), ErrNotSealed},
		"a destroyed key": {destroyed, f.removal(), ErrNoKey},
		"no key":          {nil, f.removal(), ErrNoKey},
	} {
		sig, err := SignItemRecord(c.key, c.rec)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if sig != nil {
			t.Errorf("%s: a signature came back with the error", name)
		}
	}
	// And checking one with no fields says so before it looks at a signature.
	if err := VerifyItemRecord(f.key.VerifyingKey(), with(f.removal(), func(r *ItemRecord) { r.Number = 0 }), f.sig); !errors.Is(err, ErrBadItemRecord) {
		t.Errorf("an incomplete removal: got %v", err)
	}
}

// What a device remembers of a removal is another digest than any live version
// of the item has, so a removal that the vault hides and a live version it shows
// in its place are two versions under one number: a fork.
func TestARemovalHasADigestOfItsOwn(t *testing.T) {
	f := newItemFixture(t)
	live, err := ItemRecordDigest(f.record)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := ItemRecordDigest(f.removal())
	if err != nil {
		t.Fatal(err)
	}
	if live == gone {
		t.Fatal("a removal and the live version with the same fields have the same digest")
	}
	if [64]byte(gone) != modelDigest(f.removal()) {
		t.Fatal("the digest of a removal is not the specified hash")
	}
	// Signing it again does not change it.
	if again, err := SignItemRecord(f.key, f.removal()); err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("signing again: %v", err)
	}
	if got, _ := ItemRecordDigest(f.removal()); got != gone {
		t.Error("signing again changed the digest")
	}
}

// vectorDigestOfARemoval was worked out outside this code (Python's hashlib over
// the bytes in the spec, with kind 6), for the same fields as
// vectorDigestOfARecord, so that the two differ only by the kind byte.
const vectorDigestOfARemoval = "b65ec64329f87bceb5265496f7f4801a765e396fb9013a265bec4873c6d450f8b3eee6e6fb2a8f8ea2bea81df0e4bdd186aa64787f7b47f39056aca3a6d27628"

func TestTheDigestOfAKnownRemovalIsPinned(t *testing.T) {
	r := ItemRecord{
		ItemID:    [ItemIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Number:    3,
		CreatedAt: 1_700_000_000,
		Value:     []byte("test-digest-value-not-sealed"),
		Metadata:  []byte("test-digest-metadata-not-sealed"),
		Removed:   true,
	}
	got, err := ItemRecordDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != vectorDigestOfARemoval {
		t.Fatalf("digest %x, want %s", got, vectorDigestOfARemoval)
	}
	if vectorDigestOfARemoval == vectorDigestOfARecord {
		t.Fatal("the two vectors are the same")
	}
}
