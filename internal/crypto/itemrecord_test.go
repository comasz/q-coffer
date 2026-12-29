package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"
)

// recordErrors are all the errors the item record functions can return. They
// are constants, so none of them can hold any of the data.
var recordErrors = []error{
	ErrBadItemRecord, ErrNoKey, ErrNotSealed, ErrUnsupportedFormat,
	ErrMalformedSignature, ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

// itemFixture is a signing key, a recipient to seal to, and a record that is
// signed correctly.
type itemFixture struct {
	key    *SigningKey
	to     Recipient
	record ItemRecord
	sig    []byte
}

// sealedFor seals text to the fixture's recipient, as an owner's device does.
func (f itemFixture) sealedFor(tb testing.TB, text string) []byte {
	tb.Helper()
	return mustSeal(tb, []byte(text), f.to)
}

func newItemFixture(tb testing.TB) itemFixture {
	tb.Helper()
	id := newTestIdentity(tb)
	tb.Cleanup(id.Destroy)
	key := newTestSigningKey(tb)
	tb.Cleanup(key.Destroy)
	f := itemFixture{key: key, to: id.Recipient()}
	f.record = ItemRecord{
		ItemID:    [ItemIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Number:    3,
		CreatedAt: 1_700_000_000,
		Value:     f.sealedFor(tb, fakeSecret),
		Metadata:  f.sealedFor(tb, "test-name-not-a-real-name"),
	}
	sig, err := SignItemRecord(key, f.record)
	if err != nil {
		tb.Fatalf("SignItemRecord: %v", err)
	}
	f.sig = sig
	return f
}

// modelRecord writes the signed bytes of a record in the way the spec says,
// without using the code under test.
func modelRecord(r ItemRecord) []byte {
	var b []byte
	kind := byte(1)
	if r.Removed {
		kind = 6
	}
	b = append(b, 1, kind)
	b = append(b, r.ItemID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.Number))    //nolint:gosec // checked to be 1 or more
	b = binary.BigEndian.AppendUint64(b, uint64(r.CreatedAt)) //nolint:gosec // checked to be 0 or more
	v := sha512.Sum512(r.Value)
	m := sha512.Sum512(r.Metadata)
	b = append(b, v[:]...)
	return append(b, m[:]...)
}

func TestItemRecordSignsAndVerifies(t *testing.T) {
	f := newItemFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyItemRecord(f.key.VerifyingKey(), f.record, f.sig); err != nil {
		t.Fatal(err)
	}
	// The same record signs twice with two different signatures, both good.
	again, err := SignItemRecord(f.key, f.record)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyItemRecord(f.key.VerifyingKey(), f.record, again); err != nil {
		t.Fatal(err)
	}
}

func TestItemRecordBytesAreTheSpecifiedLayout(t *testing.T) {
	f := newItemFixture(t)
	got, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelRecord(f.record); !bytes.Equal(got, want) {
		t.Fatalf("the record is not laid out as the spec says:\n got %x\nwant %x", got, want)
	}
	if len(got) != 162 || itemRecordLen != 162 {
		t.Fatalf("a record is %d bytes (constant %d), want 162", len(got), itemRecordLen)
	}
	// The signature is a signature of exactly those bytes, with the item context.
	if err := Verify(f.key.VerifyingKey(), PurposeItem, got, f.sig); err != nil {
		t.Fatalf("the signature is not over the specified bytes: %v", err)
	}
}

// Whatever one field gives up, its neighbour must not take: two records that
// differ anywhere never have the same bytes.
func TestTwoDifferentItemRecordsNeverShareBytes(t *testing.T) {
	f := newItemFixture(t)
	base := f.record
	other := f.sealedFor(t, "test-other-value")

	mutate := map[string]func(r ItemRecord) ItemRecord{
		"id, first byte":         func(r ItemRecord) ItemRecord { r.ItemID[0] ^= 1; return r },
		"id, last byte":          func(r ItemRecord) ItemRecord { r.ItemID[ItemIDSize-1] ^= 1; return r },
		"number up":              func(r ItemRecord) ItemRecord { r.Number++; return r },
		"number down":            func(r ItemRecord) ItemRecord { r.Number--; return r },
		"number 256 more":        func(r ItemRecord) ItemRecord { r.Number += 256; return r },
		"number high bit":        func(r ItemRecord) ItemRecord { r.Number += 1 << 40; return r },
		"time up":                func(r ItemRecord) ItemRecord { r.CreatedAt++; return r },
		"time 256 more":          func(r ItemRecord) ItemRecord { r.CreatedAt += 256; return r },
		"value":                  func(r ItemRecord) ItemRecord { r.Value = other; return r },
		"metadata":               func(r ItemRecord) ItemRecord { r.Metadata = other; return r },
		"value and name swapped": func(r ItemRecord) ItemRecord { r.Value, r.Metadata = r.Metadata, r.Value; return r },
		"removed":                func(r ItemRecord) ItemRecord { r.Removed = true; return r },
		// The bytes of the two blobs run together in a record that writes them
		// one after the other without lengths. Here they must stay apart.
		"a byte moves from the value to the name": func(r ItemRecord) ItemRecord {
			r.Value, r.Metadata = r.Value[:len(r.Value)-1], append([]byte{r.Value[len(r.Value)-1]}, r.Metadata...)
			return r
		},
		"a byte moves from the name to the value": func(r ItemRecord) ItemRecord {
			r.Value, r.Metadata = append(bytes.Clone(r.Value), r.Metadata[0]), r.Metadata[1:]
			return r
		},
		"the value is cut and the name is empty": func(r ItemRecord) ItemRecord {
			r.Value, r.Metadata = append(bytes.Clone(r.Value), r.Metadata...), nil
			return r
		},
	}
	want, err := base.encode()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{string(want): "the original"}
	for name, fn := range mutate {
		got, err := fn(base).encode()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(got) != itemRecordLen {
			t.Errorf("%s: %d bytes, want %d", name, len(got), itemRecordLen)
		}
		if prev, dup := seen[string(got)]; dup {
			t.Errorf("%s has the same bytes as %s", name, prev)
		}
		seen[string(got)] = name
	}
}

func TestItemRecordOnlyTheOwnersSignatureOnTheSameRecordChecksOut(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()
	other := newTestSigningKey(t)
	defer other.Destroy()

	cases := map[string]struct {
		key    VerifyingKey
		record ItemRecord
		sig    []byte
	}{
		"another key":               {other.VerifyingKey(), f.record, f.sig},
		"another item":              {pub, with(f.record, func(r *ItemRecord) { r.ItemID[5] ^= 0x40 }), f.sig},
		"an older version":          {pub, with(f.record, func(r *ItemRecord) { r.Number = 2 }), f.sig},
		"a newer version":           {pub, with(f.record, func(r *ItemRecord) { r.Number = 4 }), f.sig},
		"another time":              {pub, with(f.record, func(r *ItemRecord) { r.CreatedAt-- }), f.sig},
		"another value":             {pub, with(f.record, func(r *ItemRecord) { r.Value = f.sealedFor(t, "test-other-value") }), f.sig},
		"another name":              {pub, with(f.record, func(r *ItemRecord) { r.Metadata = f.sealedFor(t, "test-other-name") }), f.sig},
		"a value without header":    {pub, with(f.record, func(r *ItemRecord) { r.Value = r.Value[headerLen:] }), f.sig},
		"a header that changed":     {pub, with(f.record, func(r *ItemRecord) { r.Value = flipBit(r.Value, 0, 0) }), f.sig},
		"an algorithm that changed": {pub, with(f.record, func(r *ItemRecord) { r.Metadata = flipBit(r.Metadata, 1, 1) }), f.sig},
		"an empty signature":        {pub, f.record, nil},
		"a cut signature":           {pub, f.record, f.sig[:len(f.sig)-1]},
		"a longer signature":        {pub, f.record, append(bytes.Clone(f.sig), 0)},
	}
	for name, c := range cases {
		err := VerifyItemRecord(c.key, c.record, c.sig)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		requireOneOf(t, err, recordErrors)
	}
	// The ones that are a changed record say so as the signature not matching.
	for _, name := range []string{"another key", "another item", "an older version", "a newer version", "another time",
		"another value", "another name", "a value without header", "a header that changed", "an algorithm that changed"} {
		c := cases[name]
		if err := VerifyItemRecord(c.key, c.record, c.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: got %v, want ErrBadSignature", name, err)
		}
	}
	if err := VerifyItemRecord(VerifyingKey{}, f.record, f.sig); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: got %v", err)
	}
}

func with(r ItemRecord, change func(*ItemRecord)) ItemRecord {
	change(&r)
	return r
}

func requireOneOf(tb testing.TB, err error, known []error) {
	tb.Helper()
	if slices.Contains(known, err) {
		return
	}
	tb.Fatalf("error is not one of the package's own error values: %T", err)
}

// A value the server sealed itself, to the owner's public recipient, opens for
// the owner without complaint. Only the signature tells it from the owner's.
func TestAValueTheServerSealedItselfIsRefused(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()

	forged := f.record
	forged.Value = f.sealedFor(t, "test-value-chosen-by-the-server")
	forged.Metadata = f.sealedFor(t, "test-name-chosen-by-the-server")

	// It opens for the owner: the encryption does not say who made it.
	owner := newTestIdentity(t)
	defer owner.Destroy()
	ownerSealed := mustSeal(t, []byte("test-value-chosen-by-the-server"), owner.Recipient())
	if _, err := Open(ownerSealed, owner, testLimits); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// The server has its own signing key, and a copy of the owner's old signature.
	server := newTestSigningKey(t)
	defer server.Destroy()
	attempts := map[string][]byte{"the owner's old signature": f.sig}
	own, err := SignItemRecord(server, forged)
	if err != nil {
		t.Fatal(err)
	}
	attempts["the server's own signature"] = own
	for name, sig := range attempts {
		if err := VerifyItemRecord(pub, forged, sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: got %v, want ErrBadSignature", name, err)
		}
	}
}

// A signature made for another purpose, over the same bytes, is not an item
// signature, and an item signature is not good for any other purpose.
func TestAnItemSignatureIsOnlyForItems(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()
	msg, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range allPurposes {
		if purpose == PurposeItem {
			continue
		}
		wrong := mustSign(t, f.key, purpose, msg)
		if err := VerifyItemRecord(pub, f.record, wrong); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %s signature over the record bytes: got %v", purpose, err)
		}
		if err := Verify(pub, purpose, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("the item signature checked as a %s signature: got %v", purpose, err)
		}
	}
}

func TestSigningARecordRefusesWhatItMust(t *testing.T) {
	f := newItemFixture(t)
	gone := newTestSigningKey(t)
	gone.Destroy()

	bare := mustAgeFile(t, f.record.Value)
	cases := map[string]struct {
		key    *SigningKey
		record ItemRecord
		want   error
	}{
		"no item id":             {f.key, with(f.record, func(r *ItemRecord) { r.ItemID = [ItemIDSize]byte{} }), ErrBadItemRecord},
		"version 0":              {f.key, with(f.record, func(r *ItemRecord) { r.Number = 0 }), ErrBadItemRecord},
		"a negative version":     {f.key, with(f.record, func(r *ItemRecord) { r.Number = -1 }), ErrBadItemRecord},
		"a time before 1970":     {f.key, with(f.record, func(r *ItemRecord) { r.CreatedAt = -1 }), ErrBadItemRecord},
		"a plain value":          {f.key, with(f.record, func(r *ItemRecord) { r.Value = []byte(fakeSecret) }), ErrUnsupportedFormat},
		"an empty value":         {f.key, with(f.record, func(r *ItemRecord) { r.Value = nil }), ErrNotSealed},
		"a plain name":           {f.key, with(f.record, func(r *ItemRecord) { r.Metadata = []byte("test-name-not-a-real-name") }), ErrUnsupportedFormat},
		"an empty name":          {f.key, with(f.record, func(r *ItemRecord) { r.Metadata = nil }), ErrNotSealed},
		"a bare age file":        {f.key, with(f.record, func(r *ItemRecord) { r.Value = bare }), ErrUnsupportedFormat},
		"a header and no file":   {f.key, with(f.record, func(r *ItemRecord) { r.Metadata = []byte{1, 1, 'x'} }), ErrNotSealed},
		"a signature as a value": {f.key, with(f.record, func(r *ItemRecord) { r.Value = f.sig }), ErrNotSealed},
		"no key":                 {nil, f.record, ErrNoKey},
		"a destroyed key":        {gone, f.record, ErrNoKey},
	}
	for name, c := range cases {
		sig, err := SignItemRecord(c.key, c.record)
		if sig != nil {
			t.Errorf("%s: a signature came back", name)
		}
		if err != c.want { //nolint:errorlint // the constant itself
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

// 1970 itself is a time, and the largest numbers still have their own bytes.
func TestTheEdgesOfARecordAreAllowed(t *testing.T) {
	f := newItemFixture(t)
	for name, r := range map[string]ItemRecord{
		"the first second of 1970": with(f.record, func(r *ItemRecord) { r.CreatedAt = 0 }),
		"version 1":                with(f.record, func(r *ItemRecord) { r.Number = 1 }),
		"the largest version":      with(f.record, func(r *ItemRecord) { r.Number = math.MaxInt }),
		"the largest time":         with(f.record, func(r *ItemRecord) { r.CreatedAt = math.MaxInt64 }),
	} {
		sig, err := SignItemRecord(f.key, r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := VerifyItemRecord(f.key.VerifyingKey(), r, sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := VerifyItemRecord(f.key.VerifyingKey(), f.record, sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: another record accepted its signature: %v", name, err)
		}
	}
}

func TestVerifyingARecordWithNoFieldsIsRefused(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()
	for name, r := range map[string]ItemRecord{
		"no item id": with(f.record, func(r *ItemRecord) { r.ItemID = [ItemIDSize]byte{} }),
		"version 0":  with(f.record, func(r *ItemRecord) { r.Number = 0 }),
		"time -1":    with(f.record, func(r *ItemRecord) { r.CreatedAt = -1 }),
	} {
		if err := VerifyItemRecord(pub, r, f.sig); err != ErrBadItemRecord { //nolint:errorlint // the constant itself
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// Every bit of the record's own bytes is covered: flipping any one bit of the
// value or the metadata, headers included, breaks the signature.
func TestEveryChangedBitOfTheSealedMessagesBreaksTheSignature(t *testing.T) {
	f := newItemFixture(t)
	pub := f.key.VerifyingKey()
	check := func(name string, blob []byte, set func(*ItemRecord, []byte)) {
		step := 1
		if len(blob) > 600 {
			step = 7 // every byte of the header and the first lines, then a sample
		}
		for i := range blob {
			if i >= 64 && i%step != 0 && i != len(blob)-1 {
				continue
			}
			for bit := range 8 {
				r := f.record
				set(&r, flipBit(blob, i, bit))
				if err := VerifyItemRecord(pub, r, f.sig); !errors.Is(err, ErrBadSignature) {
					t.Fatalf("%s: byte %d bit %d changed and the answer was %v", name, i, bit, err)
				}
			}
		}
	}
	check("value", f.record.Value, func(r *ItemRecord, b []byte) { r.Value = b })
	check("metadata", f.record.Metadata, func(r *ItemRecord, b []byte) { r.Metadata = b })
}

func TestVerifyItemRecordDoesNotChangeWhatItIsGiven(t *testing.T) {
	f := newItemFixture(t)
	value, metadata, sig := bytes.Clone(f.record.Value), bytes.Clone(f.record.Metadata), bytes.Clone(f.sig)
	_ = VerifyItemRecord(f.key.VerifyingKey(), f.record, f.sig)
	if !bytes.Equal(value, f.record.Value) || !bytes.Equal(metadata, f.record.Metadata) || !bytes.Equal(sig, f.sig) {
		t.Fatal("an argument was changed")
	}
}

func FuzzVerifyItemRecord(f *testing.F) {
	fx := newItemFixture(f)
	pub := fx.key.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	r := fx.record
	add := func(id []byte, number int, at int64, value, metadata, sig []byte) {
		f.Add(id, number, at, value, metadata, sig, false)
	}
	add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata, fx.sig)
	// The same record read as a removal, and a removal's own signature.
	f.Add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata, fx.sig, true)
	gone := with(r, func(r *ItemRecord) { r.Removed = true })
	goneSig, err := SignItemRecord(fx.key, gone)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata, goneSig, true)
	f.Add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata, goneSig, false)
	add(r.ItemID[:], r.Number+1, r.CreatedAt, r.Value, r.Metadata, fx.sig)
	add(r.ItemID[:], r.Number, r.CreatedAt, r.Metadata, r.Value, fx.sig)
	add(r.ItemID[:], r.Number, r.CreatedAt, r.Value, r.Metadata, fx.sig[:len(fx.sig)-1])
	add(r.ItemID[:], r.Number, r.CreatedAt, r.Value[:len(r.Value)-1], r.Metadata, fx.sig)
	add(r.ItemID[:], 0, r.CreatedAt, r.Value, r.Metadata, fx.sig)
	add(r.ItemID[:], r.Number, -1, r.Value, r.Metadata, fx.sig)
	add(make([]byte, ItemIDSize), r.Number, r.CreatedAt, r.Value, r.Metadata, fx.sig)
	add(nil, 0, 0, nil, nil, nil)

	f.Fuzz(func(t *testing.T, id []byte, number int, at int64, value, metadata, sig []byte, removed bool) {
		var rec ItemRecord
		copy(rec.ItemID[:], id)
		rec.Number, rec.CreatedAt, rec.Value, rec.Metadata, rec.Removed = number, at, value, metadata, removed
		err := VerifyItemRecord(pub, rec, sig)

		// The model: the fields are complete, and the signature is a good
		// ML-DSA-65 signature over the bytes the spec lays out.
		wantAccept := rec.ItemID != [ItemIDSize]byte{} && number >= 1 && at >= 0 &&
			len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelRecord(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/item"}) == nil
		if (err == nil) != wantAccept {
			t.Fatalf("VerifyItemRecord gave %v, but the model says accepted=%v", err, wantAccept)
		}
		if err != nil {
			requireOneOf(t, err, recordErrors)
		}
		// Only a record that was signed is accepted: the live one, or the removal
		// of it, and each only as what it was signed as.
		if err == nil && (!bytes.Equal(value, fx.record.Value) || !bytes.Equal(metadata, fx.record.Metadata) ||
			number != fx.record.Number || at != fx.record.CreatedAt || rec.ItemID != fx.record.ItemID) {
			t.Fatal("a record that was never signed was accepted")
		}
		if err == nil && !removed && !bytes.Equal(sig, fx.sig) {
			t.Fatal("a signature that is not the live record's was accepted as a live version")
		}
	})
}
