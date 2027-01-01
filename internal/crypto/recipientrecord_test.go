package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"testing"
)

// recipientErrors are all the errors the recipient record functions can return.
// They are constants, so none of them can hold any of the data.
var recipientErrors = []error{
	ErrBadRecipientRecord, ErrNoKey, ErrMalformedSignature, ErrUnsupportedFormat,
	ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

// recipientFixture is the owner's signing key, two different recipients (the
// second is "the attacker's") and a record that is signed correctly.
type recipientFixture struct {
	key    *SigningKey
	right  Recipient
	other  Recipient
	record RecipientRecord
	sig    []byte
}

func newRecipientFixture(tb testing.TB) recipientFixture {
	tb.Helper()
	key := newTestSigningKey(tb)
	tb.Cleanup(key.Destroy)
	mine, theirs := newTestIdentity(tb), newTestIdentity(tb)
	tb.Cleanup(mine.Destroy)
	tb.Cleanup(theirs.Destroy)
	f := recipientFixture{key: key, right: mine.Recipient(), other: theirs.Recipient()}
	f.record = RecipientRecord{
		Role:      RoleRecovery,
		KeyID:     [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Serial:    1,
		Recipient: f.right,
	}
	sig, err := SignRecipientRecord(key, f.record)
	if err != nil {
		tb.Fatalf("SignRecipientRecord: %v", err)
	}
	f.sig = sig
	return f
}

func withRecipientRecord(r RecipientRecord, change func(*RecipientRecord)) RecipientRecord {
	change(&r)
	return r
}

// modelRecipientRecord writes the signed bytes of a record the way the spec says,
// without using the code under test. The hash is the public fingerprint of the
// key, which is a separate route to the same number.
func modelRecipientRecord(r RecipientRecord) []byte {
	b := []byte{1, 5, byte(r.Role)}
	b = binary.BigEndian.AppendUint64(b, r.Serial)
	b = append(b, r.KeyID[:]...)
	fingerprint, err := hex.DecodeString(r.Recipient.Fingerprint())
	if err != nil {
		panic(err)
	}
	return append(b, fingerprint...)
}

func TestRecipientRecordSignsAndVerifies(t *testing.T) {
	f := newRecipientFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyRecipientRecord(f.key.VerifyingKey(), f.record, f.sig); err != nil {
		t.Fatal(err)
	}
	// Every signature is made with fresh randomness: the same record signs twice
	// with two different signatures, both good.
	again, err := SignRecipientRecord(f.key, f.record)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyRecipientRecord(f.key.VerifyingKey(), f.record, again); err != nil {
		t.Fatal(err)
	}
}

func TestRecipientRecordBytesAreTheSpecifiedLayout(t *testing.T) {
	f := newRecipientFixture(t)
	got, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelRecipientRecord(f.record); !bytes.Equal(got, want) {
		t.Fatalf("the record is not laid out as the spec says:\n got %x\nwant %x", got, want)
	}
	if len(got) != 91 || recipientRecordLen != 91 {
		t.Fatalf("a record is %d bytes (constant %d), want 91", len(got), recipientRecordLen)
	}
	// The signature is a signature of exactly those bytes, with the recipient context.
	if err := Verify(f.key.VerifyingKey(), PurposeRecipient, got, f.sig); err != nil {
		t.Fatalf("the signature is not over the specified bytes: %v", err)
	}
	// The hash in the record is the fingerprint everyone can reproduce with
	// standard tools, so the owner can see it on paper.
	sum := sha512.Sum512([]byte(f.right.String()))
	if !bytes.Equal(got[27:], sum[:]) || hex.EncodeToString(sum[:]) != f.right.Fingerprint() {
		t.Fatal("the hash in the record is not the SHA-512 hash of the key's text")
	}
}

// Whatever one field gives up, its neighbour must not take: two records that
// differ anywhere never have the same bytes.
func TestTwoDifferentRecipientRecordsNeverShareBytes(t *testing.T) {
	f := newRecipientFixture(t)
	base := f.record

	variants := map[string]RecipientRecord{
		"the original":              base,
		"the other role":            withRecipientRecord(base, func(r *RecipientRecord) { r.Role = RoleBreakGlass }),
		"id, first byte":            withRecipientRecord(base, func(r *RecipientRecord) { r.KeyID[0] ^= 1 }),
		"id, last byte":             withRecipientRecord(base, func(r *RecipientRecord) { r.KeyID[15] ^= 1 }),
		"serial up":                 withRecipientRecord(base, func(r *RecipientRecord) { r.Serial++ }),
		"serial 256 more":           withRecipientRecord(base, func(r *RecipientRecord) { r.Serial += 256 }),
		"serial high bit":           withRecipientRecord(base, func(r *RecipientRecord) { r.Serial |= 1 << 63 }),
		"the other key":             withRecipientRecord(base, func(r *RecipientRecord) { r.Recipient = f.other }),
		"the other key and role":    withRecipientRecord(base, func(r *RecipientRecord) { r.Recipient, r.Role = f.other, RoleBreakGlass }),
		"the other role and serial": withRecipientRecord(base, func(r *RecipientRecord) { r.Role, r.Serial = RoleBreakGlass, 2 }),
		"the id moved into a serial": withRecipientRecord(base, func(r *RecipientRecord) {
			r.Serial, r.KeyID = 0x0102030405060708, [16]byte{9, 10, 11, 12, 13, 14, 15, 16}
		}),
	}
	seen := map[string]string{}
	for name, r := range variants {
		b, err := r.encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(b) != recipientRecordLen {
			t.Fatalf("%s: %d bytes", name, len(b))
		}
		if other, dup := seen[string(b)]; dup {
			t.Fatalf("%q and %q have the same signed bytes", name, other)
		}
		seen[string(b)] = name
		// And a signature on one is no signature on any other.
		if name == "the original" {
			continue
		}
		if err := VerifyRecipientRecord(f.key.VerifyingKey(), r, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: the original's signature gave %v, want a bad signature", name, err)
		}
	}
}

// The attacker's case, in its plainest form: the vault is given another key for
// the same role and entry, with the owner's old signature, or with a signature of
// the attacker's own.
func TestOnlyTheOwnersSignatureOnTheSameRecordChecksOut(t *testing.T) {
	f := newRecipientFixture(t)
	owner := f.key.VerifyingKey()
	swapped := withRecipientRecord(f.record, func(r *RecipientRecord) { r.Recipient = f.other })

	if err := VerifyRecipientRecord(owner, swapped, f.sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a swapped key under the owner's signature: got %v", err)
	}
	attacker := newTestSigningKey(t)
	defer attacker.Destroy()
	forged, err := SignRecipientRecord(attacker, swapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRecipientRecord(owner, swapped, forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a record signed by another key: got %v", err)
	}
	// The same record, checked with the attacker's key, would pass: this is why the
	// owner's key must come from where it is trusted, and never from the vault.
	if err := VerifyRecipientRecord(attacker.VerifyingKey(), swapped, forged); err != nil {
		t.Fatalf("the control failed: %v", err)
	}
	if err := VerifyRecipientRecord(VerifyingKey{}, f.record, f.sig); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no owner key: got %v", err)
	}
}

func TestARecipientSignatureIsOnlyForRecipientRecords(t *testing.T) {
	f := newRecipientFixture(t)
	pub := f.key.VerifyingKey()
	msg, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range allPurposes {
		if purpose == PurposeRecipient {
			continue
		}
		wrong := mustSign(t, f.key, purpose, msg)
		if err := VerifyRecipientRecord(pub, f.record, wrong); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %s signature over the record bytes: got %v", purpose, err)
		}
		if err := Verify(pub, purpose, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("the recipient signature checked as a %s signature: got %v", purpose, err)
		}
	}
}

// Every kind of signed record starts with its own two bytes, so that bytes made
// for one can never be read as another, even if a purpose were ever shared.
func TestEveryKindOfRecordHasItsOwnKindByte(t *testing.T) {
	item, err := newItemFixture(t).record.encode()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := newGrantFixture(t).grant.encode()
	if err != nil {
		t.Fatal(err)
	}
	audit, err := testAuditEntry().encode()
	if err != nil {
		t.Fatal(err)
	}
	request, err := testRequestRecord().encode()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := newRecipientFixture(t).record.encode()
	if err != nil {
		t.Fatal(err)
	}
	removal, err := with(newItemFixture(t).record, func(r *ItemRecord) { r.Removed = true }).encode()
	if err != nil {
		t.Fatal(err)
	}
	pairingRequest := must(newPairingFixture(t).request.encode())
	agent := must(newAgentFixture(t).record.encode())
	seen := map[byte]string{}
	for i, rec := range []struct {
		name  string
		bytes []byte
	}{{"item", item}, {"grant", grant}, {"audit", audit}, {"request", request}, {"recipient", recipient}} {
		if rec.bytes[0] != 1 {
			t.Errorf("%s: format %d, want 1", rec.name, rec.bytes[0])
		}
		kind := rec.bytes[1]
		if other, dup := seen[kind]; dup {
			t.Errorf("%s and %s are both kind %d", rec.name, other, kind)
		}
		seen[kind] = rec.name
		if int(kind) != i+1 {
			t.Errorf("%s is kind %d, the spec says %d", rec.name, kind, i+1)
		}
	}
	// The owner's removal of an item is a kind of its own, the sixth, though it is
	// signed for the same purpose as a version.
	if removal[0] != 1 || removal[1] != 6 {
		t.Errorf("an item removal starts with %d, %d, the spec says 1, 6", removal[0], removal[1])
	}
	if other, dup := seen[removal[1]]; dup {
		t.Errorf("an item removal has the kind of the %s", other)
	}
	seen[removal[1]] = "item removal"
	// The agent's pairing request and the owner's record of an approved agent are
	// the seventh and the eighth, and share the purpose "pairing" between them.
	for kind, rec := range map[byte][]byte{7: pairingRequest, 8: agent} {
		if rec[0] != 1 || rec[1] != kind {
			t.Errorf("a record of kind %d starts with %d, %d", kind, rec[0], rec[1])
		}
		if other, dup := seen[kind]; dup {
			t.Errorf("the record of kind %d has the kind of the %s", kind, other)
		}
	}
}

func TestSigningARecipientRecordRefusesWhatItMust(t *testing.T) {
	f := newRecipientFixture(t)
	destroyed := newTestSigningKey(t)
	destroyed.Destroy()

	cases := map[string]struct {
		key  *SigningKey
		rec  RecipientRecord
		want error
	}{
		"no role":            {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = 0 }), ErrBadRecipientRecord},
		"a role that is not": {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = 3 }), ErrBadRecipientRecord},
		"role 255":           {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = 255 }), ErrBadRecipientRecord},
		"no entry":           {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.KeyID = [16]byte{} }), ErrBadRecipientRecord},
		"serial 0":           {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.Serial = 0 }), ErrBadRecipientRecord},
		"no key":             {f.key, withRecipientRecord(f.record, func(r *RecipientRecord) { r.Recipient = Recipient{} }), ErrBadRecipientRecord},
		"a nil signing key":  {nil, f.record, ErrNoKey},
		"a zero signing key": {new(SigningKey), f.record, ErrNoKey},
		"a destroyed key":    {destroyed, f.record, ErrNoKey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sig, err := SignRecipientRecord(c.key, c.rec)
			if err != c.want { //nolint:errorlint // the constant itself must come back
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if sig != nil {
				t.Fatal("a signature was returned although signing was refused")
			}
			requireOneOf(t, err, recipientErrors)
		})
	}
	// An empty record is refused by its fields, never signed as "nothing".
	if sig, err := SignRecipientRecord(f.key, RecipientRecord{}); err != ErrBadRecipientRecord || sig != nil { //nolint:errorlint // the constant itself must come back
		t.Fatalf("an empty record: got %v", err)
	}
}

func TestTheEdgesOfARecipientRecordAreAllowed(t *testing.T) {
	f := newRecipientFixture(t)
	for name, r := range map[string]RecipientRecord{
		"the lowest serial":  withRecipientRecord(f.record, func(r *RecipientRecord) { r.Serial = 1 }),
		"the highest serial": withRecipientRecord(f.record, func(r *RecipientRecord) { r.Serial = math.MaxUint64 }),
		"the other role":     withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = RoleBreakGlass }),
		"only the last byte": withRecipientRecord(f.record, func(r *RecipientRecord) { r.KeyID = [16]byte{15: 1} }),
	} {
		sig, err := SignRecipientRecord(f.key, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := VerifyRecipientRecord(f.key.VerifyingKey(), r, sig); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A record that is not complete is refused for that, before anybody looks at the
// signature, so a half-read row is never reported as a forged one.
func TestVerifyingAnIncompleteRecipientRecordIsRefusedAsIncomplete(t *testing.T) {
	f := newRecipientFixture(t)
	pub := f.key.VerifyingKey()
	for name, r := range map[string]RecipientRecord{
		"empty":    {},
		"no role":  withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = 0 }),
		"bad role": withRecipientRecord(f.record, func(r *RecipientRecord) { r.Role = 9 }),
		"no entry": withRecipientRecord(f.record, func(r *RecipientRecord) { r.KeyID = [16]byte{} }),
		"serial 0": withRecipientRecord(f.record, func(r *RecipientRecord) { r.Serial = 0 }),
		"no key":   withRecipientRecord(f.record, func(r *RecipientRecord) { r.Recipient = Recipient{} }),
	} {
		for _, sig := range [][]byte{f.sig, nil} {
			if err := VerifyRecipientRecord(pub, r, sig); err != ErrBadRecipientRecord { //nolint:errorlint // the constant itself must come back
				t.Errorf("%s: got %v, want an incomplete record", name, err)
			}
		}
	}
	// A complete record with no signature is a missing signature, not an
	// incomplete record.
	if err := VerifyRecipientRecord(pub, f.record, nil); !errors.Is(err, ErrMalformedSignature) {
		t.Errorf("no signature: got %v", err)
	}
}

func TestVerifyRecipientRecordDoesNotChangeWhatItIsGiven(t *testing.T) {
	f := newRecipientFixture(t)
	sig := bytes.Clone(f.sig)
	record := f.record
	_ = VerifyRecipientRecord(f.key.VerifyingKey(), f.record, f.sig)
	if !bytes.Equal(sig, f.sig) || record != f.record {
		t.Fatal("an argument was changed")
	}
}

func TestRecipientRoles(t *testing.T) {
	if RoleRecovery != 1 || RoleBreakGlass != 2 {
		t.Fatal("the numbers of the roles are signed: they must not change")
	}
	for role, name := range map[RecipientRole]string{RoleRecovery: "recovery", RoleBreakGlass: "break-glass", 0: "unknown role", 3: "unknown role", 255: "unknown role"} {
		if role.String() != name {
			t.Errorf("role %d is called %q, want %q", role, role.String(), name)
		}
		if role.Valid() != (name != "unknown role") {
			t.Errorf("role %d: Valid is %v", role, role.Valid())
		}
	}
}

func FuzzVerifyRecipientRecord(f *testing.F) {
	fx := newRecipientFixture(f)
	pub := fx.key.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	r := fx.record
	add := func(role uint8, id []byte, serial uint64, text string, sig []byte) {
		f.Add(role, id, serial, text, sig)
	}
	add(uint8(r.Role), r.KeyID[:], r.Serial, r.Recipient.String(), fx.sig)
	add(uint8(RoleBreakGlass), r.KeyID[:], r.Serial, r.Recipient.String(), fx.sig)
	add(uint8(r.Role), r.KeyID[:], r.Serial+1, r.Recipient.String(), fx.sig)
	add(uint8(r.Role), r.KeyID[:], r.Serial, fx.other.String(), fx.sig)
	add(uint8(r.Role), r.KeyID[:], r.Serial, r.Recipient.String(), fx.sig[:len(fx.sig)-1])
	add(0, r.KeyID[:], r.Serial, r.Recipient.String(), fx.sig)
	add(uint8(r.Role), make([]byte, 16), r.Serial, r.Recipient.String(), fx.sig)
	add(uint8(r.Role), r.KeyID[:], 0, r.Recipient.String(), fx.sig)
	add(uint8(r.Role), r.KeyID[:], r.Serial, "", fx.sig)
	add(uint8(r.Role), r.KeyID[:], r.Serial, "age1pq1"+r.Recipient.String()[7:], fx.sig)
	add(0, nil, 0, "", nil)

	f.Fuzz(func(t *testing.T, role uint8, id []byte, serial uint64, text string, sig []byte) {
		rec := RecipientRecord{Role: RecipientRole(role), Serial: serial}
		copy(rec.KeyID[:], id)
		if parsed, err := ParseRecipient(text); err == nil {
			rec.Recipient = parsed
		}
		err := VerifyRecipientRecord(pub, rec, sig)

		// The model: the fields are complete, and the signature is a good
		// ML-DSA-65 signature over the bytes the spec lays out.
		wantAccept := rec.Role.Valid() && rec.KeyID != [16]byte{} && serial >= 1 && !rec.Recipient.IsZero() &&
			len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelRecipientRecord(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/recipient"}) == nil
		if (err == nil) != wantAccept {
			t.Fatalf("VerifyRecipientRecord gave %v, but the model says accepted=%v", err, wantAccept)
		}
		if err != nil {
			requireOneOf(t, err, recipientErrors)
		}
		// Only the record that was signed is accepted.
		if err == nil && rec != fx.record {
			t.Fatal("a record that was never signed was accepted")
		}
	})
}
