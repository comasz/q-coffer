package store

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
)

// readyVault is a vault that was set up with real keys and the owner's records.
func readyVault(t *testing.T) (*Store, *glass) {
	t.Helper()
	s, _ := openTemp(t)
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(context.Background(), g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	return s, g
}

// trusted reads a role the way the owner's device does, with the owner's key
// that it holds itself.
func trusted(s *Store, g *glass, role crypto.RecipientRole) (TrustedRecipient, error) {
	return s.TrustedRecipient(context.Background(), g.su.OwnerSigning, role)
}

var bothRoles = []crypto.RecipientRole{crypto.RoleRecovery, crypto.RoleBreakGlass}

func (g *glass) idOf(role crypto.RecipientRole) ID {
	if role == crypto.RoleRecovery {
		return g.su.RecoveryID
	}
	return g.su.BreakGlassID
}

func (g *glass) recipientOf(role crypto.RecipientRole) crypto.Recipient {
	if role == crypto.RoleRecovery {
		return g.su.RecoveryRecipient
	}
	return g.su.BreakGlassRecipient
}

// anotherRecipient is a key that nobody vouched for: an attacker's.
func anotherRecipient(t *testing.T) crypto.Recipient {
	t.Helper()
	_, rc, _ := newTestKeys(t)
	return rc
}

func TestTheTwoKeysTheOwnerSignedComeBackChecked(t *testing.T) {
	s, g := readyVault(t)
	for _, role := range bothRoles {
		got, err := trusted(s, g, role)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		want := TrustedRecipient{Role: role, KeyID: g.idOf(role), Serial: FirstRecipientSerial, Recipient: g.recipientOf(role)}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", role, got, want)
		}
	}
	if FirstRecipientSerial != 1 {
		t.Error("a setup writes serial 1")
	}
}

func TestAVaultWithNoKeyForARoleHasNothingToTrust(t *testing.T) {
	s, _ := openTemp(t)
	g := newGlass(t, 1, 2, 3)
	for _, role := range bothRoles {
		if _, err := trusted(s, g, role); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s in an empty vault: got %v, want ErrNotFound", role, err)
		}
	}
}

func TestASetupWithoutTheOwnersSignaturesIsRefused(t *testing.T) {
	for name, change := range map[string]func(su *Setup){
		"no recovery signature":      func(su *Setup) { su.RecoverySignature = nil },
		"no break-glass signature":   func(su *Setup) { su.BreakGlassSignature = nil },
		"empty signatures":           func(su *Setup) { su.RecoverySignature, su.BreakGlassSignature = []byte{}, []byte{} },
		"neither signature at all":   func(su *Setup) { su.RecoverySignature, su.BreakGlassSignature = nil, nil },
		"only the recovery missing":  func(su *Setup) { su.RecoverySignature = []byte{} },
		"only the break-glass empty": func(su *Setup) { su.BreakGlassSignature = []byte{} },
	} {
		s, _ := openTemp(t)
		g := newGlass(t, 1, 2, 3)
		change(&g.su)
		if err := s.Initialize(context.Background(), g.su, shareLimits); !errors.Is(err, ErrUnsigned) {
			t.Errorf("%s: got %v, want ErrUnsigned", name, err)
		}
		requireEmpty(t, s, name)
	}
}

func TestASetupWhoseSignaturesDoNotMatchItsKeysIsRefused(t *testing.T) {
	mine := newGlass(t, 1, 2, 3)
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)
	sign := func(key *crypto.SigningKey, rec crypto.RecipientRecord) []byte {
		sig, err := crypto.SignRecipientRecord(key, rec)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	records := mine.su.recipientRecords()
	recovery, glassRecord := records[0].record, records[1].record

	cases := map[string]func(su *Setup){
		"signed by another key":         func(su *Setup) { su.RecoverySignature = sign(stranger, recovery) },
		"break glass signed by another": func(su *Setup) { su.BreakGlassSignature = sign(stranger, glassRecord) },
		"the two signatures swapped": func(su *Setup) {
			su.RecoverySignature, su.BreakGlassSignature = su.BreakGlassSignature, su.RecoverySignature
		},
		"the recovery signature twice": func(su *Setup) { su.BreakGlassSignature = su.RecoverySignature },
		"for another key": func(su *Setup) {
			su.RecoverySignature = sign(mine.signing, withRecipient(recovery, anotherRecipient(t)))
		},
		"for another entry":  func(su *Setup) { su.RecoverySignature = sign(mine.signing, withKeyID(recovery, testID(77))) },
		"for the other role": func(su *Setup) { su.RecoverySignature = sign(mine.signing, withRole(recovery, crypto.RoleBreakGlass)) },
		"for serial 2":       func(su *Setup) { su.RecoverySignature = sign(mine.signing, withSerial(recovery, 2)) },
		"for another message": func(su *Setup) {
			su.RecoverySignature = mustSignText(t, mine.signing, "test-message-not-a-real-record")
		},
		"cut short":                       func(su *Setup) { su.RecoverySignature = su.RecoverySignature[:len(su.RecoverySignature)-1] },
		"a bit changed":                   func(su *Setup) { su.BreakGlassSignature = flip(su.BreakGlassSignature, 500) },
		"a header bit changed":            func(su *Setup) { su.RecoverySignature = flip(su.RecoverySignature, 1) },
		"the owner key is not the signer": func(su *Setup) { su.OwnerSigning = stranger.VerifyingKey() },
	}
	for name, change := range cases {
		s, _ := openTemp(t)
		su := mine.su
		su.RecoverySignature = bytes.Clone(mine.su.RecoverySignature)
		su.BreakGlassSignature = bytes.Clone(mine.su.BreakGlassSignature)
		change(&su)
		if err := s.Initialize(context.Background(), su, shareLimits); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: got %v, want ErrBadSignature", name, err)
		}
		requireEmpty(t, s, name)
	}
}

func withRecipient(r crypto.RecipientRecord, rc crypto.Recipient) crypto.RecipientRecord {
	r.Recipient = rc
	return r
}

func withKeyID(r crypto.RecipientRecord, id ID) crypto.RecipientRecord {
	r.KeyID = id
	return r
}

func withRole(r crypto.RecipientRecord, role crypto.RecipientRole) crypto.RecipientRecord {
	r.Role = role
	return r
}

func withSerial(r crypto.RecipientRecord, serial uint64) crypto.RecipientRecord {
	r.Serial = serial
	return r
}

func flip(b []byte, at int) []byte {
	out := bytes.Clone(b)
	out[at] ^= 1
	return out
}

// mustSignText signs text for the recipient purpose: a good signature, for the
// wrong thing.
func mustSignText(t *testing.T, key *crypto.SigningKey, text string) []byte {
	t.Helper()
	sig, err := crypto.Sign(key, crypto.PurposeRecipient, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestARecipientIsOnlyTrustedWithTheOwnersOwnKey(t *testing.T) {
	s, g := readyVault(t)
	ctx := context.Background()
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)
	for _, role := range bothRoles {
		if _, err := s.TrustedRecipient(ctx, stranger.VerifyingKey(), role); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s with another owner key: got %v, want ErrBadSignature", role, err)
		}
		if _, err := s.TrustedRecipient(ctx, crypto.VerifyingKey{}, role); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s with no owner key: got %v, want ErrInvalid", role, err)
		}
	}
	for _, role := range []crypto.RecipientRole{0, 3, 255} {
		if _, err := trusted(s, g, role); !errors.Is(err, ErrInvalid) {
			t.Errorf("role %d: got %v, want ErrInvalid", role, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.TrustedRecipient(cancelled, g.su.OwnerSigning, crypto.RoleRecovery)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnsigned) || errors.Is(err, ErrBadSignature) {
		t.Errorf("a cancelled read gave %v, which says something about the key", err)
	}
}

// These tests play the file holder: they write the rows the way anyone with the
// file could, and ask whether a device would still take the key.

func TestAReplacedRecoveryKeyIsRefused(t *testing.T) {
	s, g := readyVault(t)
	attacker := anotherRecipient(t)
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte(attacker.String()), g.su.RecoveryID[:])

	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("the swapped recovery key: got %v, want ErrBadSignature", err)
	}
	// The other role is not touched.
	if got, err := trusted(s, g, crypto.RoleBreakGlass); err != nil || got.Recipient != g.su.BreakGlassRecipient {
		t.Fatalf("the break-glass key: %+v, %v", got, err)
	}
	// And the plain list gives the attacker's key without a word: this is why a
	// device must never seal to what it finds there.
	k, err := s.PublicKey(context.Background(), g.su.RecoveryID)
	if err != nil || k.Recipient != attacker {
		t.Fatalf("control: the list should show the swapped key: %+v, %v", k, err)
	}
}

func TestAReplacedBreakGlassKeyIsRefused(t *testing.T) {
	s, g := readyVault(t)
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte(anotherRecipient(t).String()), g.su.BreakGlassID[:])
	if _, err := trusted(s, g, crypto.RoleBreakGlass); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("the swapped break-glass key: got %v, want ErrBadSignature", err)
	}
	if _, err := trusted(s, g, crypto.RoleRecovery); err != nil {
		t.Fatalf("the recovery key: %v", err)
	}
}

// The two keys are both the owner's, but a key may only be used for its own
// role: moving the break-glass key into the recovery slot, and the recovery key
// into the break-glass slot, is refused for both.
func TestTheTwoRolesCannotTradeKeys(t *testing.T) {
	s, g := readyVault(t)
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte("x"), g.su.RecoveryID[:])
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte(g.su.RecoveryRecipient.String()), g.su.BreakGlassID[:])
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte(g.su.BreakGlassRecipient.String()), g.su.RecoveryID[:])
	for _, role := range bothRoles {
		if _, err := trusted(s, g, role); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s after the keys traded places: got %v, want ErrBadSignature", role, err)
		}
	}
}

func TestARoleWithNoRecordIsRefusedAsUnsigned(t *testing.T) {
	s, g := readyVault(t)
	damage(t, s, `DELETE FROM recipient_records`)
	for _, role := range bothRoles {
		if _, err := trusted(s, g, role); !errors.Is(err, ErrUnsigned) {
			t.Errorf("%s with no record: got %v, want ErrUnsigned", role, err)
		}
	}
	// One record gone is one role refused.
	s, g = readyVault(t)
	damage(t, s, `DELETE FROM recipient_records WHERE role = 1`)
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrUnsigned) {
		t.Errorf("recovery with its record removed: got %v", err)
	}
	if _, err := trusted(s, g, crypto.RoleBreakGlass); err != nil {
		t.Errorf("break glass kept its record: %v", err)
	}
}

// The file holder makes a complete set of their own: a key, an entry for it and a
// record that points at it, signed with a key of their own. It is a good record
// for a reader that trusts the key it carries, and nobody else.
func TestARecordTheFileHolderMadeForTheirOwnKeyIsRefused(t *testing.T) {
	s, g := readyVault(t)
	ctx := context.Background()
	attackerKey, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(attackerKey.Destroy)
	entry := PublicKey{ID: testID(90), Kind: KeyRecovery, Recipient: anotherRecipient(t), AddedAt: at}
	if err := s.AddPublicKey(ctx, entry); err != nil {
		t.Fatal(err)
	}
	forged, err := crypto.SignRecipientRecord(attackerKey, crypto.RecipientRecord{Role: crypto.RoleRecovery, KeyID: entry.ID, Serial: 2, Recipient: entry.Recipient})
	if err != nil {
		t.Fatal(err)
	}
	damage(t, s, `INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (1, 2, ?, ?)`, entry.ID[:], forged)

	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a record signed by the file holder: got %v, want ErrBadSignature", err)
	}
	// Control: a reader that took the key from the vault would be fooled, which
	// is the reason the owner's key must come from the owner's own folder.
	if got, err := s.TrustedRecipient(ctx, attackerKey.VerifyingKey(), crypto.RoleRecovery); err != nil || got.Recipient != entry.Recipient {
		t.Fatalf("control: with the attacker's key as the owner's the forged record checks out: %+v, %v", got, err)
	}
}

// Replacing the owner's key in the vault's own list does nothing: the list is not
// where the owner's key comes from.
func TestTheOwnersKeyInTheVaultIsNotWhatChecksARecord(t *testing.T) {
	s, g := readyVault(t)
	attackerKey, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(attackerKey.Destroy)
	attacker := anotherRecipient(t)
	damage(t, s, `UPDATE public_keys SET verifying_key = ? WHERE id = ?`, attackerKey.VerifyingKey().Bytes(), g.su.OwnerID[:])
	damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte(attacker.String()), g.su.RecoveryID[:])
	forged, err := crypto.SignRecipientRecord(attackerKey, crypto.RecipientRecord{Role: crypto.RoleRecovery, KeyID: g.su.RecoveryID, Serial: 1, Recipient: attacker})
	if err != nil {
		t.Fatal(err)
	}
	damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 1`, forged)
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a vault that vouches for its own key: got %v, want ErrBadSignature", err)
	}
}

// Rows in the list that no record names are never used, however many there are.
func TestKeysNoRecordNamesAreNeverUsed(t *testing.T) {
	s, g := readyVault(t)
	ctx := context.Background()
	for i, kind := range []KeyKind{KeyRecovery, KeyRecovery, KeyBreakGlass} {
		if err := s.AddPublicKey(ctx, PublicKey{ID: testID(byte(100 + i)), Kind: kind, Recipient: anotherRecipient(t), AddedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range bothRoles {
		got, err := trusted(s, g, role)
		if err != nil || got.Recipient != g.recipientOf(role) || got.KeyID != g.idOf(role) {
			t.Errorf("%s: %+v, %v", role, got, err)
		}
	}
	if keys, err := s.PublicKeys(ctx, KeyRecovery); err != nil || len(keys) != 3 {
		t.Fatalf("control: the list should hold 3 recovery keys: %d, %v", len(keys), err)
	}
}

func TestTheNewestRecordIsTheOnlyOneThatCounts(t *testing.T) {
	s, g := readyVault(t)
	ctx := context.Background()
	// A record of a higher serial that does not check is an error, and the older
	// record under it is never shown in its place.
	damage(t, s, `INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (1, 2, ?, ?)`, g.su.RecoveryID[:], g.su.RecoverySignature)
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a newer record that does not check: got %v, want ErrBadSignature", err)
	}
	damage(t, s, `DELETE FROM recipient_records WHERE role = 1 AND serial = 2`)

	// A real replacement: the owner makes a new key, an entry for it and a record
	// of serial 2. It is the one that is returned, with its serial.
	next := PublicKey{ID: testID(120), Kind: KeyRecovery, Recipient: anotherRecipient(t), AddedAt: at}
	if err := s.AddPublicKey(ctx, next); err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignRecipientRecord(g.signing, crypto.RecipientRecord{Role: crypto.RoleRecovery, KeyID: next.ID, Serial: 2, Recipient: next.Recipient})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (1, 2, ?, ?)`, next.ID[:], sig); err != nil {
		t.Fatal(err)
	}
	got, err := trusted(s, g, crypto.RoleRecovery)
	if err != nil || got.Serial != 2 || got.KeyID != next.ID || got.Recipient != next.Recipient {
		t.Fatalf("after the owner replaced the key: %+v, %v", got, err)
	}
	// A known limit, pinned here as it is for items and grants: whoever deletes the
	// newest record shows the one before it, which has its own good signature.
	// Only a reader that remembers the highest serial it has seen would notice.
	damage(t, s, `DELETE FROM recipient_records WHERE role = 1 AND serial = 2`)
	got, err = trusted(s, g, crypto.RoleRecovery)
	if err != nil || got.Serial != 1 || got.Recipient != g.su.RecoveryRecipient {
		t.Fatalf("with the newest record deleted: %+v, %v", got, err)
	}
}

func TestAChangedRecordIsRefused(t *testing.T) {
	s, g := readyVault(t)
	damage(t, s, `UPDATE recipient_records SET serial = 5 WHERE role = 1`)
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another serial: got %v", err)
	}

	s, g = readyVault(t)
	damage(t, s, `UPDATE recipient_records SET signature = x'010101' WHERE role = 1`)
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a signature cut to 3 bytes: got %v", err)
	}

	s, g = readyVault(t)
	damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 1`, make([]byte, len(g.su.RecoverySignature)))
	if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a signature of zeros: got %v", err)
	}

	// The break-glass signature in the recovery row, and the other way round.
	s, g = readyVault(t)
	damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 1`, g.su.BreakGlassSignature)
	damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 2`, g.su.RecoverySignature)
	for _, role := range bothRoles {
		if _, err := trusted(s, g, role); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s with the other role's signature: got %v", role, err)
		}
	}

	// Every bit position of the signature, sampled from the first byte to the last.
	for _, at := range []int{0, 1, 2, 3, 100, 1000, 2000, 3000, 3309, 3310} {
		s, g = readyVault(t)
		damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 1`, flip(g.su.RecoverySignature, at))
		if _, err := trusted(s, g, crypto.RoleRecovery); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a changed byte %d of the signature: got %v", at, err)
		}
	}
}

// A row that is not what the store writes is damage, which is not the same as a
// key that was swapped: it is reported as that, and never used.
func TestDamagedRecipientRowsAreReportedAsDamaged(t *testing.T) {
	someSignature := bytes.Repeat([]byte{7}, 20)
	cases := map[string]struct {
		role    crypto.RecipientRole
		damage  func(t *testing.T, s *Store, g *glass)
		wantErr error
	}{
		"the key entry is gone": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `DELETE FROM public_keys WHERE id = ?`, g.su.RecoveryID[:])
		}, ErrCorrupt},
		"the entry is a key of another kind": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET kind = ? WHERE id = ?`, int(KeyBreakGlass), g.su.RecoveryID[:])
		}, ErrCorrupt},
		"the entry is an agent's": {crypto.RoleBreakGlass, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET kind = ? WHERE id = ?`, int(KeyAgent), g.su.BreakGlassID[:])
		}, ErrCorrupt},
		"the entry has no recipient": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET recipient = NULL WHERE id = ?`, g.su.RecoveryID[:])
		}, ErrCorrupt},
		"the recipient is not a key": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET recipient = ? WHERE id = ?`, []byte("test-value-not-a-real-key"), g.su.RecoveryID[:])
		}, ErrCorrupt},
		"the recipient is empty": {crypto.RoleBreakGlass, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET recipient = x'' WHERE id = ?`, g.su.BreakGlassID[:])
		}, ErrCorrupt},
		"the record names the other role's entry": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 1`, g.su.BreakGlassID[:])
		}, ErrCorrupt},
		"the record names the owner's entry": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 1`, g.su.OwnerID[:])
		}, ErrCorrupt},
		"the record names an entry that is not there": {crypto.RoleBreakGlass, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 2`, testID(200).bytes())
		}, ErrCorrupt},
		"the record's entry id is short": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 1`, g.su.RecoveryID[:15])
		}, ErrCorrupt},
		"the entry and the record both have a short id": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			// The two ids still match each other, so the entry is found, and only the
			// size of the id can say it is not what the store wrote.
			damage(t, s, `UPDATE public_keys SET id = ? WHERE id = ?`, g.su.RecoveryID[:15], g.su.RecoveryID[:])
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 1`, g.su.RecoveryID[:15])
		}, ErrCorrupt},
		"the serial is zero": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET serial = 0 WHERE role = 1`)
		}, ErrCorrupt},
		"the serial is negative": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET serial = -4 WHERE role = 1`)
		}, ErrCorrupt},
		"the entry's id is all zeros": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE public_keys SET id = ? WHERE id = ?`, make([]byte, IDSize), g.su.RecoveryID[:])
			damage(t, s, `UPDATE recipient_records SET key_id = ? WHERE role = 1`, make([]byte, IDSize))
		}, ErrCorrupt},
		"the signature is another size, but a signature": {crypto.RoleRecovery, func(t *testing.T, s *Store, g *glass) {
			damage(t, s, `UPDATE recipient_records SET signature = ? WHERE role = 1`, someSignature)
		}, ErrBadSignature},
	}
	for name, c := range cases {
		s, g := readyVault(t)
		c.damage(t, s, g)
		got, err := trusted(s, g, c.role)
		if !errors.Is(err, c.wantErr) {
			t.Errorf("%s: got %v, want %v", name, err, c.wantErr)
		}
		if got != (TrustedRecipient{}) {
			t.Errorf("%s: a key was returned with the error: %+v", name, got)
		}
	}
}

// bytes returns the id as a slice, for a statement that takes one.
func (id ID) bytes() []byte { return id[:] }

func TestTheRecordTableRefusesWhatNoRecordCouldBe(t *testing.T) {
	s, g := readyVault(t)
	good := g.su.RecoverySignature
	extra := PublicKey{ID: testID(150), Kind: KeyRecovery, Recipient: anotherRecipient(t), AddedAt: at}
	if err := s.AddPublicKey(context.Background(), extra); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]any{
		"role zero":          {0, 2, extra.ID[:], good},
		"serial zero":        {1, 0, extra.ID[:], good},
		"negative serial":    {1, -1, extra.ID[:], good},
		"a short entry id":   {1, 2, extra.ID[:15], good},
		"an empty signature": {1, 2, extra.ID[:], []byte{}},
		"a 2 byte signature": {1, 2, extra.ID[:], []byte{1, 1}},
		"no such entry":      {1, 2, testID(151).bytes(), good},
		"serial 1 twice":     {1, 1, extra.ID[:], good},
		"text for an id":     {1, 2, "0123456789abcdef", good},
		"text as signature":  {1, 2, extra.ID[:], "a signature"},
		"text as role":       {"recovery", 2, extra.ID[:], good},
	} {
		if _, err := s.db.Exec(`INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (?, ?, ?, ?)`, args...); err == nil {
			t.Errorf("%s: the row was accepted", name)
		}
	}
	if n := tableCount(t, s, "recipient_records"); n != 2 {
		t.Fatalf("%d rows, want the 2 that setup wrote", n)
	}
	if _, err := s.db.Exec(`INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (1, 2, ?, ?)`, extra.ID[:], good); err != nil {
		t.Fatalf("a whole row was refused: %v", err)
	}
	// A key entry that a record names cannot be removed from under it.
	if _, err := s.db.Exec(`DELETE FROM public_keys WHERE id = ?`, extra.ID[:]); err == nil {
		t.Error("an entry that a record names was deleted")
	}
}

// The signed record is not kept anywhere: it is built from the row and the key
// again on every read. The table holds the fields and the signature, and nothing
// else that a reader would take on trust.
func TestARecordRowIsOnlyItsFieldsAndTheSignature(t *testing.T) {
	s, _ := readyVault(t)
	rows, err := s.db.Query(`SELECT * FROM recipient_records`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // read only
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(cols); got != 4 {
		t.Fatalf("the record table has %d columns (%v): role, serial, key_id and signature, nothing else", got, cols)
	}
	for rows.Next() {
		var role, serial int
		var keyID, sig []byte
		if err := rows.Scan(&role, &serial, &keyID, &sig); err != nil {
			t.Fatal(err)
		}
		if serial != 1 || len(keyID) != IDSize || len(sig) != 3311 {
			t.Errorf("row of role %d: serial %d, entry %d bytes, signature %d bytes", role, serial, len(keyID), len(sig))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// A role whose key is not in the vault at all is not the same as a key that was
// never signed for.
func TestARoleWithNoKeyAtAllIsNotFound(t *testing.T) {
	s, g := readyVault(t)
	damage(t, s, `DELETE FROM recipient_records WHERE role = 2`)
	damage(t, s, `DELETE FROM public_keys WHERE id = ?`, g.su.BreakGlassID[:])
	damage(t, s, `DELETE FROM breakglass_shares`)
	if _, err := trusted(s, g, crypto.RoleBreakGlass); !errors.Is(err, ErrNotFound) {
		t.Errorf("break glass with no key: got %v, want ErrNotFound", err)
	}
	if _, err := trusted(s, g, crypto.RoleRecovery); err != nil {
		t.Errorf("the recovery key is still there: %v", err)
	}
}
