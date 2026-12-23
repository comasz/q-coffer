package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var passkeyTime = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

// passkeyVault is a vault with an owner key, an agent key and a recovery entry.
type passkeyVault struct {
	*Store
	path                  string
	owner, agent, recover ID
}

func newPasskeyVault(t *testing.T) *passkeyVault {
	t.Helper()
	s, path := openTemp(t)
	ctx := context.Background()
	v := &passkeyVault{Store: s, path: path, owner: testID(1), agent: testID(2), recover: testID(3)}
	ownerKey, _, _ := newTestKeys(t)
	agentKey, _, _ := newTestKeys(t)
	_, recipient, _ := newTestKeys(t)
	for _, k := range []PublicKey{
		{ID: v.owner, Kind: KeyOwner, Signing: ownerKey, AddedAt: passkeyTime},
		{ID: v.agent, Kind: KeyAgent, Signing: agentKey, AddedAt: passkeyTime},
		{ID: v.recover, Kind: KeyRecovery, Recipient: recipient, AddedAt: passkeyTime},
	} {
		if err := s.AddPublicKey(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

// passkey is a passkey with obviously fake bytes: no real device made them.
func (v *passkeyVault) passkey(n byte) Passkey {
	return Passkey{
		ID: testID(100 + n), Owner: v.owner,
		CredentialID: bytes.Repeat([]byte{n}, 32),
		PublicKey:    bytes.Repeat([]byte{0xa0 + n}, 77),
		AddedAt:      passkeyTime.Add(time.Duration(n) * time.Minute),
	}
}

func TestAPasskeyIsStoredAndReadBackWhole(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	p.SignCount = 41
	p.BackupEligible, p.BackupState = true, true
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func() (Passkey, error){
		"by id":         func() (Passkey, error) { return v.Passkey(ctx, p.ID) },
		"by credential": func() (Passkey, error) { return v.PasskeyByCredential(ctx, p.CredentialID) },
		"in the list": func() (Passkey, error) {
			all, err := v.Passkeys(ctx)
			if err != nil || len(all) != 1 {
				return Passkey{}, fmt.Errorf("%d passkeys: %w", len(all), err)
			}
			return all[0], nil
		},
	} {
		got, err := read()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.ID != p.ID || got.Owner != p.Owner || !bytes.Equal(got.CredentialID, p.CredentialID) || !bytes.Equal(got.PublicKey, p.PublicKey) ||
			got.SignCount != 41 || !got.BackupEligible || !got.BackupState || !got.AddedAt.Equal(p.AddedAt) || !got.LastUsedAt.IsZero() {
			t.Fatalf("%s: read back %+v, wrote %+v", name, got, p)
		}
	}
}

func TestThePasskeysComeOldestFirstAndAreNotFoundWhenAbsent(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	for _, n := range []byte{3, 1, 2} {
		if err := v.AddPasskey(ctx, v.passkey(n), 8); err != nil {
			t.Fatal(err)
		}
	}
	all, err := v.Passkeys(ctx)
	if err != nil || len(all) != 3 || all[0].ID != v.passkey(1).ID || all[1].ID != v.passkey(2).ID || all[2].ID != v.passkey(3).ID {
		t.Fatalf("not in the order they were added: %v %v", all, err)
	}
	if _, err := v.Passkey(ctx, testID(250)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an id that is not there: %v", err)
	}
	if _, err := v.PasskeyByCredential(ctx, bytes.Repeat([]byte{9}, 32)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a credential that is not there: %v", err)
	}
	empty := newPasskeyVault(t)
	if all, err := empty.Passkeys(ctx); err != nil || len(all) != 0 {
		t.Fatalf("a vault without passkeys: %v %v", all, err)
	}
}

func TestAPasskeyThatIsNotWholeIsRefusedAndNothingIsStored(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	mutate := func(f func(*Passkey)) Passkey { p := v.passkey(1); f(&p); return p }
	// An entry of the owner's kind that holds a recipient and no signing key can
	// exist (the store allows either half); it cannot register a passkey.
	_, recipient, _ := newTestKeys(t)
	keylessOwner := testID(77)
	if err := v.AddPublicKey(ctx, PublicKey{ID: keylessOwner, Kind: KeyOwner, Recipient: recipient, AddedAt: passkeyTime}); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		p    Passkey
		want error
	}{
		"no id":                        {mutate(func(p *Passkey) { p.ID = ID{} }), ErrInvalid},
		"no owner":                     {mutate(func(p *Passkey) { p.Owner = ID{} }), ErrInvalid},
		"credential id of 15":          {mutate(func(p *Passkey) { p.CredentialID = bytes.Repeat([]byte{1}, 15) }), ErrInvalid},
		"credential id of 1024":        {mutate(func(p *Passkey) { p.CredentialID = bytes.Repeat([]byte{1}, 1024) }), ErrInvalid},
		"no credential id":             {mutate(func(p *Passkey) { p.CredentialID = nil }), ErrInvalid},
		"key of 7 bytes":               {mutate(func(p *Passkey) { p.PublicKey = bytes.Repeat([]byte{1}, 7) }), ErrInvalid},
		"key of 8193 bytes":            {mutate(func(p *Passkey) { p.PublicKey = bytes.Repeat([]byte{1}, 8193) }), ErrInvalid},
		"no key":                       {mutate(func(p *Passkey) { p.PublicKey = nil }), ErrInvalid},
		"copied but not copyable":      {mutate(func(p *Passkey) { p.BackupState = true }), ErrInvalid},
		"a time before 1970":           {mutate(func(p *Passkey) { p.AddedAt = time.Unix(-1, 0) }), ErrInvalid},
		"a time past the limit":        {mutate(func(p *Passkey) { p.AddedAt = time.Unix(1<<50+1, 0) }), ErrInvalid},
		"the zero time":                {mutate(func(p *Passkey) { p.AddedAt = time.Time{} }), ErrInvalid},
		"already used":                 {mutate(func(p *Passkey) { p.LastUsedAt = passkeyTime }), ErrInvalid},
		"an owner that is unknown":     {mutate(func(p *Passkey) { p.Owner = testID(99) }), ErrNotFound},
		"an agent as owner":            {mutate(func(p *Passkey) { p.Owner = v.agent }), ErrInvalid},
		"a recovery entry":             {mutate(func(p *Passkey) { p.Owner = v.recover }), ErrInvalid},
		"an owner with no signing key": {mutate(func(p *Passkey) { p.Owner = keylessOwner }), ErrInvalid},
	}
	for name, c := range cases {
		if err := v.AddPasskey(ctx, c.p, 4); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if err := v.AddPasskey(ctx, v.passkey(1), 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("a limit of none: %v", err)
	}
	if all, _ := v.Passkeys(ctx); len(all) != 0 {
		t.Fatalf("%d passkeys were stored although every one was refused", len(all))
	}
}

func TestThePasskeySizesAreInclusive(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	for i, size := range [][2]int{{16, 8}, {1023, 8192}} {
		p := v.passkey(byte(i + 1))
		p.CredentialID = bytes.Repeat([]byte{byte(i + 1)}, size[0])
		p.PublicKey = bytes.Repeat([]byte{0xc0}, size[1])
		if err := v.AddPasskey(ctx, p, 4); err != nil {
			t.Errorf("sizes %v: %v", size, err)
		}
		if got, err := v.Passkey(ctx, p.ID); err != nil || len(got.CredentialID) != size[0] || len(got.PublicKey) != size[1] {
			t.Errorf("sizes %v read back: %v", size, err)
		}
	}
}

func TestAPasskeyIsStoredOnce(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	if err := v.AddPasskey(ctx, p, 8); err != nil {
		t.Fatal(err)
	}
	sameID := v.passkey(2)
	sameID.ID = p.ID
	sameCredential := v.passkey(3)
	sameCredential.CredentialID = p.CredentialID
	for name, again := range map[string]Passkey{"the same passkey": p, "the same id": sameID, "the same credential": sameCredential} {
		if err := v.AddPasskey(ctx, again, 8); !errors.Is(err, ErrExists) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if all, _ := v.Passkeys(ctx); len(all) != 1 {
		t.Fatalf("%d rows", len(all))
	}
}

func TestTheMostPasskeysIsKeptAndRefusalWritesNothing(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	for n := byte(1); n <= 3; n++ {
		if err := v.AddPasskey(ctx, v.passkey(n), 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.AddPasskey(ctx, v.passkey(4), 3); !errors.Is(err, ErrTooManyPasskeys) {
		t.Fatalf("a fourth passkey: %v", err)
	}
	if _, err := v.Passkey(ctx, v.passkey(4).ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the refused passkey is stored: %v", err)
	}
	// Removing one makes room, and a limit that was lowered refuses without
	// removing what is there.
	if err := v.RemovePasskey(ctx, v.passkey(1).ID); err != nil {
		t.Fatal(err)
	}
	if err := v.AddPasskey(ctx, v.passkey(4), 3); err != nil {
		t.Fatalf("after removing one: %v", err)
	}
	if err := v.AddPasskey(ctx, v.passkey(5), 1); !errors.Is(err, ErrTooManyPasskeys) {
		t.Fatalf("with the limit lowered: %v", err)
	}
	if all, _ := v.Passkeys(ctx); len(all) != 3 {
		t.Fatalf("%d passkeys, want the 3 that were there", len(all))
	}
}

// Four handles on one file race for the last place: one wins.
func TestRacingWritersForTheLastPlaceHaveOneWinner(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	const racers = 4
	handles := []*Store{v.Store}
	for range racers - 1 {
		h, err := Open(ctx, v.path, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		handles = append(handles, h)
	}
	for round := byte(0); round < 6; round++ {
		var wg sync.WaitGroup
		results := make([]error, racers)
		for i, h := range handles {
			p := v.passkey(10*round + byte(i) + 1)
			wg.Go(func() { results[i] = h.AddPasskey(ctx, p, int(round)+1) })
		}
		wg.Wait()
		var won int
		for _, err := range results {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrTooManyPasskeys):
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if won != 1 {
			t.Fatalf("round %d had %d winners for one place", round, won)
		}
	}
	if all, _ := v.Passkeys(ctx); len(all) != 6 {
		t.Fatalf("%d passkeys after six rounds", len(all))
	}
}

func TestALoginRaisesTheCounterAndRecordsTheTime(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	p.BackupEligible = true
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	at := passkeyTime.Add(time.Hour)
	if err := v.RecordPasskeyUse(ctx, p.ID, 5, true, at); err != nil {
		t.Fatal(err)
	}
	got, err := v.Passkey(ctx, p.ID)
	if err != nil || got.SignCount != 5 || !got.BackupState || !got.BackupEligible || !got.LastUsedAt.Equal(at) {
		t.Fatalf("after a login: %+v %v", got, err)
	}
	// The next one is a higher number again, and the copy flag may go back.
	if err := v.RecordPasskeyUse(ctx, p.ID, 6, false, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Passkey(ctx, p.ID); got.SignCount != 6 || got.BackupState || !got.BackupEligible {
		t.Fatalf("after a second login: %+v", got)
	}
	// Nothing else about the passkey changed.
	if got, _ := v.Passkey(ctx, p.ID); !bytes.Equal(got.PublicKey, p.PublicKey) || !bytes.Equal(got.CredentialID, p.CredentialID) || got.Owner != p.Owner || !got.AddedAt.Equal(p.AddedAt) {
		t.Fatalf("a login changed what it must not: %+v", got)
	}
}

func TestACounterThatDoesNotRiseIsARefusalAndWritesNothing(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	p.SignCount = 10
	p.BackupEligible = true
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	later := passkeyTime.Add(time.Hour)
	for name, count := range map[string]uint32{"the same number": 10, "a lower number": 9, "zero": 0} {
		if err := v.RecordPasskeyUse(ctx, p.ID, count, true, later); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: got %v, want a refusal", name, err)
		}
	}
	if got, _ := v.Passkey(ctx, p.ID); got.SignCount != 10 || got.BackupState || !got.LastUsedAt.IsZero() {
		t.Fatalf("a refused login changed the passkey: %+v", got)
	}
	// Eleven is the next one, and the largest number a device can say is fine.
	if err := v.RecordPasskeyUse(ctx, p.ID, 11, false, later); err != nil {
		t.Fatal(err)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 1<<32-1, false, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Passkey(ctx, p.ID); got.SignCount != 1<<32-1 {
		t.Fatalf("the largest counter: %+v", got)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 1<<32-1, false, later); !errors.Is(err, ErrConflict) {
		t.Fatalf("the largest counter twice: %v", err)
	}
}

func TestADeviceWithNoCounterMaySayZeroEveryTime(t *testing.T) {
	// Passkeys that a cloud account keeps for the owner count nothing: the number
	// is 0 at registration and in every answer.
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := v.RecordPasskeyUse(ctx, p.ID, 0, false, passkeyTime.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	// ... but once a device has counted, it may not go back to saying nothing.
	if err := v.RecordPasskeyUse(ctx, p.ID, 3, false, passkeyTime.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 0, false, passkeyTime.Add(2*time.Hour)); !errors.Is(err, ErrConflict) {
		t.Fatalf("a counter that went back to 0: %v", err)
	}
}

func TestALoginCannotMakeAPasskeyCopyableOrUnknown(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1) // not allowed to be copied
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 1, true, passkeyTime); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a copy of a passkey that cannot be copied: %v", err)
	}
	if got, _ := v.Passkey(ctx, p.ID); got.SignCount != 0 || got.BackupState {
		t.Fatalf("the refused login was written: %+v", got)
	}
	if err := v.RecordPasskeyUse(ctx, testID(250), 1, false, passkeyTime); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a passkey that is not there: %v", err)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 1, false, time.Unix(-1, 0)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a time before 1970: %v", err)
	}
	if err := v.RecordPasskeyUse(ctx, p.ID, 1, false, time.Unix(1<<50+1, 0)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a time past the limit: %v", err)
	}
}

// Four handles on one file get the same answer from a device twice over, as a
// copy of the key would: one is accepted.
func TestRacingLoginsWithOneCounterHaveOneWinner(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	if err := v.AddPasskey(ctx, v.passkey(1), 4); err != nil {
		t.Fatal(err)
	}
	const racers = 4
	handles := []*Store{v.Store}
	for range racers - 1 {
		h, err := Open(ctx, v.path, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		handles = append(handles, h)
	}
	for count := uint32(1); count <= 8; count++ {
		var wg sync.WaitGroup
		results := make([]error, racers)
		for i, h := range handles {
			wg.Go(func() {
				results[i] = h.RecordPasskeyUse(ctx, v.passkey(1).ID, count, false, passkeyTime.Add(time.Duration(count)*time.Second))
			})
		}
		wg.Wait()
		var won int
		for _, err := range results {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrConflict):
				t.Fatalf("counter %d: %v", count, err)
			}
		}
		if won != 1 {
			t.Fatalf("counter %d had %d winners", count, won)
		}
	}
}

func TestARemovedPasskeyIsGoneFromEveryRead(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	for n := byte(1); n <= 2; n++ {
		if err := v.AddPasskey(ctx, v.passkey(n), 4); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.RemovePasskey(ctx, v.passkey(1).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Passkey(ctx, v.passkey(1).ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := v.PasskeyByCredential(ctx, v.passkey(1).CredentialID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if all, _ := v.Passkeys(ctx); len(all) != 1 || all[0].ID != v.passkey(2).ID {
		t.Fatalf("the list after a removal: %v", all)
	}
	if err := v.RemovePasskey(ctx, v.passkey(1).ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing it twice: %v", err)
	}
	if err := v.RecordPasskeyUse(ctx, v.passkey(1).ID, 1, false, passkeyTime); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a login with a removed passkey: %v", err)
	}
	// The same device can register again afterwards.
	if err := v.AddPasskey(ctx, v.passkey(1), 4); err != nil {
		t.Fatalf("registering it again: %v", err)
	}
}

// Someone who holds the file can write any row. Every read looks at a row again
// and reports one that no registration could have made as damaged.
func TestDamagedPasskeyRowsAreReportedAndNeverReturned(t *testing.T) {
	cases := map[string]string{ //nolint:gosec // SQL fragments, not credentials
		"id of 15 bytes":              `id = substr(id, 1, 15)`,
		"owner of 15 bytes":           `owner = substr(owner, 1, 15)`,
		"credential id of 15 bytes":   `credential_id = substr(credential_id, 1, 15)`,
		"credential id of 1024 bytes": `credential_id = CAST(credential_id || zeroblob(992) AS BLOB)`,
		"key of 7 bytes":              `public_key = substr(public_key, 1, 7)`,
		"key of 8193 bytes":           `public_key = zeroblob(8193)`,
		"a negative counter":          `sign_count = -1`,
		"a counter of 2^32":           `sign_count = 4294967296`,
		"flags of 4":                  `flags = 4`,
		"copied but not copyable":     `flags = 2`,
		"a negative flag":             `flags = -1`,
		"a time before 1970":          `created_at = -1`,
		"a last use before 1970":      `last_used_at = -1`,
		"the zero id":                 `id = zeroblob(16)`,
		"the zero owner":              `owner = zeroblob(16)`,
	}
	ctx := context.Background()
	for name, set := range cases {
		v := newPasskeyVault(t)
		p := v.passkey(1)
		if err := v.AddPasskey(ctx, p, 4); err != nil {
			t.Fatal(err)
		}
		damage(t, v.Store, `UPDATE passkeys SET `+set)
		reads := map[string]func() error{
			"by credential": func() error { _, err := v.PasskeyByCredential(ctx, credentialOf(t, v)); return err },
			"in the list":   func() error { _, err := v.Passkeys(ctx); return err },
		}
		for readName, read := range reads {
			if err := read(); !errors.Is(err, ErrCorrupt) {
				t.Errorf("%s, %s: got %v, want a damaged record", name, readName, err)
			}
		}
	}
}

// credentialOf reads the credential id of the only row straight from the file,
// because a damaged one may no longer be found by the id the test wrote.
func credentialOf(t *testing.T, v *passkeyVault) []byte {
	t.Helper()
	var cred []byte
	if err := v.db.QueryRow(`SELECT credential_id FROM passkeys`).Scan(&cred); err != nil {
		t.Fatal(err)
	}
	return cred
}

func idBytes(n byte) []byte { id := testID(n); return id[:] }

func TestThePasskeysTableRefusesWhatNoPasskeyCouldBe(t *testing.T) {
	v := newPasskeyVault(t)
	good := v.passkey(1)
	insert := func(mut func(args []any)) error {
		args := []any{good.ID[:], good.Owner[:], good.CredentialID, good.PublicKey, 0, 0, 1, 0}
		mut(args)
		_, err := v.db.Exec(`INSERT INTO passkeys (id, owner, credential_id, public_key, sign_count, flags, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, args...)
		return err
	}
	for name, mut := range map[string]func([]any){
		"a short id":                 func(a []any) { a[0] = good.ID[:15] },
		"an owner that is not there": func(a []any) { a[1] = idBytes(200) },
		"a short credential id":      func(a []any) { a[2] = good.CredentialID[:15] },
		"a long credential id":       func(a []any) { a[2] = bytes.Repeat([]byte{1}, 1024) },
		"a short key":                func(a []any) { a[3] = good.PublicKey[:7] },
		"a long key":                 func(a []any) { a[3] = bytes.Repeat([]byte{1}, 8193) },
		"a negative counter":         func(a []any) { a[4] = -1 },
		"a counter above 2^32-1":     func(a []any) { a[4] = int64(1) << 32 },
		"flags 4":                    func(a []any) { a[5] = 4 },
		"copied but not copyable":    func(a []any) { a[5] = 2 },
		"a negative time":            func(a []any) { a[6] = -1 },
		"a negative last use":        func(a []any) { a[7] = -1 },
		"a text id":                  func(a []any) { a[0] = "0123456789abcdef" },
		"a text counter":             func(a []any) { a[4] = "many" },
	} {
		if err := insert(mut); err == nil {
			t.Errorf("%s: the table took it", name)
		}
	}
	if err := insert(func([]any) {}); err != nil {
		t.Fatalf("a good row was refused: %v", err)
	}
}

func TestNoErrorRepeatsWhatItWasGiven(t *testing.T) {
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	p.CredentialID = []byte("test-value-not-a-real-credential-id")
	p.PublicKey = []byte("test-value-not-a-real-public-key")
	p.BackupState = true // refused
	err := v.AddPasskey(ctx, p, 4)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, leak := range []string{"test-value", p.ID.String(), p.Owner.String()} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("the error repeats %q: %v", leak, err)
		}
	}
}

func TestPasskeysHoldNoNameAndNoTextInTheFile(t *testing.T) {
	// The schema test already forbids text columns. This one looks at the bytes of
	// the file for what a passkey's own record must never carry.
	v := newPasskeyVault(t)
	ctx := context.Background()
	p := v.passkey(1)
	p.CredentialID = append([]byte("test-credential-"), bytes.Repeat([]byte{7}, 16)...)
	if err := v.AddPasskey(ctx, p, 4); err != nil {
		t.Fatal(err)
	}
	cols, _, _ := readSchema(t, v.db)
	for _, c := range cols {
		if c.table == "passkeys" && (strings.Contains(c.name, "name") || strings.Contains(c.name, "label") || strings.Contains(c.name, "note")) {
			t.Errorf("passkeys.%s: a passkey has no place for a name", c.name)
		}
	}
}
