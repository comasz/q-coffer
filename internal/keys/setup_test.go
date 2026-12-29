package keys

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
	_ "modernc.org/sqlite" // the driver the vault uses, for the tests that damage the file
)

var testOpts = store.Options{BusyTimeout: 2 * time.Second}

// fixture is a vault with an audit log, and a folder for the owner's keys.
type fixture struct {
	t         *testing.T
	st        *store.Store
	path      string
	dir       *Dir
	serverKey *crypto.SigningKey
	log       *audit.Log
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "vault", "vault.db")
	st, err := store.Open(context.Background(), path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sk.Destroy)
	log, err := audit.New(st, sk, func() time.Time { return madeAt })
	if err != nil {
		t.Fatal(err)
	}
	dir, err := OpenDir(filepath.Join(root, "owner"))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, st: st, path: path, dir: dir, serverKey: sk, log: log}
}

func (f *fixture) where() Where { return Where{Store: f.st, Dir: f.dir, Log: f.log} }

// entries reads the whole audit log.
func (f *fixture) entries() []store.AuditRecord {
	f.t.Helper()
	recs, err := f.st.AuditEntries(context.Background(), f.serverKey.VerifyingKey(), store.AuditHead{}, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	return recs
}

// raw opens the vault file the way somebody who holds it could, to damage it.
func (f *fixture) raw() *sql.DB {
	f.t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = db.Close() })
	return db
}

// requireNothingKept fails if the vault or the folder holds anything of a setup.
func (f *fixture) requireNothingKept(what string) {
	f.t.Helper()
	ctx := context.Background()
	for _, kind := range []store.KeyKind{store.KeyOwner, store.KeyRecovery, store.KeyBreakGlass} {
		if keys, err := f.st.PublicKeys(ctx, kind); err != nil || len(keys) != 0 {
			f.t.Fatalf("%s: the vault holds %d keys of kind %d: %v", what, len(keys), kind, err)
		}
	}
	entries, err := os.ReadDir(f.dir.Path())
	if err != nil || len(entries) != 0 {
		f.t.Fatalf("%s: the key folder holds %d files: %v", what, len(entries), err)
	}
}

// confirmedSetup makes a setup and has the owner type the end of the kit right.
func confirmedSetup(t *testing.T) *Setup {
	t.Helper()
	s, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Destroy)
	if !s.Confirm(string(s.kit.key[len(s.kit.key)-4:]), 4) {
		t.Fatal("the right characters were not accepted")
	}
	return s
}

func TestASetupMakesThreeKeysThatDoTheirJobs(t *testing.T) {
	s, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	r := s.record

	// Three different keys, three different ids, the time given.
	if r.OwnerRecipient == r.RecoveryRecipient || r.OwnerRecipient == r.BreakGlassRecipient || r.RecoveryRecipient == r.BreakGlassRecipient {
		t.Fatal("two roles share a key")
	}
	ids := map[store.ID]bool{r.OwnerID: true, r.RecoveryID: true, r.BreakGlassID: true}
	if len(ids) != 3 || ids[store.ID{}] {
		t.Fatal("the ids are not three different ones")
	}
	if !r.At.Equal(madeAt) || r.OwnerID != s.OwnerID() {
		t.Fatal("the time or the owner's id is wrong")
	}
	if r.OwnerSigning != s.Owner().VerifyingKey() || r.OwnerRecipient != s.Owner().Recipient() {
		t.Fatal("the record does not name the owner's keys")
	}

	// The kit holds the recovery key: it parses, it is the one on record, and it
	// opens what is sealed to the recovery recipient.
	rec, err := crypto.ParseIdentity(s.Kit().key)
	if err != nil {
		t.Fatalf("the kit does not hold an identity: %v", err)
	}
	defer rec.Destroy()
	if rec.Recipient() != r.RecoveryRecipient {
		t.Fatal("the kit holds another key than the one on record")
	}
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{r.RecoveryRecipient}, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := crypto.Open(sealed, rec, ShareLimits); err != nil || string(plain) != "test-value-not-a-real-secret" {
		t.Fatalf("the kit's key does not open what is sealed to the recovery recipient: %v", err)
	}
	// The recovery key is not the owner's, and the owner's does not open it.
	if _, err := crypto.Open(sealed, s.Owner().Identity, ShareLimits); err == nil {
		t.Fatal("the owner's identity opened what is sealed to the recovery key")
	}

	// The two shares give the break-glass key, whose public half is on record, and
	// neither alone is it.
	mine, err := crypto.Open(r.OwnerShare, s.Owner().Identity, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	a, err := crypto.ParseShare(mine)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Destroy()
	whole, err := crypto.Combine([]*crypto.Share{a, r.ServerShare})
	if err != nil {
		t.Fatal(err)
	}
	glass, err := crypto.ParseIdentity(whole)
	if err != nil {
		t.Fatalf("the shares do not give an identity: %v", err)
	}
	defer glass.Destroy()
	if glass.Recipient() != r.BreakGlassRecipient {
		t.Fatal("the shares give another break-glass key than the one on record")
	}
	if _, err := crypto.Combine([]*crypto.Share{a}); err == nil {
		t.Fatal("one share gave a key back")
	}
	if _, err := crypto.Open(r.OwnerShare, rec, ShareLimits); err == nil {
		t.Fatal("the recovery key opened the owner's share: it is sealed to the owner only")
	}
	// The break-glass recipient is a key nobody holds whole: it opens for the
	// recovery key only through the break-glass items sealed to both, later.
	if _, err := crypto.Open(sealed, glass, ShareLimits); err == nil {
		t.Fatal("the break-glass key opened what is sealed to the recovery key")
	}
}

func TestTwoSetupsShareNothing(t *testing.T) {
	a, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Destroy()
	b, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if a.record.OwnerRecipient == b.record.OwnerRecipient || a.record.RecoveryRecipient == b.record.RecoveryRecipient ||
		a.record.BreakGlassRecipient == b.record.BreakGlassRecipient || a.record.OwnerID == b.record.OwnerID ||
		bytes.Equal(a.kit.key, b.kit.key) || bytes.Equal(a.record.OwnerShare, b.record.OwnerShare) {
		t.Fatal("two setups made the same key or id")
	}
}

func TestNothingIsKeptUntilTheKitIsConfirmed(t *testing.T) {
	f := newFixture(t)
	s, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	if err := s.Keep(context.Background(), f.where()); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("an unconfirmed setup gave %v", err)
	}
	key := string(s.kit.key)
	for name, typed := range map[string]string{
		"nothing": "", "the start of the key": key[:4], "three characters": key[len(key)-3:],
		"five characters": key[len(key)-5:], "the same four of another key": strings.Repeat("Q", 4),
	} {
		if s.Confirm(typed, 4) {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := s.Keep(context.Background(), f.where()); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("a setup after wrong answers gave %v", err)
	}
	f.requireNothingKept("an unconfirmed setup")
	if n := len(f.entries()); n != 0 {
		t.Fatalf("an unconfirmed setup wrote %d audit entries", n)
	}
	// The right end is accepted, and a wrong answer afterwards does not take it back.
	if !s.Confirm(key[len(key)-4:], 4) {
		t.Fatal("the right end was refused")
	}
	if s.Confirm("xxxx", 4) != false {
		t.Fatal("a wrong answer was accepted")
	}
	if err := s.Keep(context.Background(), f.where()); err != nil {
		t.Fatalf("a confirmed setup: %v", err)
	}
}

func TestAConfirmedSetupSetsTheVaultUp(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}

	// The vault: three keys with their roles, and the shares.
	for kind, want := range map[store.KeyKind]store.ID{store.KeyOwner: s.record.OwnerID, store.KeyRecovery: s.record.RecoveryID, store.KeyBreakGlass: s.record.BreakGlassID} {
		got, err := f.st.PublicKeys(ctx, kind)
		if err != nil || len(got) != 1 || got[0].ID != want {
			t.Fatalf("keys of kind %d: %v %v", kind, got, err)
		}
	}
	// The folder: the owner's keys, the same ones.
	disk, err := loadOwner(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Destroy()
	if !sameKeys(disk, s.Owner()) {
		t.Fatal("the folder holds other keys than the owner's")
	}
	// What the owner signs with the saved key checks out with the key in the
	// vault, which is how every later record is trusted.
	rec, err := f.st.PublicKey(ctx, s.record.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(disk.Signing, crypto.PurposeGrant, []byte("test-message"))
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.Verify(rec.Signing, crypto.PurposeGrant, []byte("test-message"), sig); err != nil {
		t.Fatalf("the vault's owner key does not check what the saved key signs: %v", err)
	}

	// The audit log: one entry, the owner's, saying the vault was set up.
	entries := f.entries()
	if len(entries) != 1 {
		t.Fatalf("%d audit entries, want 1", len(entries))
	}
	e := entries[0].Entry
	if e.Action != uint16(audit.VaultCreated) || e.Result != uint8(audit.OK) || e.ActorKind != crypto.ActorOwner ||
		store.ID(e.Actor) != s.record.OwnerID || e.Seq != 1 || e.Time != madeAt.Unix() {
		t.Fatalf("the entry says something else: %+v", e)
	}
	if rep, err := audit.Verify(ctx, f.st, f.serverKey.VerifyingKey(), audit.VerifyOptions{PageSize: 10}); err != nil || rep.Entries != 1 {
		t.Fatalf("the log does not check out: %v %+v", err, rep)
	}
	// The owner signed the recovery and break-glass keys, and the signatures check
	// with the key the folder holds, which is where a device takes it from.
	for role, want := range map[crypto.RecipientRole]struct {
		id  store.ID
		key crypto.Recipient
	}{
		crypto.RoleRecovery:   {s.record.RecoveryID, s.record.RecoveryRecipient},
		crypto.RoleBreakGlass: {s.record.BreakGlassID, s.record.BreakGlassRecipient},
	} {
		got, err := f.st.TrustedRecipient(ctx, disk.VerifyingKey(), role)
		if err != nil || got.KeyID != want.id || got.Recipient != want.key || got.Serial != 1 {
			t.Fatalf("the %s key the owner signed: %+v, %v", role, got, err)
		}
	}
	// What is kept is what verify reads back.
	if err := s.verify(ctx, f.where()); err != nil {
		t.Fatalf("the check after the setup: %v", err)
	}
}

func TestASetupWithoutALogWritesNoEntry(t *testing.T) {
	f := newFixture(t)
	s := confirmedSetup(t)
	w := f.where()
	w.Log = nil
	if err := s.Keep(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if n := len(f.entries()); n != 0 {
		t.Fatalf("%d entries without a log", n)
	}
}

func TestNoPrivateKeyIsKeptWhereItDoesNotBelong(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	recovery := bytes.Clone(s.kit.key)
	ownerKey, err := s.Owner().Identity.Export()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := s.Owner().Signing.Export()
	if err != nil {
		t.Fatal(err)
	}
	// The break-glass key as it was before it was split: put back together here,
	// from what the vault holds, to see that it is nowhere as a whole.
	mine, err := crypto.Open(s.record.OwnerShare, s.Owner().Identity, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	a, err := crypto.ParseShare(mine)
	if err != nil {
		t.Fatal(err)
	}
	glassKey, err := crypto.Combine([]*crypto.Share{a, s.record.ServerShare})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}

	if _, err := f.st.Items(ctx); err != nil { // make sure the file is fully written out
		t.Fatal(err)
	}
	if err := checkpoint(f); err != nil {
		t.Fatal(err)
	}
	vault := fileBytes(t, f.path, f.path+"-wal", f.path+"-shm")
	// Only the server's share, in the clear, is meant to be in the vault file.
	serverShare, _ := s.record.ServerShare.Export()
	for name, secret := range map[string][]byte{
		"the recovery key":                recovery,
		"the owner's identity":            ownerKey,
		"the owner's signing seed":        seed[2:],
		"the whole break-glass key":       glassKey,
		"half of the break-glass key":     glassKey[:len(glassKey)/2],
		"the owner's share in the clear":  mine,
		"the recovery key without a line": recovery[19:],
	} {
		if bytes.Contains(vault, secret) {
			t.Errorf("the vault file holds %s", name)
		}
	}
	if !bytes.Contains(vault, serverShare) {
		t.Error("the server's share is not in the vault file: the search cannot see what it looks for")
	}

	// The folder holds the owner's private keys and nothing else.
	folder := fileBytes(t, filepath.Join(f.dir.Path(), OwnerIdentityFile), filepath.Join(f.dir.Path(), OwnerSigningFile))
	for name, secret := range map[string][]byte{
		"the recovery key":          recovery,
		"the whole break-glass key": glassKey,
		"the server's share":        serverShare,
	} {
		if bytes.Contains(folder, secret) {
			t.Errorf("the owner's key folder holds %s", name)
		}
	}
	if !bytes.Contains(folder, ownerKey) || !bytes.Contains(folder, seed[2:]) {
		t.Error("the owner's keys are not in their folder: the search cannot see what it looks for")
	}
	a.Destroy()
	clear(glassKey)
}

// checkpoint folds the write-ahead log into the vault file.
func checkpoint(f *fixture) error {
	_, err := f.raw().Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

func fileBytes(t *testing.T, paths ...string) []byte {
	t.Helper()
	var all []byte
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // the test's own files
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all
}

func TestAFolderWithKeysIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first := confirmedSetup(t)
	if err := first.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}
	idBefore := fileBytes(t, filepath.Join(f.dir.Path(), OwnerIdentityFile))

	// Another vault, the same folder.
	g := newFixture(t)
	g.dir = f.dir
	second := confirmedSetup(t)
	if err := second.Keep(ctx, g.where()); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("a setup into a folder with keys gave %v", err)
	}
	if !bytes.Equal(idBefore, fileBytes(t, filepath.Join(f.dir.Path(), OwnerIdentityFile))) {
		t.Fatal("a refused setup changed the keys that were there")
	}
	if keys, _ := g.st.PublicKeys(ctx, store.KeyOwner); len(keys) != 0 {
		t.Fatal("a refused setup stored an owner key")
	}
	if n := len(g.entries()); n != 0 {
		t.Fatalf("a refused setup wrote %d audit entries", n)
	}
}

func TestAVaultThatIsSetUpIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first := confirmedSetup(t)
	if err := first.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}
	// The same vault, a folder of its own.
	other, err := OpenDir(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	second := confirmedSetup(t)
	w := f.where()
	w.Dir = other
	if err := second.Keep(ctx, w); !errors.Is(err, store.ErrAlreadySetUp) {
		t.Fatalf("a setup of a vault that is set up gave %v", err)
	}
	if entries, _ := os.ReadDir(other.Path()); len(entries) != 0 {
		t.Fatalf("a refused setup left %d files", len(entries))
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("a refused setup wrote an entry: %d entries", n)
	}
	owners, err := f.st.PublicKeys(ctx, store.KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].ID != first.record.OwnerID {
		t.Fatalf("the owner changed: %v %v", owners, err)
	}
}

// What an earlier vault had seen of itself belongs to that vault. A new vault that
// started with it would find every secret of the old one missing, so a setup stops,
// and nothing is written; it takes forgetting, which is the owner's to do, to go on.
func TestAFolderThatHoldsAnEarlierMemoryIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	ctx := context.Background()
	for name, make := range map[string]func(t *testing.T, path string){
		"a file in the folder": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "0102030405060708090a0b0c0d0e0f10-2"), []byte("test-not-a-real-file"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an empty folder": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a file in the place of the folder": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("test-not-a-real-file"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := filepath.Join(f.dir.Path(), seen.FolderName)
			make(t, path)
			if err := f.where().CheckFree(ctx); !errors.Is(err, ErrMemoryExists) {
				t.Fatalf("CheckFree: %v", err)
			}
			s := confirmedSetup(t)
			if err := s.Keep(ctx, f.where()); !errors.Is(err, ErrMemoryExists) {
				t.Fatalf("Keep: %v", err)
			}
			if has, err := f.dir.HasOwner(); err != nil || has {
				t.Errorf("a refused setup left owner keys: %v, %v", has, err)
			}
			if got, _ := f.st.PublicKeys(ctx, store.KeyOwner); len(got) != 0 {
				t.Error("a refused setup stored an owner key")
			}
			if n := len(f.entries()); n != 0 {
				t.Errorf("a refused setup wrote %d audit entries", n)
			}
			if KeepsTheKit(ErrMemoryExists) {
				t.Error("a refused setup would keep the kit")
			}
			// Forgetting is what the owner does; then the folder is free.
			_, _ = seen.Forget(path) // a file in the folder's place is for the owner to remove
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
			if err := f.where().CheckFree(ctx); err != nil {
				t.Errorf("after forgetting: %v", err)
			}
		})
	}
}

func TestASetupIsKeptOnce(t *testing.T) {
	f := newFixture(t)
	s := confirmedSetup(t)
	if err := s.Keep(context.Background(), f.where()); err != nil {
		t.Fatal(err)
	}
	if err := s.Keep(context.Background(), f.where()); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("a second Keep gave %v", err)
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("%d entries after a second Keep", n)
	}
}

func TestALogThatCannotBeWrittenStopsTheSetup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// The log in the vault was written by one key, and the setup has another: the
	// log does not take it, and nothing may be kept without its entry.
	if _, err := f.log.Append(ctx, audit.Event{ActorKind: crypto.ActorServer, Action: audit.ServerStarted, Result: audit.OK}); err != nil {
		t.Fatal(err)
	}
	wrong, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Destroy()
	badLog, err := audit.New(f.st, wrong, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := confirmedSetup(t)
	w := f.where()
	w.Log = badLog
	if err := s.Keep(ctx, w); err == nil || !strings.Contains(err.Error(), "audit log could not be written") {
		t.Fatalf("a setup with a log that cannot be written gave %v", err)
	}
	f.requireNothingKept("a setup whose log could not be written")
	if n := len(f.entries()); n != 1 {
		t.Fatalf("%d entries, want only the one that was there", n)
	}
}

func TestAFailedWriteIsTakenBackAndSaidInTheLog(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db := f.raw()
	if _, err := db.Exec(`CREATE TRIGGER stop_the_server_share BEFORE INSERT ON breakglass_shares WHEN NEW.holder = 2 BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err == nil {
		t.Fatal("a setup went through although the vault refused a share")
	}
	f.requireNothingKept("a setup that failed in the vault")
	entries := f.entries()
	if len(entries) != 2 {
		t.Fatalf("%d entries, want the one before and the one that says it failed", len(entries))
	}
	for i, want := range []uint8{uint8(audit.OK), uint8(audit.Failed)} {
		e := entries[i].Entry
		if e.Action != uint16(audit.VaultCreated) || e.Result != want || store.ID(e.Actor) != s.record.OwnerID {
			t.Errorf("entry %d says %+v", i+1, e)
		}
	}

	// The folder and the vault are as they were: a setup can be done again.
	if _, err := db.Exec(`DROP TRIGGER stop_the_server_share`); err != nil {
		t.Fatal(err)
	}
	again := confirmedSetup(t)
	if err := again.Keep(ctx, f.where()); err != nil {
		t.Fatalf("a setup after a failed one: %v", err)
	}
	if n := len(f.entries()); n != 3 {
		t.Fatalf("%d entries after the second setup, want 3", n)
	}
}

func TestACancelledSetupKeepsNothing(t *testing.T) {
	f := newFixture(t)
	s := confirmedSetup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Keep(ctx, f.where()); err == nil {
		t.Fatal("a cancelled setup went through")
	}
	f.requireNothingKept("a cancelled setup")
}

func TestASetupWithNowhereToKeepItIsRefused(t *testing.T) {
	s := confirmedSetup(t)
	f := newFixture(t)
	for name, w := range map[string]Where{"no vault": {Dir: f.dir}, "no folder": {Store: f.st}, "nothing": {}} {
		if err := s.Keep(context.Background(), w); err == nil {
			t.Errorf("%s: the setup went through", name)
		}
	}
	f.requireNothingKept("a setup with nowhere to go")
}

func TestSetupsThatRaceForOneVaultAndOneFolderHaveOneWinner(t *testing.T) {
	root := t.TempDir()
	vault := filepath.Join(root, "vault.db")
	keyDir := filepath.Join(root, "owner")
	ctx := context.Background()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()

	const racers = 4
	setups := make([]*Setup, racers)
	wheres := make([]Where, racers)
	for i := range racers {
		st, err := store.Open(ctx, vault, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close() //nolint:errcheck // nothing left to lose
		d, err := OpenDir(keyDir)
		if err != nil {
			t.Fatal(err)
		}
		log, err := audit.New(st, sk, func() time.Time { return madeAt })
		if err != nil {
			t.Fatal(err)
		}
		setups[i] = confirmedSetup(t)
		wheres[i] = Where{Store: st, Dir: d, Log: log}
	}
	errs := make([]error, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = setups[i].Keep(ctx, wheres[i])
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
		case !errors.Is(err, ErrKeysExist) && !errors.Is(err, store.ErrAlreadySetUp):
			t.Errorf("setup %d lost with %v", i, err)
		}
	}
	if winner == -1 {
		t.Fatal("no setup won")
	}
	// What is in the folder and the vault is the winner's, whole.
	disk, err := loadOwner(wheres[0].Dir)
	if err != nil {
		t.Fatalf("the winner's keys cannot be read: %v", err)
	}
	defer disk.Destroy()
	if !sameKeys(disk, setups[winner].Owner()) {
		t.Fatal("the folder holds keys that are not the winner's")
	}
	owners, err := wheres[0].Store.PublicKeys(ctx, store.KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].ID != setups[winner].record.OwnerID {
		t.Fatalf("the vault holds another owner: %v %v", owners, err)
	}
	if err := setups[winner].verify(ctx, wheres[0]); err != nil {
		t.Fatalf("the winner does not check out: %v", err)
	}
}

// TestTheCheckAfterwardsCatchesWhatWasNotKept makes vaults that a bug or a bad
// disk could produce, and shows the check made after a setup refuses each.
func TestTheCheckAfterwardsCatchesWhatWasNotKept(t *testing.T) {
	ctx := context.Background()
	other := confirmedSetup(t)
	// What other's owner's share holds, sealed to the owner of the setup under test.
	otherShare := func(s *Setup) []byte {
		plain, err := crypto.Open(other.record.OwnerShare, other.Owner().Identity, ShareLimits)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := crypto.Seal(plain, []crypto.Recipient{s.record.OwnerRecipient}, ShareLimits)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	notAShare := func(s *Setup) []byte {
		sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{s.record.OwnerRecipient}, ShareLimits)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}

	cases := map[string]func(s *Setup, rec *store.Setup){
		"nothing wrong": nil,
		"the owner's share is another split's": func(s *Setup, rec *store.Setup) {
			rec.OwnerShare = otherShare(s)
		},
		"the owner's share is sealed to somebody else": func(s *Setup, rec *store.Setup) {
			rec.OwnerShare = other.record.OwnerShare
		},
		"the owner's share is not a share": func(s *Setup, rec *store.Setup) {
			rec.OwnerShare = notAShare(s)
		},
		"the server's share is another split's": func(s *Setup, rec *store.Setup) {
			rec.ServerShare = other.record.ServerShare
		},
		"the break-glass key on record is another": func(s *Setup, rec *store.Setup) {
			rec.BreakGlassRecipient = other.record.BreakGlassRecipient
		},
		"both shares are of another break-glass key": func(s *Setup, rec *store.Setup) {
			// Rows as they should be, and two shares that belong together, but of a
			// key that is not the one on record.
			rec.OwnerShare = otherShare(s)
			rec.ServerShare = other.record.ServerShare
		},
		"the owner's recipient on record is another": func(s *Setup, rec *store.Setup) {
			rec.OwnerRecipient = other.record.OwnerRecipient
		},
		"the owner's signing key on record is another": func(s *Setup, rec *store.Setup) {
			rec.OwnerSigning = other.record.OwnerSigning
		},
		"the recovery key on record is another": func(s *Setup, rec *store.Setup) {
			rec.RecoveryRecipient = other.record.RecoveryRecipient
		},
	}
	for name, change := range cases {
		s := confirmedSetup(t)
		rec := s.record
		if change != nil {
			change(s, &rec)
			// The vault refuses a setup whose owner signatures do not match its keys,
			// so what a damaged vault holds is modelled with records that are signed
			// for these very keys by the owner key the record names.
			signRecordsFor(t, &rec, s.Owner().Signing, other.Owner().Signing)
		}
		// A vault that holds exactly this record, and a folder that holds the
		// setup's own keys.
		root := t.TempDir()
		st, err := store.Open(ctx, filepath.Join(root, "vault.db"), testOpts)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := OpenDir(filepath.Join(root, "owner"))
		if err != nil {
			t.Fatal(err)
		}
		if err := saveOwner(dir, s.Owner(), madeAt); err != nil {
			t.Fatal(err)
		}
		if err := st.Initialize(ctx, rec, ShareLimits); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = s.verify(ctx, Where{Store: st, Dir: dir})
		switch {
		case change == nil && err != nil:
			t.Errorf("%s: a good vault failed the check: %v", name, err)
		case change != nil && !errors.Is(err, ErrCheckFailed):
			t.Errorf("%s: the check gave %v", name, err)
		}
		_ = st.Close()
	}
}

// signRecordsFor signs the recovery and break-glass records of rec with whichever
// of the keys is the owner key rec names.
func signRecordsFor(t *testing.T, rec *store.Setup, candidates ...*crypto.SigningKey) {
	t.Helper()
	for _, key := range candidates {
		if key.VerifyingKey() != rec.OwnerSigning {
			continue
		}
		var err error
		if rec.RecoverySignature, err = crypto.SignRecipientRecord(key, crypto.RecipientRecord{
			Role: crypto.RoleRecovery, KeyID: rec.RecoveryID, Serial: store.FirstRecipientSerial, Recipient: rec.RecoveryRecipient}); err != nil {
			t.Fatal(err)
		}
		if rec.BreakGlassSignature, err = crypto.SignRecipientRecord(key, crypto.RecipientRecord{
			Role: crypto.RoleBreakGlass, KeyID: rec.BreakGlassID, Serial: store.FirstRecipientSerial, Recipient: rec.BreakGlassRecipient}); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("none of the keys is the owner key the record names")
}

func TestTheCheckAfterwardsCatchesOtherKeysInTheFolder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}
	// Somebody swaps the folder's keys for another pair.
	if err := removeOwner(f.dir); err != nil {
		t.Fatal(err)
	}
	if err := saveOwner(f.dir, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
		t.Fatalf("a folder with other keys gave %v", err)
	}
	// And a folder with no keys.
	if err := removeOwner(f.dir); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
		t.Fatalf("a folder without keys gave %v", err)
	}
}

func TestTheCheckAfterwardsCatchesMissingSharesAndKeys(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}
	db := f.raw()
	if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM breakglass_shares WHERE holder = 2`); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
		t.Fatalf("a vault without the server's share gave %v", err)
	}
}

func TestDestroyingASetupEndsAllUseOfItsKeys(t *testing.T) {
	s, err := NewSetup(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	key := string(s.kit.key)
	s.Destroy()
	if _, err := s.Owner().Identity.Export(); err == nil {
		t.Error("the owner's identity can still be exported")
	}
	if _, err := s.Owner().Signing.Export(); err == nil {
		t.Error("the owner's signing key can still be exported")
	}
	if _, err := s.record.ServerShare.Export(); err == nil {
		t.Error("the server's share can still be exported")
	}
	if s.kit.Check(key[len(key)-4:], 4) || s.Confirm(key[len(key)-4:], 4) {
		t.Error("a destroyed kit accepted the end of the key")
	}
	if s.kit.key != nil {
		t.Error("the kit still holds the key")
	}
	f := newFixture(t)
	if err := s.Keep(context.Background(), f.where()); err == nil {
		t.Error("a destroyed setup was kept")
	}
	f.requireNothingKept("a destroyed setup")
	s.Destroy() // twice is fine
	var none *Setup
	none.Destroy()
}

func TestShareLimitsHoldTheLargestShareThereCanBe(t *testing.T) {
	// A share of the largest secret the split takes is 1046 bytes; it must seal
	// and open under ShareLimits, or a share of a bigger key would be lost.
	secret, err := crypto.RandomBytes(1024)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := crypto.Split(secret, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer shares[0].Destroy()
	defer shares[1].Destroy()
	raw, err := shares[0].Export()
	if err != nil || len(raw) != 1046 {
		t.Fatalf("the largest share is %d bytes: %v", len(raw), err)
	}
	owner := newOwner(t)
	sealed, err := crypto.Seal(raw, []crypto.Recipient{owner.Recipient()}, ShareLimits)
	if err != nil {
		t.Fatalf("the largest share does not seal under the limits: %v", err)
	}
	if back, err := crypto.Open(sealed, owner.Identity, ShareLimits); err != nil || !bytes.Equal(back, raw) {
		t.Fatalf("the largest share does not open under the limits: %v", err)
	}
	if _, err := crypto.Seal(append(raw, 0), []crypto.Recipient{owner.Recipient()}, ShareLimits); err == nil {
		t.Fatal("something larger than any share was sealed under the share limits")
	}
}

func TestASetupKeepsItsTimeInUTC(t *testing.T) {
	behind := time.FixedZone("behind", -5*3600)
	s, err := NewSetup(madeAt.Add(-9 * time.Hour).In(behind)) // 00:30 UTC on the 25th
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	if s.made.Location() != time.UTC || s.record.At.Location() != time.UTC || !s.made.Equal(madeAt.Add(-9*time.Hour)) {
		t.Fatalf("the setup keeps its time as %v", s.made)
	}
	page, _ := s.Kit().HTML()
	if !strings.Contains(string(page), "Made on 25 December 2026") {
		t.Fatal("the kit says another day than UTC does")
	}
}

func TestAnyKeyOfTheThreeRolesStopsASetupBeforeAnythingIsWritten(t *testing.T) {
	for _, kind := range []store.KeyKind{store.KeyOwner, store.KeyRecovery, store.KeyBreakGlass} {
		f := newFixture(t)
		ctx := context.Background()
		id := confirmedSetup(t)
		if err := f.st.AddPublicKey(ctx, store.PublicKey{ID: store.ID{9}, Kind: kind, Recipient: id.record.OwnerRecipient, AddedAt: madeAt}); err != nil {
			t.Fatal(err)
		}
		s := confirmedSetup(t)
		if err := s.Keep(ctx, f.where()); !errors.Is(err, store.ErrAlreadySetUp) {
			t.Errorf("kind %d: a setup of a vault with such a key gave %v", kind, err)
		}
		if entries, _ := os.ReadDir(f.dir.Path()); len(entries) != 0 {
			t.Errorf("kind %d: %d key files were written before the refusal", kind, len(entries))
		}
		if n := len(f.entries()); n != 0 {
			t.Errorf("kind %d: %d audit entries were written before the refusal", kind, n)
		}
	}
}

// Damage between the last write and the check: Keep must find it, must say that
// the vault was set up, and must not take anything back, because the vault has
// the setup and the keys are the only copy of the owner's.
func TestAFailedCheckAfterTheSetupIsSaidAndTakesNothingBack(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	old := beforeVerify
	t.Cleanup(func() { beforeVerify = old })
	called := 0
	beforeVerify = func() {
		called++
		db := f.raw()
		if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Error(err)
		}
		if _, err := db.Exec(`DELETE FROM breakglass_shares WHERE holder = 2`); err != nil {
			t.Error(err)
		}
	}
	err := s.Keep(ctx, f.where())
	if !errors.Is(err, ErrCheckFailed) || called != 1 {
		t.Fatalf("Keep gave %v after %d calls of the hook", err, called)
	}
	// What was written is still there: the keys in their folder, the rows, the entry.
	if has, _ := f.dir.HasOwner(); !has {
		t.Error("the owner's keys were taken back after the vault had been set up")
	}
	if got, _ := f.st.PublicKeys(ctx, store.KeyOwner); len(got) != 1 {
		t.Error("the owner's key is gone from the vault")
	}
	if n := len(f.entries()); n != 1 {
		t.Errorf("%d audit entries after a failed check, want the one for the setup", n)
	}
}

func TestTheCheckAfterwardsCatchesAFolderWithTheRightIdentityAndOtherSigningKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatal(err)
	}
	if err := removeOwner(f.dir); err != nil {
		t.Fatal(err)
	}
	if err := saveOwner(f.dir, &Owner{Identity: s.Owner().Identity, Signing: newOwner(t).Signing}, madeAt); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
		t.Fatalf("a folder with another signing key gave %v", err)
	}
}

// The owner's signatures on the recovery and break-glass keys must check with the
// owner's key as the folder holds it. The rows of the keys are right here, so only
// the check of the records can notice.
func TestTheCheckAfterwardsCatchesRecordsThatDoNotCheck(t *testing.T) {
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)
	for name, damage := range map[string]func(t *testing.T, f *fixture, s *Setup){
		"the records are gone": func(t *testing.T, f *fixture, _ *Setup) {
			if _, err := f.raw().Exec(`DELETE FROM recipient_records`); err != nil {
				t.Fatal(err)
			}
		},
		"the recovery record is signed by another key": func(t *testing.T, f *fixture, s *Setup) {
			sig, err := crypto.SignRecipientRecord(stranger, crypto.RecipientRecord{
				Role: crypto.RoleRecovery, KeyID: s.record.RecoveryID, Serial: store.FirstRecipientSerial, Recipient: s.record.RecoveryRecipient})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.raw().Exec(`UPDATE recipient_records SET signature = ? WHERE role = 1`, sig); err != nil {
				t.Fatal(err)
			}
		},
		"the break-glass record is signed by another key": func(t *testing.T, f *fixture, s *Setup) {
			sig, err := crypto.SignRecipientRecord(stranger, crypto.RecipientRecord{
				Role: crypto.RoleBreakGlass, KeyID: s.record.BreakGlassID, Serial: store.FirstRecipientSerial, Recipient: s.record.BreakGlassRecipient})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.raw().Exec(`UPDATE recipient_records SET signature = ? WHERE role = 2`, sig); err != nil {
				t.Fatal(err)
			}
		},
		"the break-glass record is a newer one": func(t *testing.T, f *fixture, s *Setup) {
			if _, err := f.raw().Exec(`UPDATE recipient_records SET serial = 2 WHERE role = 2`); err != nil {
				t.Fatal(err)
			}
		},
		// A record the owner really signed, of a higher serial for the very same
		// key: it is the current one, and it is not the record this setup made.
		"a newer record that the owner signed": func(t *testing.T, f *fixture, s *Setup) {
			sig, err := crypto.SignRecipientRecord(s.owner.Signing, crypto.RecipientRecord{
				Role: crypto.RoleRecovery, KeyID: s.record.RecoveryID, Serial: 2, Recipient: s.record.RecoveryRecipient})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.raw().Exec(`INSERT INTO recipient_records (role, serial, key_id, signature) VALUES (1, 2, ?, ?)`, s.record.RecoveryID[:], sig); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f := newFixture(t)
		ctx := context.Background()
		s := confirmedSetup(t)
		if err := s.Keep(ctx, f.where()); err != nil {
			t.Fatal(err)
		}
		damage(t, f, s)
		if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
			t.Errorf("%s: the check gave %v", name, err)
		}
	}
}

func TestTheCheckAfterwardsCatchesAKeyOfAnotherKind(t *testing.T) {
	for name, set := range map[string]string{
		"the owner's key is a device's":  `UPDATE public_keys SET kind = 5 WHERE kind = 1`,
		"the recovery key is an agent's": `UPDATE public_keys SET kind = 4 WHERE kind = 2`,
	} {
		f := newFixture(t)
		ctx := context.Background()
		s := confirmedSetup(t)
		if err := s.Keep(ctx, f.where()); err != nil {
			t.Fatal(err)
		}
		if _, err := f.raw().Exec(set); err != nil {
			t.Fatal(err)
		}
		if err := s.verify(ctx, f.where()); !errors.Is(err, ErrCheckFailed) {
			t.Errorf("%s: the check gave %v", name, err)
		}
	}
}

// A key file that reads back as other keys than were written (a bad disk, a full
// one, a filesystem that changes what it is given) must stop the setup before the
// vault is told anything, and take back what was written.
func TestKeysThatReadBackDifferentAreNotKept(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	stranger := newOwner(t)
	linkNew = func(from, to string) error {
		if err := old(from, to); err != nil {
			return err
		}
		if filepath.Base(to) == OwnerSigningFile {
			seed, err := stranger.Signing.Export()
			if err != nil {
				return err
			}
			return os.WriteFile(to, seed, 0o600)
		}
		return nil
	}
	s := confirmedSetup(t)
	err := s.Keep(ctx, f.where())
	if err == nil || !strings.Contains(err.Error(), "reading them back gave other keys") {
		t.Fatalf("keys that read back different gave %v", err)
	}
	f.requireNothingKept("keys that read back different")
	if n := len(f.entries()); n != 0 {
		t.Fatalf("%d audit entries were written for keys that were not kept", n)
	}
}

// A vault that took the setup and then reported an error: the keys in their
// folder are the only copy of the owner's and must not be taken back.
func TestAVaultThatTookTheSetupButSaidItFailedKeepsItsKeys(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
		if err := old(ctx, st, rec); err != nil {
			return err
		}
		return errors.New("the connection broke after the commit")
	}
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatalf("a setup that the vault holds was reported as failed: %v", err)
	}
	if has, _ := f.dir.HasOwner(); !has {
		t.Fatal("the owner's keys were taken back although the vault holds the setup")
	}
	if owners, _ := f.st.PublicKeys(ctx, store.KeyOwner); len(owners) != 1 {
		t.Fatal("the vault does not hold the owner")
	}
	if n := len(f.entries()); n != 1 {
		t.Fatalf("%d audit entries: a setup that was kept must not be logged as failed", n)
	}
}

func TestKeysAreLeftAloneWhenTheVaultCannotBeAskedWhetherItTookTheSetup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
		if err := old(ctx, st, rec); err != nil {
			return err
		}
		_ = st.Close() // nothing can be asked of it now
		return errors.New("the connection broke after the commit")
	}
	s := confirmedSetup(t)
	err := s.Keep(ctx, f.where())
	if !errors.Is(err, ErrUnknownOutcome) || !strings.Contains(err.Error(), "could not be asked") {
		t.Fatalf("Keep gave %v", err)
	}
	if !KeepsTheKit(err) {
		t.Fatal("the kit of a setup the vault may hold would be removed")
	}
	if has, _ := f.dir.HasOwner(); !has {
		t.Fatal("the owner's keys were taken back although nobody knew whether the vault holds the setup")
	}
}

func TestAVaultThatRefusedTheSetupLosesItsKeysAndLogsTheFailure(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(context.Context, *store.Store, store.Setup) error {
		return errors.New("the vault would not take it")
	}
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err == nil {
		t.Fatal("a setup the vault refused was kept")
	}
	f.requireNothingKept("a vault that refused the setup")
	entries := f.entries()
	if len(entries) != 2 || entries[1].Entry.Result != uint8(audit.Failed) {
		t.Fatalf("the log does not say the setup failed: %d entries", len(entries))
	}
}

func TestACancelledSetupStillWritesThatItFailed(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	old := initialize
	t.Cleanup(func() { initialize = old })
	initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
		cancel() // somebody presses Ctrl-C while the vault is being written
		return old(ctx, st, rec)
	}
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err == nil {
		t.Fatal("a cancelled setup went through")
	}
	f.requireNothingKept("a setup cancelled while it was written")
	entries := f.entries()
	if len(entries) != 2 || entries[1].Entry.Result != uint8(audit.Failed) {
		t.Fatalf("the entry that says the setup failed was not written after the cancel: %d entries", len(entries))
	}
}

func TestACancelAfterTheSetupWasKeptIsNotAFailedCheck(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	old := beforeVerify
	t.Cleanup(func() { beforeVerify = old })
	beforeVerify = cancel // Ctrl-C between the last write and the check
	s := confirmedSetup(t)
	if err := s.Keep(ctx, f.where()); err != nil {
		t.Fatalf("a good setup was reported as failed because of a Ctrl-C: %v", err)
	}
}

func TestTheKitIsKeptWheneverTheVaultHoldsOrMayHoldTheSetup(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		keep bool
	}{
		"the check afterwards failed":            {ErrCheckFailed, true},
		"the check failed, wrapped":              {fmt.Errorf("%w (something)", ErrCheckFailed), true},
		"the outcome is unknown":                 {ErrUnknownOutcome, true},
		"the outcome is unknown, wrapped":        {fmt.Errorf("%w: and more %w", ErrUnknownOutcome, errors.New("x")), true},
		"the kit was not confirmed":              {ErrNotConfirmed, false},
		"keys were there already":                {ErrKeysExist, false},
		"an earlier memory was there":            {ErrMemoryExists, false},
		"the vault was set up already":           {store.ErrAlreadySetUp, false},
		"the vault refused":                      {errors.New("the vault would not take it"), false},
		"no error":                               {nil, false},
		"the vault refused as invalid":           {store.ErrInvalid, false},
		"the audit log could not be written":     {fmt.Errorf("the audit log could not be written: %w", audit.ErrNoClock), false},
		"a cancelled context":                    {context.Canceled, false},
		"a deadline":                             {context.DeadlineExceeded, false},
		"the owner's keys read back different":   {errors.New("reading them back gave other keys"), false},
		"the vault may or may not hold it, text": {errors.New("the vault may or may not hold the setup"), false},
	} {
		if got := KeepsTheKit(c.err); got != c.keep {
			t.Errorf("%s: KeepsTheKit = %v, want %v", name, got, c.keep)
		}
	}
}
