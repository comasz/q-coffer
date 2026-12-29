package secrets

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
	_ "modernc.org/sqlite" // the driver the vault uses, for the tests that damage the file
)

// Fake values that look fake.
const (
	testValue = "test-value-not-a-real-secret"
	testName  = "TEST_NAME_NOT_REAL"
	testNote  = "test-note-not-a-real-note"
)

var fixedNow = time.Date(2026, 12, 28, 9, 30, 15, 0, time.UTC)

var testLimits = store.ItemLimits{
	Value:    crypto.Limits{MaxPlaintext: 256, MaxRecipients: 4},
	Metadata: crypto.Limits{MaxPlaintext: 512, MaxRecipients: 4},
}

var recoveryKeyIn = regexp.MustCompile(`AGE-SECRET-KEY-PQ-1[A-Z0-9]+`)

// fixture is a vault that was set up the way "qcoffer init" does it, the keys of
// its owner as the owner's device holds them, and a session.
type fixture struct {
	t        *testing.T
	path     string
	st       *store.Store
	owner    *keys.Owner
	recovery *crypto.Identity
	sess     *Session
	// seenDir is the folder of what this computer has seen of the vault, and mem
	// the memory the session was given.
	seenDir string
	mem     *seen.Memory
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "vault.db")
	st, err := store.Open(ctx, path, store.Options{BusyTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dir, err := keys.OpenDir(filepath.Join(root, "owner"))
	if err != nil {
		t.Fatal(err)
	}
	setup, err := keys.NewSetup(fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(setup.Destroy)
	page, err := setup.Kit().HTML()
	if err != nil {
		t.Fatal(err)
	}
	text := recoveryKeyIn.Find(page)
	if text == nil {
		t.Fatal("the kit does not hold the recovery key")
	}
	recovery, err := crypto.ParseIdentity(text)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recovery.Destroy)
	if !setup.Confirm(string(text[len(text)-4:]), 4) {
		t.Fatal("the kit was not accepted")
	}
	if err := setup.Keep(ctx, keys.Where{Store: st, Dir: dir}); err != nil {
		t.Fatal(err)
	}
	owner, err := dir.LoadOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Destroy)
	f := &fixture{t: t, path: path, st: st, owner: owner, recovery: recovery, seenDir: filepath.Join(root, "owner", seen.FolderName)}
	f.mem = f.openMemory()
	f.sess = f.session(owner)
	return f
}

// session makes a session for these keys over the fixture's vault, with the
// clock fixed.
func (f *fixture) session(owner *keys.Owner) *Session {
	f.t.Helper()
	s, err := NewSession(f.st, owner, testLimits, f.mem)
	if err != nil {
		f.t.Fatal(err)
	}
	s.now = func() time.Time { return fixedNow }
	return s
}

// openMemory opens what this computer has seen of the vault, from its folder.
func (f *fixture) openMemory() *seen.Memory {
	f.t.Helper()
	m, err := seen.Open(f.seenDir)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// anotherCommand is a new session over the same vault, the same keys and the
// same folder of what was seen, as the next command of the owner would be.
func (f *fixture) anotherCommand() *Session {
	f.t.Helper()
	f.mem = f.openMemory()
	f.sess = f.session(f.owner)
	return f.sess
}

// add adds a secret and fails the test if it was not kept.
func (f *fixture) add(name, note, value string) Added {
	f.t.Helper()
	got, err := f.sess.Add(context.Background(), name, note, []byte(value))
	if err != nil {
		f.t.Fatalf("add %q: %v", name, err)
	}
	return got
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

// itemCount is the number of items in the vault.
func (f *fixture) itemCount() int {
	f.t.Helper()
	items, err := f.st.Items(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return len(items)
}

// requireNoLeak fails if any of the texts is in any of the vault's files (the
// database and its log), which is all that a server or a thief of the file sees.
func (f *fixture) requireNoLeak(what string, texts ...string) {
	f.t.Helper()
	files, err := filepath.Glob(f.path + "*")
	if err != nil || len(files) == 0 {
		f.t.Fatalf("no vault files: %v", err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name) //nolint:gosec // the test's own vault
		if err != nil {
			f.t.Fatal(err)
		}
		for _, text := range texts {
			if strings.Contains(string(b), text) {
				f.t.Errorf("%s: %s holds %q in the clear", what, filepath.Base(name), text)
			}
		}
	}
}

// seal seals to the given recipients with the test limits.
func sealTo(t *testing.T, plain string, lim crypto.Limits, to ...crypto.Recipient) []byte {
	t.Helper()
	b, err := crypto.Seal([]byte(plain), to, lim)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// breakTheMemory makes the folder of what this computer has seen unwritable, as
// a full or a changed disk would: a file takes the folder's place.
func breakTheMemory(t *testing.T, f *fixture) {
	t.Helper()
	if err := os.RemoveAll(f.seenDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.seenDir, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
}
