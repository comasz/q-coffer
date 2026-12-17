package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

func TestOpenCreatesAPrivateVault(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file modes")
	}
	s, path := openTemp(t)
	ctx := context.Background()
	// Write something so that the -wal and -shm files exist.
	vk, rc, _ := newTestKeys(t)
	if err := s.AddPublicKey(ctx, PublicKey{ID: testID(1), Kind: KeyOwner, Signing: vk, Recipient: rc, AddedAt: time.Unix(1700000000, 0)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o, want 600", filepath.Base(p), st.Mode().Perm())
		}
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Errorf("the vault folder has mode %o, want 700", dir.Mode().Perm())
	}
	v, err := s.SchemaVersion(ctx)
	if err != nil || v != latestSchema(t) {
		t.Fatalf("schema version %d, %v", v, err)
	}
}

func TestOpenTightensALooseFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file modes")
	}
	path := filepath.Join(t.TempDir(), "vault.db")
	s, err := Open(context.Background(), path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // a loose mode is the point of the test
		t.Fatal(err)
	}
	s, err = Open(context.Background(), path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o after reopening, want 600", st.Mode().Perm())
	}
}

func TestEveryConnectionHasTheSafetySettings(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	// Hold several connections at once so that the pool has to open new ones.
	var conns []*sql.Conn
	for i := 0; i < 4; i++ {
		c, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		conns = append(conns, c)
	}
	want := map[string]string{
		"foreign_keys":   "1",
		"busy_timeout":   "2000",
		"synchronous":    "2", // FULL
		"secure_delete":  "1",
		"trusted_schema": "0",
		"journal_mode":   "wal",
	}
	for i, c := range conns {
		for pragma, w := range want {
			var got string
			if err := c.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != w {
				t.Errorf("connection %d: %s = %s, want %s", i, pragma, got, w)
			}
		}
	}
}

func TestForeignKeysAreEnforced(t *testing.T) {
	s, _ := openTemp(t)
	id := testID(5)
	sealed := []byte{1, 1, 'x', 'x'}
	if _, err := s.db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 1, ?, ?, 1)`, id[:], sealed, sealed); err == nil {
		t.Fatal("a version of an item that does not exist was stored")
	}
}

func TestOpenRefusesBadOptionsAndPaths(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := Open(ctx, "", testOpts); err == nil {
		t.Error("an empty path was accepted")
	}
	if _, err := Open(ctx, filepath.Join(dir, "v.db"), Options{}); err == nil {
		t.Error("a zero busy timeout was accepted")
	}
	if _, err := Open(ctx, filepath.Join(dir, "v.db"), Options{BusyTimeout: -time.Second}); err == nil {
		t.Error("a negative busy timeout was accepted")
	}
	if _, err := Open(ctx, filepath.Join(dir, "v.db"), Options{BusyTimeout: time.Microsecond}); err == nil {
		t.Error("a busy timeout under a millisecond (which SQLite reads as none) was accepted")
	}
	if _, err := Open(ctx, dir, testOpts); err == nil {
		t.Error("a folder was opened as a database")
	}
}

// A ? or # in a folder name must not turn into settings or be cut off.
func TestOddPathsAreTakenLiterally(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"a?b#c", "x&_pragma=foreign_keys(0)", "100%", "sp ace", ":memory:", "a b+c"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name, "v.db")
			s, err := Open(ctx, path, testOpts)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			var fk string
			if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != "1" {
				t.Fatalf("foreign_keys = %q, %v", fk, err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("the database is not where it was asked to be: %v", err)
			}
		})
	}
	// A bare ":memory:" is a file in the current folder, never an in-memory database.
	t.Chdir(t.TempDir())
	s, err := Open(ctx, ":memory:", testOpts)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := os.Stat(":memory:"); err != nil {
		t.Fatalf("expected a file named :memory: : %v", err)
	}
}

func TestReopenKeepsTheData(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v.db")
	s, err := Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	vk, rc, _ := newTestKeys(t)
	want := PublicKey{ID: testID(3), Kind: KeyAgent, Signing: vk, Recipient: rc, AddedAt: time.Unix(1700000000, 0).UTC()}
	if err := s.AddPublicKey(ctx, want); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	got, err := s.PublicKey(ctx, want.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.Kind != want.Kind || got.Signing.String() != vk.String() || got.Recipient.String() != rc.String() || !got.AddedAt.Equal(want.AddedAt) {
		t.Fatalf("the key came back different: %+v", got)
	}
}

// makeForeignDB writes a SQLite database that is not a vault.
func makeForeignDB(t *testing.T, version int, appID int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "other.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, q := range []string{
		`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`,
		`INSERT INTO notes (body) VALUES ('test-value-not-a-real-secret')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if version > 0 {
		if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(version)); err != nil {
			t.Fatal(err)
		}
	}
	if appID != 0 {
		if _, err := db.Exec("PRAGMA application_id = " + strconv.Itoa(int(appID))); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestOpenLeavesForeignFilesAlone(t *testing.T) {
	ctx := context.Background()
	cases := map[string]string{
		"another database":                makeForeignDB(t, 0, 0),
		"another database with a version": makeForeignDB(t, 1, 0),
		"another application":             makeForeignDB(t, 1, 0x1234),
	}
	garbage := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(garbage, bytes.Repeat([]byte("this is not a database, just text\n"), 200), 0o600); err != nil {
		t.Fatal(err)
	}
	cases["a text file"] = garbage
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			before, err := os.ReadFile(path) //nolint:gosec // a path made by the test
			if err != nil {
				t.Fatal(err)
			}
			_, err = Open(ctx, path, testOpts)
			if err == nil || !strings.Contains(err.Error(), ErrNotAVault.Error()) {
				t.Fatalf("got %v, want %v", err, ErrNotAVault)
			}
			after, err := os.ReadFile(path) //nolint:gosec // a path made by the test
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("the file was changed")
			}
			for _, ext := range []string{"-wal", "-shm", "-journal"} {
				if _, err := os.Stat(path + ext); err == nil {
					t.Errorf("a %s file was left behind", ext)
				}
			}
		})
	}
}

func TestOpenRefusesANewerVault(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v.db")
	s, err := Open(ctx, path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before, _ := os.ReadFile(path) //nolint:gosec // a path made by the test
	_, err = Open(ctx, path, testOpts)
	if err == nil || !strings.Contains(err.Error(), ErrNewerVault.Error()) {
		t.Fatalf("got %v, want %v", err, ErrNewerVault)
	}
	after, _ := os.ReadFile(path) //nolint:gosec // a path made by the test
	if !bytes.Equal(before, after) {
		t.Fatal("the newer vault was changed")
	}
}

// Several processes (here, goroutines with their own pools) opening a new vault
// at once must all succeed and end with one complete schema. It is repeated
// with a new file each round because the failure it guards against, one opener
// reading the file halfway through another's first upgrade, is a matter of
// timing.
func TestOpeningTheSameNewVaultAtOnce(t *testing.T) {
	ctx := context.Background()
	rounds := 40
	if testing.Short() {
		rounds = 5
	}
	for round := 0; round < rounds; round++ {
		path := filepath.Join(t.TempDir(), "v.db")
		var wg sync.WaitGroup
		errs := make([]error, 8)
		stores := make([]*Store, len(errs))
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stores[i], errs[i] = Open(ctx, path, Options{BusyTimeout: 20 * time.Second})
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, open %d: %v", round, i, err)
			}
		}
		v, err := stores[0].SchemaVersion(ctx)
		if err != nil || v != latestSchema(t) {
			t.Fatalf("version %d, %v", v, err)
		}
		for _, s := range stores {
			_ = s.Close()
		}
	}
}

func TestPublicKeyTypesCannotHoldPrivateKeys(t *testing.T) {
	// The store's key type is made of crypto.VerifyingKey and crypto.Recipient.
	// Their parsers refuse private material, which is what the store relies on.
	_, _, id := newTestKeys(t)
	secret, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	if _, err := crypto.ParseRecipient(string(secret)); err == nil {
		t.Fatal("an identity was accepted as a recipient")
	}
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	raw, err := sk.Export()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	if _, err := crypto.ParseVerifyingKey(raw); err == nil {
		t.Fatal("a signing key was accepted as a verifying key")
	}
}

// holdRead keeps a read transaction open on the file, which stops another
// connection from changing the journal mode, until release is called.
func holdRead(t *testing.T, path string) (release func()) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM items").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return func() { _ = tx.Rollback(); _ = db.Close() }
}

// While another connection reads, switching to write-ahead logging has to wait
// (SQLite's own busy handler does the waiting here). enableWAL must succeed once
// the other connection lets go, give up after the timeout, and stop when the
// context does. The "answered busy at once" case is covered by TestIsBusy and
// by the concurrent open above.
func TestEnableWALWaitsForOtherConnectionsUntilTheTimeout(t *testing.T) {
	ctx := context.Background()
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	newRollbackJournalStore := func(t *testing.T) (*Store, string) {
		path := filepath.Join(t.TempDir(), "v.db")
		db := openRaw(t, path)
		if err := migrate(ctx, db, all); err != nil {
			t.Fatal(err)
		}
		var mode string
		if err := db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode == "wal" {
			t.Fatalf("expected a file that is not yet in WAL mode, got %q, %v", mode, err)
		}
		return &Store{db: db}, path
	}

	t.Run("the other connection lets go in time", func(t *testing.T) {
		s, path := newRollbackJournalStore(t)
		release := holdRead(t, path)
		time.AfterFunc(150*time.Millisecond, release)
		if err := s.enableWAL(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		var mode string
		if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
			t.Fatalf("journal mode %q, %v", mode, err)
		}
	})

	t.Run("the other connection never lets go", func(t *testing.T) {
		s, path := newRollbackJournalStore(t)
		release := holdRead(t, path)
		defer release()
		start := time.Now()
		err := s.enableWAL(ctx, 300*time.Millisecond)
		if err == nil {
			t.Fatal("no error although the file was in use the whole time")
		}
		if took := time.Since(start); took < 300*time.Millisecond || took > 10*time.Second {
			t.Fatalf("gave up after %v, want about the 300ms timeout", took)
		}
	})

	t.Run("a cancelled context stops the wait", func(t *testing.T) {
		s, path := newRollbackJournalStore(t)
		release := holdRead(t, path)
		defer release()
		cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		if err := s.enableWAL(cctx, time.Minute); err == nil || time.Since(start) > 10*time.Second {
			t.Fatalf("got %v after %v", err, time.Since(start))
		}
	})
}

// The immediate "busy" answer is what two connections that both hold a read
// lock and both want to write get from SQLite: waiting would be a deadlock.
func TestIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	a, b := open(), open()
	if _, err := a.Exec("CREATE TABLE t (x INTEGER) STRICT"); err != nil {
		t.Fatal(err)
	}
	ta, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ta.Rollback() }()
	tb, err := b.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tb.Rollback() }()
	var n int
	for _, tx := range []*sql.Tx{ta, tb} {
		if err := tx.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ta.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	_, err = tb.Exec("INSERT INTO t VALUES (2)")
	if err == nil || !isBusy(err) {
		t.Fatalf("expected a busy error, got %v", err)
	}
	if isBusy(nil) || isBusy(errors.New("database is locked")) || isBusy(ErrNotAVault) {
		t.Fatal("something that is not a busy error was taken for one")
	}
	// A constraint error is not a busy error.
	if _, err := ta.Exec("INSERT INTO t VALUES ('text')"); err == nil || isBusy(err) {
		t.Fatalf("a type error was taken for a busy error: %v", err)
	}
}
