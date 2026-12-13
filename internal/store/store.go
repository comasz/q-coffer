package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"modernc.org/sqlite" // the pure Go SQLite driver; it registers itself as "sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Options are the settings the store needs. Nothing here has a default of its
// own: the caller passes the values from the settings file.
type Options struct {
	// BusyTimeout is how long a call waits for a lock held by another
	// connection (settings: store.busy_timeout). It must be at least a
	// millisecond.
	BusyTimeout time.Duration
}

// Store is an open vault database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens the vault database at path, creating the file (mode 0600) and the
// folder (mode 0700) if they are missing, and upgrades its schema. A file that
// is not a q-coffer vault, or that a newer q-coffer wrote, is refused before
// anything in it is changed.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	if opts.BusyTimeout < time.Millisecond {
		return nil, errors.New("store: the busy timeout must be at least one millisecond")
	}
	all, err := loadMigrations()
	if err != nil {
		return nil, err
	}
	abs, err := prepareFile(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn(abs, opts))
	if err != nil {
		return nil, fmt.Errorf("could not open the vault database: %w", err)
	}
	s := &Store{db: db}
	if err := s.start(ctx, all, opts); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) start(ctx context.Context, all []migration, opts Options) error {
	if err := migrate(ctx, s.db, all); err != nil {
		return err
	}
	// The journal mode is stored in the file, so it is set only after the file
	// is known to be a vault: setting it first would change somebody else's
	// database. Write-ahead logging lets readers work during a write.
	return s.enableWAL(ctx, opts.BusyTimeout)
}

// enableWAL turns write-ahead logging on. Changing the mode needs the file to
// itself for a moment. SQLite waits for the busy timeout when it can, but when
// two connections each hold a read lock and both want more it answers "busy" at
// once, because waiting would be a deadlock. That happens when several
// processes open a new vault together, so the mode is looked at first (it stays
// on once set, so only the first opener has any work) and a busy answer is
// retried until the busy timeout has passed.
func (s *Store) enableWAL(ctx context.Context, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		var mode string
		err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode)
		if err == nil && mode != "wal" {
			err = s.db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode)
		}
		if err == nil {
			if mode != "wal" {
				return fmt.Errorf("could not turn on write-ahead logging (the database answered %q)", mode)
			}
			return nil
		}
		if !isBusy(err) || !time.Now().Before(deadline) {
			return fmt.Errorf("could not set up the vault database: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// isBusy reports whether err is SQLite saying another connection holds a lock.
func isBusy(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	primary := e.Code() & 0xff // the low byte is the result code, the rest says which kind
	return primary == sqlite3.SQLITE_BUSY || primary == sqlite3.SQLITE_LOCKED
}

// Close closes the database. Pending writes are already on disk.
func (s *Store) Close() error { return s.db.Close() }

// SchemaVersion is the number of the newest migration applied to the database.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	return userVersion(ctx, s.db)
}

// prepareFile makes the folder and the file with private permissions, and
// returns the absolute path. SQLite gives its -wal and -shm files the mode of
// the main file, so one chmod covers all three.
func prepareFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("store: no database path given")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("could not find the vault database: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return "", fmt.Errorf("could not create the vault folder: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // the owner chose this path
	if err != nil {
		return "", fmt.Errorf("could not create the vault database: %w", err)
	}
	defer f.Close() //nolint:errcheck // nothing was written
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("could not read the vault database: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a file", abs)
	}
	// An older file may have been made with looser permissions (a restored
	// backup, say): tighten it. Windows has no such modes.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return "", fmt.Errorf("could not make the vault database private: %w", err)
		}
	}
	return abs, nil
}

// dsn builds the connection string. The pragmas are set on every connection
// the pool opens. The path goes through url.URL so that a ? or # in a folder
// name cannot add a setting of its own.
func dsn(abs string, opts Options) string {
	p := filepath.ToSlash(abs)
	if len(p) > 0 && p[0] != '/' { // C:/Users/... on Windows
		p = "/" + p
	}
	q := url.Values{}
	for _, pragma := range []string{
		"foreign_keys(1)",
		"busy_timeout(" + strconv.FormatInt(opts.BusyTimeout.Milliseconds(), 10) + ")",
		"synchronous(FULL)",   // a finished write survives a power cut
		"secure_delete(ON)",   // deleted ciphertext is overwritten, not left in free pages
		"trusted_schema(OFF)", // a database file cannot make us run its functions
	} {
		q.Add("_pragma", pragma)
	}
	// Every transaction takes the write lock when it starts, so two writers
	// wait for each other instead of failing halfway with "database is locked".
	q.Set("_txlock", "immediate")
	u := url.URL{Scheme: "file", Path: p, RawQuery: q.Encode()}
	return u.String()
}
