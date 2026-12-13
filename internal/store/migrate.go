package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

// applicationID is written into every vault database (SQLite's application_id
// header field) so that q-coffer can tell its own files from any other
// database. It is "qCof" in ASCII.
const applicationID = 0x71436F66

//go:embed migrations/*.sql
var migrationFS embed.FS

// migration is one numbered schema change.
type migration struct {
	version int
	name    string
	sql     string
}

// loadMigrations reads the embedded migrations. Their names are NNNN_name.sql,
// the numbers start at 1 and have no gaps, so the order is never in doubt.
func loadMigrations() ([]migration, error) { return parseMigrations(migrationFS) }

func parseMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, "migrations")
	if err != nil {
		return nil, err
	}
	var all []migration
	for _, e := range entries {
		num, name, ok := strings.Cut(strings.TrimSuffix(e.Name(), ".sql"), "_")
		if !ok || e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") || name == "" || !isFourDigits(num) {
			return nil, fmt.Errorf("migration file %q is not named NNNN_name.sql", e.Name())
		}
		v, _ := strconv.Atoi(num) // four digits: cannot fail
		if v < 1 {
			return nil, fmt.Errorf("migration file %q: numbering starts at 0001", e.Name())
		}
		body, err := fs.ReadFile(fsys, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		all = append(all, migration{version: v, name: name, sql: string(body)})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].version < all[j].version })
	for i, m := range all {
		if m.version != i+1 {
			return nil, fmt.Errorf("migrations must be numbered 1, 2, 3 without gaps: %q is at position %d", m.name, i+1)
		}
	}
	return all, nil
}

func isFourDigits(s string) bool {
	if len(s) != 4 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// migrate brings the database to the newest schema. Each migration runs in its
// own transaction together with the bump of the version, so the database is
// always at a whole version, and two processes opening the same file at once
// cannot both apply one (the second sees the new version and skips it).
func migrate(ctx context.Context, db *sql.DB, all []migration) error {
	latest := len(all)
	// There is no look before the first transaction on purpose: the checks read
	// three things (application id, version, tables), and another process can
	// finish its first upgrade between two of those reads, which would make a
	// new vault look like somebody else's file. Inside a transaction that takes
	// the write lock when it starts, the three reads agree. A foreign or newer
	// file is still found before anything is written, because every transaction
	// begins with the check, and a transaction that wrote nothing changes
	// nothing.
	for _, m := range all {
		if err := applyOne(ctx, db, m, latest); err != nil {
			return err
		}
	}
	return nil
}

func applyOne(ctx context.Context, db *sql.DB, m migration, latest int) error {
	tx, err := db.BeginTx(ctx, nil) // the driver begins immediately: see Open
	if err != nil {
		if isNotADatabase(err) {
			return ErrNotAVault
		}
		return fmt.Errorf("could not start a database upgrade: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Read again inside the transaction: another process may have got here first.
	if err := checkOurs(ctx, tx, latest); err != nil {
		return err
	}
	have, err := userVersion(ctx, tx)
	if err != nil {
		return err
	}
	if have >= m.version {
		return nil
	}
	if have != m.version-1 {
		return fmt.Errorf("%w: the vault is at schema version %d and cannot jump to %d", ErrCorrupt, have, m.version)
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return fmt.Errorf("database upgrade %04d_%s failed: %w", m.version, m.name, err)
	}
	// Pragmas cannot take parameters; both numbers come from this program.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database upgrade %04d_%s could not be saved: %w", m.version, m.name, err)
	}
	return nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func userVersion(ctx context.Context, q queryer) (int, error) {
	var v int
	if err := q.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("could not read the vault version: %w", err)
	}
	return v, nil
}

// checkOurs refuses a database that q-coffer did not create or that a newer
// q-coffer has upgraded. A brand new file (no tables, no version) is ours to
// fill.
func checkOurs(ctx context.Context, q queryer, latest int) error {
	var app int64
	if err := q.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		if isNotADatabase(err) {
			return ErrNotAVault
		}
		return fmt.Errorf("could not read the vault file: %w", err)
	}
	have, err := userVersion(ctx, q)
	if err != nil {
		return err
	}
	if app == 0 && have == 0 {
		var objects int
		if err := q.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&objects); err != nil {
			return fmt.Errorf("could not read the vault file: %w", err)
		}
		if objects > 0 {
			return ErrNotAVault
		}
		return nil
	}
	if app != applicationID {
		return ErrNotAVault
	}
	if have > latest {
		return fmt.Errorf("%w (schema %d, this version knows %d)", ErrNewerVault, have, latest)
	}
	return nil
}

func isNotADatabase(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "file is not a database") || strings.Contains(msg, "(26)")
}
