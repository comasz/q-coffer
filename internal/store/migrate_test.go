package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestRealMigrationsAreNumberedWithoutGaps(t *testing.T) {
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("no migrations")
	}
	for i, m := range all {
		if m.version != i+1 {
			t.Errorf("migration %d has version %d", i+1, m.version)
		}
		if strings.TrimSpace(m.sql) == "" {
			t.Errorf("migration %d is empty", m.version)
		}
	}
	// A migration may not set the version or the application id itself: the
	// runner does, in the same transaction.
	for _, m := range all {
		low := strings.ToLower(m.sql)
		for _, bad := range []string{"user_version", "application_id", "pragma", "begin", "commit", "rollback"} {
			if strings.Contains(low, bad) {
				t.Errorf("migration %d contains %q: the runner owns transactions and versions", m.version, bad)
			}
		}
	}
}

func TestMigrationNamesAreChecked(t *testing.T) {
	file := func(name string) fstest.MapFS {
		return fstest.MapFS{"migrations/" + name: {Data: []byte("CREATE TABLE a (x INTEGER) STRICT;")}}
	}
	for _, name := range []string{"1_init.sql", "0001init.sql", "0001_.sql", "0000_init.sql", "+001_init.sql", "000a_init.sql", "0001_init.txt", "00001_init.sql", "init.sql"} {
		if _, err := parseMigrations(file(name)); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	if _, err := parseMigrations(file("0001_init.sql")); err != nil {
		t.Errorf("a good name was refused: %v", err)
	}
	gap := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("SELECT 1;")},
		"migrations/0003_c.sql": {Data: []byte("SELECT 1;")},
	}
	if _, err := parseMigrations(gap); err == nil {
		t.Error("a gap in the numbering was accepted")
	}
	dup := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("SELECT 1;")},
		"migrations/0001_b.sql": {Data: []byte("SELECT 1;")},
	}
	if _, err := parseMigrations(dup); err == nil {
		t.Error("two migrations with the same number were accepted")
	}
	late := fstest.MapFS{"migrations/0002_a.sql": {Data: []byte("SELECT 1;")}}
	if _, err := parseMigrations(late); err == nil {
		t.Error("numbering that does not start at 1 was accepted")
	}
	dir := fstest.MapFS{"migrations/0001_a.sql/x": {Data: []byte("SELECT 1;")}}
	if _, err := parseMigrations(dir); err == nil {
		t.Error("a folder named like a migration was accepted")
	}
}

// openRaw opens a connection set up like the store's, without migrating.
func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	abs, err := prepareFile(path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dsn(abs, testOpts))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// dump lists the schema as SQLite stores it, in a fixed order.
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT type, name, coalesce(sql, '') FROM sqlite_master ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var b strings.Builder
	for rows.Next() {
		var a, n, s string
		if err := rows.Scan(&a, &n, &s); err != nil {
			t.Fatal(err)
		}
		b.WriteString(a + " " + n + " " + s + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Upgrading step by step from any older version must give exactly the schema of
// a new vault: with real migrations today, and with any added later.
func TestUpgradeFromEveryOlderVersionEqualsAFreshVault(t *testing.T) {
	ctx := context.Background()
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	fresh := openRaw(t, filepath.Join(t.TempDir(), "fresh.db"))
	if err := migrate(ctx, fresh, all); err != nil {
		t.Fatal(err)
	}
	want := dump(t, fresh)
	for n := 1; n < len(all); n++ {
		db := openRaw(t, filepath.Join(t.TempDir(), "old.db"))
		if err := migrate(ctx, db, all[:n]); err != nil {
			t.Fatal(err)
		}
		if err := migrate(ctx, db, all); err != nil {
			t.Fatalf("upgrade from version %d: %v", n, err)
		}
		if got := dump(t, db); got != want {
			t.Errorf("upgrade from version %d gives a different schema:\n%s\nwant\n%s", n, got, want)
		}
	}
	// Running again changes nothing.
	if err := migrate(ctx, fresh, all); err != nil {
		t.Fatal(err)
	}
	if dump(t, fresh) != want {
		t.Fatal("a second run changed the schema")
	}
}

func TestMigrationsKeepDataAndAFailedOneChangesNothing(t *testing.T) {
	ctx := context.Background()
	db := openRaw(t, filepath.Join(t.TempDir(), "v.db"))
	m1 := migration{1, "first", `CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB) STRICT;`}
	m2 := migration{2, "add", `ALTER TABLE t ADD COLUMN w INTEGER;`}
	bad := migration{2, "broken", `CREATE TABLE half (x INTEGER) STRICT; INSERT INTO t (id, nonexistent) VALUES (1, 2);`}
	if err := migrate(ctx, db, []migration{m1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO t (id, v) VALUES (7, x'0102')`); err != nil {
		t.Fatal(err)
	}
	before := dump(t, db)
	err := migrate(ctx, db, []migration{m1, bad})
	if err == nil || !strings.Contains(err.Error(), "0002_broken") {
		t.Fatalf("a broken migration gave %v", err)
	}
	if dump(t, db) != before {
		t.Error("a failed migration left part of itself behind")
	}
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Fatalf("version %d after a failed upgrade, %v", v, err)
	}
	if err := migrate(ctx, db, []migration{m1, m2}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err := db.QueryRow(`SELECT v FROM t WHERE id = 7`).Scan(&got); err != nil || len(got) != 2 {
		t.Fatalf("data lost in the upgrade: %v %v", got, err)
	}
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 2 {
		t.Fatalf("version %d, %v", v, err)
	}
}

func TestMigrateRefusesToSkipAVersion(t *testing.T) {
	ctx := context.Background()
	db := openRaw(t, filepath.Join(t.TempDir(), "v.db"))
	m1 := migration{1, "a", `CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT;`}
	m3 := migration{3, "c", `CREATE TABLE u (id INTEGER PRIMARY KEY) STRICT;`}
	err := migrate(ctx, db, []migration{m1, m3})
	if err == nil {
		t.Fatal("version 2 was skipped")
	}
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Fatalf("version %d, %v", v, err)
	}
}
