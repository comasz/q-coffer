package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

var testOpts = Options{BusyTimeout: 2 * time.Second}

// openTemp opens a fresh vault database in a temporary folder.
func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault", "vault.db")
	s, err := Open(context.Background(), path, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func testID(n byte) ID {
	var id ID
	for i := range id {
		id[i] = n + byte(i)
	}
	return id
}

// newTestKeys makes a signing key and a recipient. Both are generated at test
// time, so no key is committed.
func newTestKeys(t *testing.T) (crypto.VerifyingKey, crypto.Recipient, *crypto.Identity) {
	t.Helper()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sk.Destroy)
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Destroy)
	return sk.VerifyingKey(), id.Recipient(), id
}

// latestSchema is the number of the newest migration, which is the schema
// version of a vault that is up to date.
func latestSchema(t testing.TB) int {
	t.Helper()
	all, err := loadMigrations()
	if err != nil || len(all) == 0 {
		t.Fatalf("migrations: %v", err)
	}
	return all[len(all)-1].version
}
