package keychaintest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/keychain"
)

// Conformance checks that a keychain behaves as [keychain.Keychain] says, so that
// the fake that tests use and the adapter for the real thing agree. fresh must
// return an empty keychain each time it is called.
func Conformance(t *testing.T, fresh func(t *testing.T) keychain.Keychain) {
	t.Helper()
	ctx := context.Background()
	const account = "owner-keys-0123456789abcdef0123456789abcdef"
	const value = "test-value-not-a-real-secret"

	t.Run("a value kept can be read back exactly", func(t *testing.T) {
		kc := fresh(t)
		if err := kc.Set(ctx, account, value); err != nil {
			t.Fatal(err)
		}
		got, err := kc.Get(ctx, account)
		if err != nil || got != value {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("a value of the length q-coffer writes survives", func(t *testing.T) {
		kc := fresh(t)
		long := strings.Repeat("Ab1-", 19) + "x" // 77 characters, like an identity
		if err := kc.Set(ctx, account, long); err != nil {
			t.Fatal(err)
		}
		if got, err := kc.Get(ctx, account); err != nil || got != long {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("an entry that is not there is not found", func(t *testing.T) {
		kc := fresh(t)
		if _, err := kc.Get(ctx, account); !errors.Is(err, keychain.ErrNotFound) {
			t.Fatalf("Get: %v", err)
		}
		if err := kc.Delete(ctx, account); !errors.Is(err, keychain.ErrNotFound) {
			t.Fatalf("Delete: %v", err)
		}
	})
	t.Run("an entry is never replaced", func(t *testing.T) {
		kc := fresh(t)
		if err := kc.Set(ctx, account, value); err != nil {
			t.Fatal(err)
		}
		if err := kc.Set(ctx, account, "another-value"); !errors.Is(err, keychain.ErrExists) {
			t.Fatalf("a second Set: %v", err)
		}
		if got, err := kc.Get(ctx, account); err != nil || got != value {
			t.Fatalf("the entry changed: %q, %v", got, err)
		}
	})
	t.Run("a deleted entry is gone and can be made again", func(t *testing.T) {
		kc := fresh(t)
		if err := kc.Set(ctx, account, value); err != nil {
			t.Fatal(err)
		}
		if err := kc.Delete(ctx, account); err != nil {
			t.Fatal(err)
		}
		if _, err := kc.Get(ctx, account); !errors.Is(err, keychain.ErrNotFound) {
			t.Fatalf("Get after Delete: %v", err)
		}
		if err := kc.Set(ctx, account, "again"); err != nil {
			t.Fatalf("Set after Delete: %v", err)
		}
	})
	t.Run("accounts are kept apart", func(t *testing.T) {
		kc := fresh(t)
		other := "owner-keys-ffffffffffffffffffffffffffffffff"
		if err := kc.Set(ctx, account, "one"); err != nil {
			t.Fatal(err)
		}
		if err := kc.Set(ctx, other, "two"); err != nil {
			t.Fatal(err)
		}
		if got, _ := kc.Get(ctx, account); got != "one" {
			t.Fatalf("got %q", got)
		}
		if got, _ := kc.Get(ctx, other); got != "two" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("an entry q-coffer never writes is refused and not repeated", func(t *testing.T) {
		kc := fresh(t)
		for _, bad := range []string{"", "Upper", "has space", "semi;colon", "quote'", "new\nline", "dot.dot", strings.Repeat("a", 129), "ü"} {
			err := kc.Set(ctx, bad, value)
			if !errors.Is(err, keychain.ErrBadEntry) {
				t.Errorf("account %q: %v", bad, err)
			} else if bad != "" && strings.Contains(err.Error(), bad) {
				t.Errorf("the error repeats the account %q", bad)
			}
			if _, err := kc.Get(ctx, bad); !errors.Is(err, keychain.ErrBadEntry) {
				t.Errorf("Get %q: %v", bad, err)
			}
			if err := kc.Delete(ctx, bad); !errors.Is(err, keychain.ErrBadEntry) {
				t.Errorf("Delete %q: %v", bad, err)
			}
		}
		for _, bad := range []string{"", "new\nline", "tab\tbed", "nul\x00byte", "high\x7f", "ü", strings.Repeat("v", 1025)} {
			err := kc.Set(ctx, account, bad)
			if !errors.Is(err, keychain.ErrBadEntry) {
				t.Errorf("value %q: %v", bad, err)
			} else if len(bad) > 3 && strings.Contains(err.Error(), bad) {
				t.Errorf("the error repeats the value")
			}
		}
		if _, err := kc.Get(ctx, account); !errors.Is(err, keychain.ErrNotFound) {
			t.Errorf("something was kept under a refused value: %v", err)
		}
	})
	t.Run("a context that has ended is answered at once and changes nothing", func(t *testing.T) {
		kc := fresh(t)
		done, cancel := context.WithCancel(ctx)
		cancel()
		start := time.Now()
		if err := kc.Set(done, account, value); !errors.Is(err, context.Canceled) {
			t.Fatalf("Set: %v", err)
		}
		if _, err := kc.Get(done, account); !errors.Is(err, context.Canceled) {
			t.Fatalf("Get: %v", err)
		}
		if err := kc.Delete(done, account); !errors.Is(err, context.Canceled) {
			t.Fatalf("Delete: %v", err)
		}
		if time.Since(start) > time.Second {
			t.Fatal("a call with an ended context waited")
		}
		if _, err := kc.Get(ctx, account); !errors.Is(err, keychain.ErrNotFound) {
			t.Fatalf("a call with an ended context kept something: %v", err)
		}
	})
}
