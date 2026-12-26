package keychaintest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/comasz/q-coffer/internal/keychain"
)

func TestTheFakeIsAKeychain(t *testing.T) {
	Conformance(t, func(*testing.T) keychain.Keychain { return New() })
}

const acct = "owner-keys-0123456789abcdef0123456789abcdef"

func TestABeforeHookAnswersInPlaceOfTheCall(t *testing.T) {
	f := New()
	boom := errors.New("test-keychain-is-locked")
	f.Before = func(_ context.Context, op Op, _ string) error {
		if op == OpSet {
			return boom
		}
		return nil
	}
	if err := f.Set(context.Background(), acct, "v"); !errors.Is(err, boom) {
		t.Fatalf("Set: %v", err)
	}
	if len(f.Entries()) != 0 {
		t.Fatal("a call that the hook refused took effect")
	}
	if _, err := f.Get(context.Background(), acct); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("Get: %v", err)
	}
}

func TestAnAfterHookReportsAFailureOfACallThatTookEffect(t *testing.T) {
	f := New()
	late := errors.New("test-answer-came-too-late")
	f.After = func(op Op, _ string) error {
		if op == OpSet {
			return late
		}
		return nil
	}
	if err := f.Set(context.Background(), acct, "v"); !errors.Is(err, late) {
		t.Fatalf("Set: %v", err)
	}
	if got := f.Entries()[acct]; got != "v" {
		t.Fatalf("the call that reported failure did not take effect: %q", got)
	}
}

func TestFailAndUnavailableAreSeparateAndCanBeUndone(t *testing.T) {
	f := New()
	boom := errors.New("test-denied")
	f.Fail(OpGet, boom)
	if err := f.Set(context.Background(), acct, "v"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, err := f.Get(context.Background(), acct); !errors.Is(err, boom) {
		t.Fatalf("Get: %v", err)
	}
	f.Fail(OpGet, nil)
	if got, err := f.Get(context.Background(), acct); err != nil || got != "v" {
		t.Fatalf("Get after the fault was taken away: %q %v", got, err)
	}
	f.Unavailable()
	for name, err := range map[string]error{
		"Set":    f.Set(context.Background(), acct+"x", "v"),
		"Delete": f.Delete(context.Background(), acct),
	} {
		if !errors.Is(err, keychain.ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheFakeCountsCallsButNotWhatATestPutsInOrTakesOut(t *testing.T) {
	f := New()
	f.Put(acct, "v")
	f.Remove(acct)
	if len(f.Calls()) != 0 {
		t.Fatalf("Put and Remove were counted as calls: %v", f.Calls())
	}
	_ = f.Set(context.Background(), acct, "v")
	_, _ = f.Get(context.Background(), acct)
	_ = f.Delete(context.Background(), acct)
	want := []string{"set " + acct, "get " + acct, "delete " + acct}
	got := f.Calls()
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("calls %v, want %v", got, want)
	}
	f.Put("zz-two", "2")
	f.Put("aa-one", "1")
	if a := f.Accounts(); len(a) != 2 || a[0] != "aa-one" || a[1] != "zz-two" {
		t.Fatalf("accounts %v", a)
	}
	// The copy that Entries gives is a copy.
	e := f.Entries()
	e["aa-one"] = "changed"
	if f.Entries()["aa-one"] != "1" {
		t.Fatal("Entries gave the keychain's own map")
	}
}

func TestOneAccountIsKeptByExactlyOneOfManyRacingCalls(t *testing.T) {
	f := New()
	var won, lost atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			switch err := f.Set(context.Background(), acct, "v"); {
			case err == nil:
				won.Add(1)
			case errors.Is(err, keychain.ErrExists):
				lost.Add(1)
			default:
				t.Errorf("Set: %v", err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || lost.Load() != 31 {
		t.Fatalf("won %d, lost %d", won.Load(), lost.Load())
	}
}
