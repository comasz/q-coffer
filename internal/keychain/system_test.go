package keychain_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
	"github.com/zalando/go-keyring"

	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
)

const acct = "owner-keys-0123456789abcdef0123456789abcdef"

var (
	desktop = keychain.Machine{GOOS: "linux", UID: 1000, Env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/test/bus"}}
	bg      = context.Background()
)

// TestTheAdapterIsAKeychain runs the same checks as the fake's against the
// adapter, over the library's own in-memory mock: no real keychain is touched.
func TestTheAdapterIsAKeychain(t *testing.T) {
	keychaintest.Conformance(t, func(t *testing.T) keychain.Keychain {
		t.Helper()
		keyring.MockInit()
		return keychain.NewFor(keychain.Library, time.Minute, desktop)
	})
}

func TestTheAdapterNeverReachesTheRealKeychainFromATest(t *testing.T) {
	keyring.MockInit()
	kc := keychain.System(time.Minute)
	if err := kc.Set(bg, acct, "test-value-not-a-real-secret"); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Set: %v", err)
	}
	if _, err := kc.Get(bg, acct); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Get: %v", err)
	}
	if err := kc.Delete(bg, acct); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Delete: %v", err)
	}
	// Whatever the library would have been asked, the mock saw nothing.
	if _, err := keyring.Get(keychain.Service, acct); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("the library was reached: %v", err)
	}
}

func TestAnEntryIsKeptUnderTheQCofferService(t *testing.T) {
	keyring.MockInit()
	kc := keychain.NewFor(keychain.Library, time.Minute, desktop)
	if err := kc.Set(bg, acct, "test-value-not-a-real-secret"); err != nil {
		t.Fatal(err)
	}
	if got, err := keyring.Get("q-coffer", acct); err != nil || got != "test-value-not-a-real-secret" {
		t.Fatalf("the entry is not under the service q-coffer: %q %v", got, err)
	}
}

// failing is a library whose three calls answer err, and count themselves.
func failing(err error, calls *atomic.Int32) keychain.Stub {
	return keychain.Stub{
		Get: func(string, string) (string, error) { calls.Add(1); return "", err },
		Set: func(string, string, string) error { calls.Add(1); return err },
		Del: func(string, string) error { calls.Add(1); return err },
	}
}

func TestOnlyAMissingKeychainIsUnavailable(t *testing.T) {
	locked := &dbus.Error{Name: "org.freedesktop.Secret.Error.IsLocked"}
	var noService error = dbus.NewError("org.freedesktop.DBus.Error.ServiceUnknown", nil) // what the library returns: a pointer
	for _, c := range []struct {
		name        string
		err         error
		unavailable bool
		notFound    bool
		badEntry    bool
	}{
		{name: "an entry that is not there", err: keyring.ErrNotFound, notFound: true},
		{name: "the same, wrapped", err: fmt.Errorf("lookup: %w", keyring.ErrNotFound), notFound: true},
		{name: "a system with no keychain", err: keyring.ErrUnsupportedPlatform, unavailable: true},
		{name: "no keyring program on the bus (pointer)", err: &dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}, unavailable: true},
		{name: "no keyring program on the bus (value)", err: dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}, unavailable: true},
		{name: "a name nobody owns", err: &dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"}, unavailable: true},
		{name: "no keyring program, wrapped", err: fmt.Errorf("open: %w", noService), unavailable: true},
		{name: "a value too long", err: keyring.ErrSetDataTooBig, badEntry: true},
		// A keychain that is there and says no is never "unavailable": that would
		// let a caller keep a key in a file because the owner's keychain is locked.
		{name: "a locked keychain", err: locked},
		{name: "a keychain that was denied", err: errors.New("test: exit status 51")},
		{name: "another bus error", err: &dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}},
		{name: "a dialled bus that is gone", err: errors.New("dial unix /test/bus: connect: no such file or directory")},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			kc := keychain.NewFor(failing(c.err, &calls), time.Minute, desktop)
			for op, err := range map[string]error{
				"Get":    func() error { _, err := kc.Get(bg, acct); return err }(),
				"Delete": kc.Delete(bg, acct),
			} {
				if got := errors.Is(err, keychain.ErrUnavailable); got != c.unavailable {
					t.Errorf("%s: unavailable is %v: %v", op, got, err)
				}
				if got := errors.Is(err, keychain.ErrNotFound); got != c.notFound {
					t.Errorf("%s: not found is %v: %v", op, got, err)
				}
				if got := errors.Is(err, keychain.ErrBadEntry); got != c.badEntry {
					t.Errorf("%s: bad entry is %v: %v", op, got, err)
				}
				if err == nil {
					t.Errorf("%s: no error", op)
				}
			}
		})
	}
}

func TestAnErrorFromTheLibraryIsKeptAsTheCauseOfAKeychainThatSaysNo(t *testing.T) {
	cause := errors.New("test-library-said-no")
	var calls atomic.Int32
	kc := keychain.NewFor(failing(cause, &calls), time.Minute, desktop)
	_, err := kc.Get(bg, acct)
	if !errors.Is(err, cause) {
		t.Fatalf("the cause is lost: %v", err)
	}
}

func TestSetNeverWritesWhenItCannotTellWhetherTheEntryIsThere(t *testing.T) {
	var sets atomic.Int32
	locked := errors.New("test-keychain-is-locked")
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { return "", locked },
		Set: func(string, string, string) error { sets.Add(1); return nil },
		Del: func(string, string) error { return nil },
	}, time.Minute, desktop)
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, locked) {
		t.Fatalf("Set: %v", err)
	}
	if sets.Load() != 0 {
		t.Fatal("an entry was written although the keychain could not say whether one was there")
	}
}

func TestSetLeavesAnEntryThatIsThere(t *testing.T) {
	var sets atomic.Int32
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { return "the-key-that-is-there", nil },
		Set: func(string, string, string) error { sets.Add(1); return nil },
		Del: func(string, string) error { return nil },
	}, time.Minute, desktop)
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, keychain.ErrExists) {
		t.Fatalf("Set: %v", err)
	}
	if sets.Load() != 0 {
		t.Fatal("the library was asked to replace an entry")
	}
}

func TestACallThatHangsEndsWithATimeoutAndALateAnswerIsHarmless(t *testing.T) {
	release := make(chan struct{})
	finished := make(chan struct{})
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) {
			<-release
			defer close(finished)
			return "late", nil
		},
		Set: func(string, string, string) error { return nil },
		Del: func(string, string) error { return nil },
	}, 50*time.Millisecond, desktop)
	start := time.Now()
	_, err := kc.Get(bg, acct)
	if !errors.Is(err, keychain.ErrTimeout) {
		t.Fatalf("Get: %v", err)
	}
	if d := time.Since(start); d < 40*time.Millisecond || d > 5*time.Second {
		t.Fatalf("the call took %v for a timeout of 50ms", d)
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the call never finished")
	}
}

func TestAContextThatEndsDuringACallEndsTheCall(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { <-release; return "", nil },
		Set: func(string, string, string) error { return nil },
		Del: func(string, string) error { return nil },
	}, time.Minute, desktop)
	ctx, cancel := context.WithCancel(bg)
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := kc.Get(ctx, acct); !errors.Is(err, context.Canceled) || errors.Is(err, keychain.ErrTimeout) {
		t.Fatalf("Get: %v", err)
	}
}

func TestAZeroTimeoutIsTheDefaultAndNotNoTime(t *testing.T) {
	keyring.MockInit()
	for _, d := range []time.Duration{0, -time.Second} {
		kc := keychain.NewFor(keychain.Library, d, desktop)
		if err := kc.Set(bg, acct, "v"); err != nil {
			t.Fatalf("timeout %v: %v", d, err)
		}
		if err := kc.Delete(bg, acct); err != nil {
			t.Fatalf("timeout %v: %v", d, err)
		}
	}
}

func TestASessionBusIsLookedForBeforeTheLibraryIsAsked(t *testing.T) {
	const bus = "/run/user/1000/bus"
	const session = "/run/user/1000/dbus-session"
	for _, c := range []struct {
		name    string
		goos    string
		env     map[string]string
		files   map[string]bool
		uid     int
		missing bool
	}{
		{name: "a server with no desktop", goos: "linux", uid: 1000, missing: true},
		{name: "an address is set", goos: "linux", uid: 1000, env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/test/bus"}},
		{name: "the library's own request to start one is not an address", goos: "linux", uid: 1000, env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "autolaunch:"}, missing: true},
		{name: "a login session left a socket", goos: "linux", uid: 1000, files: map[string]bool{bus: true}},
		{name: "a login session left an address file", goos: "linux", uid: 1000, files: map[string]bool{session: true}},
		{name: "a socket of another user", goos: "linux", uid: 1001, files: map[string]bool{bus: true}, missing: true},
		{name: "the user's own number is used", goos: "linux", uid: 1001, files: map[string]bool{"/run/user/1001/bus": true}},
		{name: "macOS has no bus and needs none", goos: "darwin", uid: 501},
		{name: "Windows has no bus and needs none", goos: "windows", uid: -1},
		{name: "another system without a desktop", goos: "freebsd", uid: 1000, missing: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := c.env
			files := c.files
			got := keychain.NoSessionBus(c.goos,
				func(k string) string { return env[k] },
				func(p string) bool { return files[p] }, c.uid)
			if got != c.missing {
				t.Fatalf("missing = %v, want %v", got, c.missing)
			}
		})
	}
}

func TestAMachineWithNoSessionIsUnavailableAndTheLibraryIsNotAsked(t *testing.T) {
	var calls atomic.Int32
	server := keychain.Machine{GOOS: "linux", UID: 1000}
	kc := keychain.NewFor(failing(errors.New("test-never-asked"), &calls), time.Minute, server)
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Set: %v", err)
	}
	if _, err := kc.Get(bg, acct); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Get: %v", err)
	}
	if err := kc.Delete(bg, acct); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("Delete: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("the library was asked %d times on a machine with no session (it would have run dbus-launch)", calls.Load())
	}
}

func TestTheValuesAndAccountsOfARefusedCallAreNotRepeated(t *testing.T) {
	kc := keychain.NewFor(keychain.Stub{}, time.Minute, desktop)
	const refused = "test-first-line\ntest-value-not-a-real-secret"
	err := kc.Set(bg, acct, refused)
	if !errors.Is(err, keychain.ErrBadEntry) || strings.Contains(err.Error(), "test-first-line") {
		t.Fatalf("Set: %v", err)
	}
}

func TestAccountsAndValuesAreCheckedByTheirOwnRules(t *testing.T) {
	for acc, want := range map[string]bool{
		"a": true, "owner-keys-0123": true, strings.Repeat("a", 128): true, strings.Repeat("a", 129): false,
		"": false, "A": false, "a b": false, "a_b": false, "a/b": false, "a.b": false, "é": false, "a\x00": false,
		"0": true, "-": true, "z": true, "`": false, "{": false, "/": false, ":": false, "@": false, "[": false,
	} {
		if got := keychain.ValidAccount(acc); got != want {
			t.Errorf("ValidAccount(%q) = %v", acc, got)
		}
	}
	for v, want := range map[string]bool{
		"a": true, " ": true, "~": true, strings.Repeat("v", 1024): true, strings.Repeat("v", 1025): false,
		"": false, "\x1f": false, "\x7f": false, "é": false, "a\nb": false, "\t": false,
	} {
		if got := keychain.ValidValue(v); got != want {
			t.Errorf("ValidValue(%q) = %v", v, got)
		}
	}
}

func TestACallWithAnEndedContextIsNeverMadeToTheLibrary(t *testing.T) {
	var calls atomic.Int32
	kc := keychain.NewFor(failing(errors.New("test-never-asked"), &calls), time.Minute, desktop)
	done, cancel := context.WithCancel(bg)
	cancel()
	if err := kc.Set(done, acct, "v"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Set: %v", err)
	}
	if _, err := kc.Get(done, acct); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get: %v", err)
	}
	if err := kc.Delete(done, acct); !errors.Is(err, context.Canceled) {
		t.Fatalf("Delete: %v", err)
	}
	// A call that was never started cannot land a moment later.
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("the library was called %d times for a context that had ended", calls.Load())
	}
}

func TestACallThatTookEffectAfterItWasGivenUpOnIsTakenBack(t *testing.T) {
	release := make(chan struct{})
	deleted := make(chan string, 4)
	var sets atomic.Int32
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { return "", keyring.ErrNotFound },
		Set: func(_, account, _ string) error { sets.Add(1); <-release; return nil },
		Del: func(_, account string) error { deleted <- account; return nil },
	}, 50*time.Millisecond, desktop)
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, keychain.ErrTimeout) {
		t.Fatalf("Set: %v", err)
	}
	select {
	case a := <-deleted:
		t.Fatalf("an entry was removed before the call had finished: %q", a)
	default:
	}
	close(release) // the owner unlocks the keychain at last, and the old Set lands
	select {
	case a := <-deleted:
		if a != acct {
			t.Fatalf("the entry removed is %q, not %q", a, acct)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a Set that landed after it was given up on left its entry behind")
	}
}

func TestACallThatFailedAfterItWasGivenUpOnHasNothingToTakeBack(t *testing.T) {
	release := make(chan struct{})
	var deletes atomic.Int32
	done := make(chan struct{})
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { return "", keyring.ErrNotFound },
		Set: func(string, string, string) error {
			<-release
			defer close(done)
			return errors.New("test-keychain-said-no")
		},
		Del: func(string, string) error { deletes.Add(1); return nil },
	}, 50*time.Millisecond, desktop)
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, keychain.ErrTimeout) {
		t.Fatalf("Set: %v", err)
	}
	close(release)
	<-done
	time.Sleep(50 * time.Millisecond)
	if deletes.Load() != 0 {
		t.Fatal("an entry was removed for a call that failed")
	}
}

func TestACallThatIsAnswerInTimeIsNeverTakenBack(t *testing.T) {
	var deletes atomic.Int32
	kc := keychain.NewFor(keychain.Stub{
		Get: func(string, string) (string, error) { return "", keyring.ErrNotFound },
		Set: func(string, string, string) error { return nil },
		Del: func(string, string) error { deletes.Add(1); return nil },
	}, time.Minute, desktop)
	for range 50 {
		if err := kc.Set(bg, acct+"x", "v"); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if deletes.Load() != 0 {
		t.Fatalf("%d entries were removed that were kept in time", deletes.Load())
	}
}

func TestTheGuardKnowsATestBinaryAndOnlyThat(t *testing.T) {
	if !keychain.UnderGoTest() {
		t.Fatal("this test binary is not known as one")
	}
	var calls atomic.Int32
	kc := keychain.ForTestingTheGuard(failing(errors.New("test-never-asked"), &calls))
	if err := kc.Set(bg, acct, "v"); !errors.Is(err, keychain.ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("the library was asked from a test binary")
	}
}
