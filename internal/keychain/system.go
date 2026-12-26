package keychain

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	dbus "github.com/godbus/dbus/v5"
	"github.com/zalando/go-keyring"
)

// DefaultTimeout is how long a call to the keychain is given when [System] is
// given no timeout. The settings always give one (keys.keychain_timeout), so
// this is only what a zero value means.
const DefaultTimeout = time.Minute

// backend is the library's three calls. It is a seam only so that a test can
// make the library answer in ways a real keychain does only now and then.
type backend interface {
	get(service, account string) (string, error)
	set(service, account, value string) error
	del(service, account string) error
}

// library is the go-keyring library: the macOS `security` tool, the Secret
// Service over D-Bus on Linux and the Windows Credential Manager. Nothing here
// uses cgo.
type library struct{}

func (library) get(service, account string) (string, error) { return keyring.Get(service, account) }
func (library) set(service, account, value string) error {
	return keyring.Set(service, account, value)
}
func (library) del(service, account string) error { return keyring.Delete(service, account) }

// system is the keychain of this computer, as [System] makes it.
type system struct {
	b       backend
	timeout time.Duration

	// What decides, on a system that has a Secret Service, whether there is a
	// session to talk to. They are fields so that a test can try any machine.
	goos   string
	getenv func(string) string
	exists func(string) bool
	uid    int

	// refuseInTests makes every call fail as "no keychain" inside a test binary,
	// so that a test that forgot to give itself a keychain cannot reach a real
	// one and its real account. The tests of this package turn it off to try
	// the adapter against a library that is a mock.
	refuseInTests bool
	underTest     func() bool
}

// System returns the keychain of this computer. Every call is given at most
// timeout (the owner may be asked to unlock the keychain, so this is generous;
// a zero timeout means [DefaultTimeout]). A test binary never reaches the real
// keychain through it: every call answers [ErrUnavailable].
func System(timeout time.Duration) Keychain {
	return &system{
		b: library{}, timeout: timeout, goos: runtime.GOOS,
		getenv: os.Getenv, exists: exists, uid: os.Getuid(),
		refuseInTests: true, underTest: underGoTest,
	}
}

// underGoTest reports whether this is a test binary: `go test` registers its
// "test." flags in every one it builds, and nothing else does. It is read from
// the flags, and not from the testing package, so that the program does not
// carry that package.
func underGoTest() bool { return flag.Lookup("test.v") != nil }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// noSessionBus reports whether this is a machine on which the Secret Service
// cannot be reached because it has no desktop session at all, as a server does:
// no address for the session bus and none of the places a login session leaves
// one. The D-Bus library would go looking for one by running `dbus-launch`,
// which can start a program that was never asked for, so the question is
// answered here before it is asked.
func noSessionBus(goos string, getenv func(string) string, exists func(string) bool, uid int) bool {
	if goos == "darwin" || goos == "windows" {
		return false // these keychains do not use a session bus
	}
	if addr := getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" && addr != "autolaunch:" {
		return false
	}
	dir := "/run/user/" + strconv.Itoa(uid)
	return !exists(dir+"/bus") && !exists(dir+"/dbus-session")
}

// refused says, before the library is called, that there is no keychain to ask.
func (s *system) refused() error {
	if s.refuseInTests && s.underTest != nil && s.underTest() {
		return fmt.Errorf("%w (a test never uses the real keychain)", ErrUnavailable)
	}
	if noSessionBus(s.goos, s.getenv, s.exists, s.uid) {
		return fmt.Errorf("%w (there is no desktop session with a Secret Service, as on a server)", ErrUnavailable)
	}
	return nil
}

// secretServiceMissing reports whether a D-Bus error says that nobody provides
// the Secret Service: the bus is there and no keyring program is running on it.
func secretServiceMissing(name string) bool {
	return name == "org.freedesktop.DBus.Error.ServiceUnknown" || name == "org.freedesktop.DBus.Error.NameHasNoOwner"
}

// classify turns what the library reports into this package's errors. Only a
// keychain that is not there at all is [ErrUnavailable]: a keychain that is
// there and refuses (locked, denied, broken) is an error that the owner has to
// deal with, never a reason to keep a key somewhere less safe.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var viaPointer *dbus.Error
	var viaValue dbus.Error
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, keyring.ErrUnsupportedPlatform):
		return fmt.Errorf("%w (%s has none)", ErrUnavailable, runtime.GOOS)
	case errors.As(err, &viaPointer) && secretServiceMissing(viaPointer.Name),
		errors.As(err, &viaValue) && secretServiceMissing(viaValue.Name):
		return fmt.Errorf("%w (no keyring program is running in this desktop session)", ErrUnavailable)
	case errors.Is(err, keyring.ErrSetDataTooBig):
		return fmt.Errorf("%w (the keychain would not take a value this long)", ErrBadEntry)
	default:
		return fmt.Errorf("the keychain could not be used: %w", err)
	}
}

// do runs one call to the library and gives up on it when the context ends or
// the time is out. The call itself cannot be stopped: if the keychain is waiting
// for the owner, it goes on waiting in the background. What it finally says is
// dropped, but what it did is not: if it was given up on and then took effect,
// undo (if there is one) is run to take it back, so that a call that was reported
// as failed has not left an entry behind. Which of the two happened, the answer
// being taken or the call being given up on, is settled once, by whoever comes
// first.
func (s *system) do(ctx context.Context, call func() (string, error), undo func()) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	timeout := s.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type answer struct {
		value string
		err   error
	}
	const (
		running = iota
		delivered
		abandoned
	)
	var state atomic.Int32
	got := make(chan answer, 1)
	go func() {
		v, err := call()
		if state.CompareAndSwap(running, delivered) {
			got <- answer{v, err}
			return
		}
		if err == nil && undo != nil {
			undo()
		}
	}()
	select {
	case a := <-got:
		return a.value, a.err
	case <-ctx.Done():
		if !state.CompareAndSwap(running, abandoned) {
			// It finished at this very moment: its answer is taken.
			a := <-got
			return a.value, a.err
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", ErrTimeout
		}
		return "", ctx.Err()
	}
}

// Get implements [Keychain].
func (s *system) Get(ctx context.Context, account string) (string, error) {
	if err := CheckEntry(account, "", false); err != nil {
		return "", err
	}
	if err := s.refused(); err != nil {
		return "", err
	}
	return s.do(ctx, func() (string, error) {
		v, err := s.b.get(Service, account)
		return v, classify(err)
	}, nil)
}

// Set implements [Keychain]. The library replaces an entry that is there, so the
// entry is looked for first, in the same call, and an entry that is there is
// left alone. Looking and then writing is two steps, not one: two callers that
// choose the same account at the same moment are not told apart. The accounts
// q-coffer writes hold 128 random bits, so that does not happen. A call that is
// given up on and then takes effect is taken back.
func (s *system) Set(ctx context.Context, account, value string) error {
	if err := CheckEntry(account, value, true); err != nil {
		return err
	}
	if err := s.refused(); err != nil {
		return err
	}
	_, err := s.do(ctx, func() (string, error) {
		switch _, err := s.b.get(Service, account); {
		case err == nil:
			return "", ErrExists
		case !errors.Is(err, keyring.ErrNotFound):
			return "", classify(err)
		}
		return "", classify(s.b.set(Service, account, value))
	}, func() { _ = s.b.del(Service, account) })
	return err
}

// Delete implements [Keychain].
func (s *system) Delete(ctx context.Context, account string) error {
	if err := CheckEntry(account, "", false); err != nil {
		return err
	}
	if err := s.refused(); err != nil {
		return err
	}
	_, err := s.do(ctx, func() (string, error) {
		return "", classify(s.b.del(Service, account))
	}, nil)
	return err
}
