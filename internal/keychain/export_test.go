package keychain

import "time"

// Library is the go-keyring library itself, for the external tests, which run it
// against the library's own mock and never against a real keychain.
var Library = library{}

// Stub is a library that answers as its functions say, so that a test can make
// it answer the way a real keychain does only now and then.
type Stub struct {
	Get func(service, account string) (string, error)
	Set func(service, account, value string) error
	Del func(service, account string) error
}

func (s Stub) get(service, account string) (string, error) { return s.Get(service, account) }
func (s Stub) set(service, account, value string) error    { return s.Set(service, account, value) }
func (s Stub) del(service, account string) error           { return s.Del(service, account) }

// Machine describes a computer for [NewFor]: its system, its environment, the
// files it has and the user's number.
type Machine struct {
	GOOS  string
	Env   map[string]string
	Files map[string]bool
	UID   int
}

// NewFor returns the adapter over a library on a machine, with the refusal inside
// test binaries turned off, so that the adapter itself can be tried.
func NewFor(lib interface {
	get(service, account string) (string, error)
	set(service, account, value string) error
	del(service, account string) error
}, timeout time.Duration, m Machine) Keychain {
	return &system{
		b: lib, timeout: timeout, goos: m.GOOS, uid: m.UID, underTest: underGoTest,
		getenv: func(k string) string { return m.Env[k] },
		exists: func(p string) bool { return m.Files[p] },
	}
}

// NoSessionBus is the question the adapter asks of a Linux machine.
var NoSessionBus = noSessionBus

// UnderGoTest is the question the adapter asks to know that it runs in a test.
var UnderGoTest = underGoTest

// ForTestingTheGuard returns the adapter as System makes it, over a library the
// test gives, to see that it refuses inside a test binary.
func ForTestingTheGuard(lib Stub) Keychain {
	return &system{b: lib, timeout: time.Minute, goos: "darwin", getenv: func(string) string { return "" }, exists: func(string) bool { return false }, refuseInTests: true, underTest: underGoTest}
}
