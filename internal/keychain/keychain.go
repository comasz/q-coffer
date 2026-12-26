package keychain

import (
	"context"
	"errors"
	"fmt"
)

// Service is the name every q-coffer entry has in the keychain, next to the
// account that tells the entries of different vaults apart.
const Service = "q-coffer"

// The largest account name and value, in bytes. They are far above what q-coffer
// writes (an account of 43 bytes, a value of 77) and below what the keychains
// take (the Windows credential store holds 2560 bytes of value).
const (
	maxAccount = 128
	maxValue   = 1024
)

// Errors a keychain reports. Like the crypto errors they are written for the
// owner, and none holds the value that was read or written.
var (
	// ErrNotFound means the keychain has no entry under this account.
	ErrNotFound = errors.New("the keychain has no entry with this name")
	// ErrExists means an entry is there already. A keychain here never replaces
	// an entry: replacing the key that wraps the owner's keys would lock them
	// away for good.
	ErrExists = errors.New("the keychain has an entry with this name already, so it was not replaced")
	// ErrUnavailable means this computer has no keychain that q-coffer can use,
	// as opposed to one that is there and says no (locked, denied, broken). Only
	// this error lets a caller go on without a keychain.
	ErrUnavailable = errors.New("this computer has no keychain that q-coffer can use")
	// ErrTimeout means the keychain did not answer in time, which is usually a
	// prompt that waits for the owner to unlock it or to allow access.
	ErrTimeout = errors.New("the keychain did not answer in time: it may be waiting for you to unlock it or to allow access")
	// ErrBadEntry means the account or the value is not one q-coffer writes. It
	// is a mistake in the program, not in the owner's data.
	ErrBadEntry = errors.New("the keychain was asked for an entry q-coffer never writes")
)

// Keychain is a place for small values that belong to the person who is logged
// in. All calls take a context, because a keychain may wait for a person.
type Keychain interface {
	// Get returns the value kept under an account, or [ErrNotFound].
	Get(ctx context.Context, account string) (string, error)
	// Set keeps a value under an account that has none, or reports [ErrExists]
	// and leaves the entry as it was.
	Set(ctx context.Context, account, value string) error
	// Delete removes an entry, or reports [ErrNotFound].
	Delete(ctx context.Context, account string) error
}

// ValidAccount reports whether an account name is one this package writes: 1 to
// 128 bytes of lower case letters, digits and hyphens. A name with anything else
// in it is refused before it reaches a keychain, whose tools quote names in
// ways of their own.
func ValidAccount(account string) bool {
	if len(account) == 0 || len(account) > maxAccount {
		return false
	}
	for i := 0; i < len(account); i++ {
		c := account[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ValidValue reports whether a value is one this package writes: 1 to 1024 bytes
// of printable ASCII (no control characters, no line breaks, no byte above 126).
func ValidValue(value string) bool {
	if len(value) == 0 || len(value) > maxValue {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// CheckEntry is what every [Keychain] does first: it refuses an account or a
// value that is not one q-coffer writes, without repeating either.
func CheckEntry(account, value string, withValue bool) error {
	if !ValidAccount(account) {
		return fmt.Errorf("%w (the account name)", ErrBadEntry)
	}
	if withValue && !ValidValue(value) {
		return fmt.Errorf("%w (the value)", ErrBadEntry)
	}
	return nil
}
