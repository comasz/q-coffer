package settings

import (
	"fmt"
	"time"
)

// The ways the owner's private keys can be kept in their folder.
const (
	// KeysAuto wraps the keys with a key in the operating system's keychain and,
	// only on a computer that has no keychain at all, keeps them in files that
	// only the owner can read.
	KeysAuto = "auto"
	// KeysKeychain always wraps them, and refuses when the keychain cannot be
	// used.
	KeysKeychain = "keychain"
	// KeysFile never uses the keychain.
	KeysFile = "file"
)

// The bounds of the keychain timeout. A keychain may wait for the owner to type
// a password, so a second is too short to be useful and ten minutes is a prompt
// that was walked away from.
const (
	minKeychainTimeout = time.Second
	maxKeychainTimeout = 10 * time.Minute
)

// Keys controls how the owner's private keys are kept on this device.
type Keys struct {
	// Storage is "auto", "keychain" or "file". "auto", the default, wraps the
	// keys with a key kept in the operating system's keychain and falls back to
	// files that only the owner can read when this computer has no keychain at
	// all, as a server without a desktop does. A keychain that is there and
	// refuses (it is locked, access was denied) is never a reason to fall back:
	// that is an error, and "file" is the owner's decision to make. "keychain"
	// refuses to keep the keys anywhere else. "file" never touches the keychain.
	// It decides where new keys go and what "qcoffer keys protect" does; keys
	// that are wrapped already are opened with the keychain whatever it says.
	Storage string `toml:"storage"`
	// KeychainTimeout is how long one call to the keychain may take, one second
	// to ten minutes. The keychain may be waiting for the owner to unlock it.
	KeychainTimeout Duration `toml:"keychain_timeout"`
}

func (k Keys) validate() error {
	switch k.Storage {
	case KeysAuto, KeysKeychain, KeysFile:
	default:
		return fmt.Errorf("keys.storage must be %q, %q or %q", KeysAuto, KeysKeychain, KeysFile)
	}
	if k.KeychainTimeout.D() < minKeychainTimeout || k.KeychainTimeout.D() > maxKeychainTimeout {
		return fmt.Errorf("keys.keychain_timeout must be between %s and %s", minKeychainTimeout, maxKeychainTimeout)
	}
	return nil
}
