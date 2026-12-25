package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/settings"
)

// newKeychain makes the keychain the commands use, given how long a call to it
// may take. It is a variable only so that a test can give the commands a keychain
// of its own: the real one is never reached from a test binary.
var newKeychain = func(timeout time.Duration) keychain.Keychain { return keychain.System(timeout) }

// openKeysDir opens the folder of the owner's keys with the keychain and the way
// of keeping keys that the settings name. It makes the folder if it is not there.
func openKeysDir(path string, cfg settings.Settings) (*keys.Dir, error) {
	storage, err := keys.ParseStorage(cfg.Keys.Storage)
	if err != nil {
		return nil, err
	}
	return keys.OpenDir(path, keys.WithKeychain(newKeychain(cfg.Keys.KeychainTimeout.D()), storage))
}

// openExistingKeysDir is openKeysDir for a command that only looks at keys: a
// folder that is not there is an error, and is not made.
func openExistingKeysDir(path string, cfg settings.Settings) (*keys.Dir, error) {
	info, err := os.Stat(path) //nolint:gosec // the folder the owner named on the command line
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("there is no folder %s: it holds no owner keys", path)
	case err != nil:
		return nil, fmt.Errorf("%s could not be looked at: %w", path, err)
	case !info.IsDir():
		return nil, fmt.Errorf("%s is not a folder", path)
	}
	return openKeysDir(path, cfg)
}

// keysDirFor is the folder of the owner's keys of a vault when none was named:
// a folder called "owner" next to the vault, as "qcoffer init" makes it.
func keysDirFor(keysDir, vault string) string {
	if keysDir != "" {
		return keysDir
	}
	return filepath.Join(filepath.Dir(vault), "owner")
}

// keychainAdvice says in plain words what to do about the errors of a keychain
// that the owner can do something about. It is empty for any other error.
func keychainAdvice(err error) string {
	switch {
	case errors.Is(err, keychain.ErrTimeout):
		return "The keychain may be waiting for you: unlock it, or allow q-coffer when it asks, and run the command again."
	case errors.Is(err, keychain.ErrUnavailable):
		return "This computer has no keychain that q-coffer can use."
	}
	return ""
}

// keychainRefusal says why the owner's keys cannot be wrapped, and what can be
// done: unlock the keychain, or choose to keep the keys in a private file.
func keychainRefusal(err error) string {
	msg := err.Error()
	if a := keychainAdvice(err); a != "" {
		msg += ". " + a
	}
	return msg + "\nIf the keychain is locked, unlock it and run the command again. To keep your owner keys in a file that only you can read instead of the keychain, set keys.storage to \"file\" in the settings file."
}
