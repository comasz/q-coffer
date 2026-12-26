// Package keys makes and keeps the identities of a vault: the owner's keys in a
// private folder on this device, either wrapped with a key that only the
// operating system's keychain holds or, on a computer that has no keychain, in
// plain files that only the owner can read; the recovery kit that carries the
// recovery key on paper; and the setup that makes the owner, recovery and
// break-glass keys together and keeps them in the right order.
package keys
