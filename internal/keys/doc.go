// Package keys makes and keeps the identities of a vault: the owner's keys in a
// private folder on this device, the recovery kit that carries the recovery key
// on paper, and the setup that makes the owner, recovery and break-glass keys
// together and keeps them in the right order. The operating system's keychain
// and wrapped owner keys are not built yet: the owner's keys are plain files.
package keys
