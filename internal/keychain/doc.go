// Package keychain is the one place that talks to the operating system's
// keychain: the macOS Keychain, the Secret Service on Linux (GNOME Keyring,
// KWallet) and the Windows Credential Manager. q-coffer keeps one small thing
// there for each vault, a key that wraps the owner's private keys (see
// internal/keys), and nothing else.
//
// The rest of the program sees only the [Keychain] interface, so that a test can
// give it an in-memory one (see keychaintest) and no test ever reaches a real
// keychain or a real account. The library behind [System] is named by this
// package alone.
//
// What a keychain does and does not do. It keeps a value away from whoever has
// only a copy of the files it protects: a backup of a folder, a synced folder,
// a disk image that does not hold the keychain. It does not keep a value from a
// program that runs as the same user while the keychain is unlocked, which can
// ask for it as q-coffer does. The docs say so wherever they speak of it.
package keychain
