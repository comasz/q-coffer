// Package audit implements the hash-chained, signed audit log.
//
// The server writes one entry for everything that matters (a pairing, a grant,
// a use of a secret, a reveal, a revoke, a break-glass step), signs it with its
// own key and links it to the entry before it by hash. The entries are kept by
// internal/store, which refuses anything but the next entry in line. This
// package makes the entries ([Log.Append]), names what can happen ([Action]
// and [Result]) and checks the whole chain ([Verify]).
//
// What the chain proves and what it does not is written in the crypto spec
// ("Audit chain") and in the security model: an entry that was changed, moved,
// removed from the middle or made up is found; cutting off the newest entries,
// or rewriting the log with the server's own key, is found only by a reader
// that kept the [Head] of an earlier check.
package audit
