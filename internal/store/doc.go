// Package store keeps ciphertext, public keys and signed records in SQLite. It never holds plaintext.
//
// What may be stored is decided by the schema, not by care in the code that
// writes to it: every table is STRICT and has only integer and binary columns,
// so there is no place for a name, a note or a value to be written as text. The
// tests read the live schema and fail if a column of another type, a view or a
// trigger ever appears. Everything a secret holder wrote (a value, a name, a
// note) arrives here already sealed and is stored as a blob; the keys that are
// stored are public keys, which are parsed again on every read.
//
// Items are stored as an opaque id and numbered versions that only ever grow by
// one; the store checks that each value and each name is a sealed message
// before it writes it, so a secret handed over in the clear is refused, not
// kept.
//
// A database file is created with mode 0600 and opened with write-ahead
// logging, foreign keys on, secure delete on and full synchronous writes, so a
// deleted ciphertext is overwritten and a finished write survives a power cut.
// The schema is changed only by the numbered files in migrations/, each applied
// in one transaction; a database written by a newer q-coffer is refused, never
// opened and half understood.
package store
