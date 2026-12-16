package store

import "errors"

var (
	// ErrNotFound means nothing is stored under the given id.
	ErrNotFound = errors.New("store: not found")
	// ErrExists means an id or a key is already stored.
	ErrExists = errors.New("store: already stored")
	// ErrConflict means a version was not the next one in line: another change
	// got there first, or the caller worked from an old copy.
	ErrConflict = errors.New("store: this is not the next version of the item")
	// ErrNotAVault means the file is a database that q-coffer did not create.
	ErrNotAVault = errors.New("this file is not a q-coffer vault, so it was left alone")
	// ErrNewerVault means the vault was written by a newer q-coffer than this one.
	ErrNewerVault = errors.New("this vault was written by a newer version of q-coffer: update q-coffer before opening it")
	// ErrCorrupt means a stored row does not look like what the store wrote.
	ErrCorrupt = errors.New("a stored record is damaged")
	// ErrInvalid means the caller gave the store something it must never keep.
	ErrInvalid = errors.New("store: invalid record")
)
