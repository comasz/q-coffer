package store

import (
	"encoding/hex"
	"fmt"

	"github.com/comasz/q-coffer/internal/crypto"
)

// IDSize is the length of an identifier in bytes.
const IDSize = 16

// ID is an opaque identifier of an item, a key or any other stored record. It
// is random and says nothing about what it names; the name of an item is sealed
// with the item and the server never sees it.
type ID [IDSize]byte

// ParseID reads the 32 lower-case hex characters that String writes.
func ParseID(s string) (ID, error) {
	var id ID
	if len(s) != 2*IDSize {
		return id, fmt.Errorf("an id has %d hex characters", 2*IDSize)
	}
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'F' {
			return ID{}, fmt.Errorf("an id is written in lower-case hex")
		}
	}
	if _, err := hex.Decode(id[:], []byte(s)); err != nil {
		return ID{}, fmt.Errorf("an id is made of hex characters only")
	}
	return id, nil
}

// String writes the id as 32 lower-case hex characters.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// IsZero reports whether the id is all zeros, which is never a valid id.
func (id ID) IsZero() bool { return id == ID{} }

// NewID makes a random id. The ids of items and keys are made by the device of
// the owner, which signs records that name them; the server never picks one for
// anybody.
func NewID() (ID, error) {
	var id ID
	b, err := crypto.RandomBytes(IDSize)
	if err != nil {
		return ID{}, err
	}
	copy(id[:], b)
	return id, nil
}
