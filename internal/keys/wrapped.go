package keys

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/comasz/q-coffer/internal/crypto"
)

// OwnerWrappedFile is the one file that holds the owner's private keys when they
// are wrapped with a key kept in the operating system's keychain. It is used in
// place of [OwnerIdentityFile] and [OwnerSigningFile], never beside them.
//
// What it is: a small header, the id of the keychain entry that holds the key
// that wraps it, and a sealed message ([crypto.Seal], to one hybrid recipient)
// of the two private keys. The key that wraps it is an age hybrid identity made
// for this vault on this device. It never leaves the keychain, and its public
// half is kept nowhere: whoever has only this folder cannot even make a file
// that this one could be swapped for, and cannot open it.
//
//	byte 0       format of the file (1)
//	byte 1       what protects it (1: a key in the operating system's keychain)
//	bytes 2..17  the id of that key, 16 random bytes
//	bytes 18..   the sealed message: the signing key (34 bytes), then the age
//	             identity as text (77 bytes)
//
// Neither the id nor the header is protected: whoever can change the file can
// stop it from opening, as they can by deleting it, and can do nothing else.
const OwnerWrappedFile = "owner-keys.wrapped"

const (
	wrappedFormat     = 1 // the format of the file
	wrappedByKeychain = 1 // what protects it
	keyIDSize         = 16
	wrappedHeaderSize = 2 + keyIDSize

	// identityTextSize is the length of an age hybrid identity as text.
	identityTextSize = 77
	// bundleSize is the two private keys, the signing key first and the identity
	// after it, with nothing between them: both parts have a size of their own.
	bundleSize = crypto.SigningKeySize + identityTextSize
)

// wrapLimits are the limits the owner's keys are sealed and opened under: they
// are facts about the format (one bundle, one recipient), not settings, so that
// nothing a person changes in the settings can make a wrapped file unreadable.
var wrapLimits = crypto.Limits{MaxPlaintext: bundleSize, MaxRecipients: 1}

// maxWrappedFile is the most bytes read from a wrapped file, so that a path that
// points at something huge cannot fill the memory.
func maxWrappedFile() int { return wrappedHeaderSize + int(wrapLimits.MaxSealedSize()) }

// errNotWrapped and errWrappedFormat tell a damaged file from one that a later
// version made. Neither holds any of the file.
var (
	errNotWrapped    = errors.New("is not a wrapped owner key file")
	errWrappedFormat = errors.New("was made by a version of q-coffer that this one does not know")
)

// keyID is the id of the key that wraps the owner's keys, which is also the name
// of its entry in the keychain.
type keyID [keyIDSize]byte

func newKeyID() (keyID, error) {
	var id keyID
	b, err := crypto.RandomBytes(keyIDSize)
	if err != nil {
		return id, err
	}
	copy(id[:], b)
	return id, nil
}

// account is the name of the keychain entry that holds the key with this id, for
// the keys of a role: the role's own start keeps an owner's folder and an agent's
// from ever finding each other's entries.
func (id keyID) account(r *role) string { return r.account + hex.EncodeToString(id[:]) }

// marshalWrapped writes the file.
func marshalWrapped(id keyID, sealed []byte) []byte {
	out := make([]byte, 0, wrappedHeaderSize+len(sealed))
	out = append(out, wrappedFormat, wrappedByKeychain)
	out = append(out, id[:]...)
	return append(out, sealed...)
}

// parseWrapped reads the file strictly: its two header bytes, an id, and a sealed
// message of the shape one bundle for one recipient makes. It decrypts nothing.
// The sealed message it returns is a copy.
func parseWrapped(b []byte) (keyID, []byte, error) {
	var id keyID
	if len(b) < 2 {
		return id, nil, errNotWrapped
	}
	if b[0] != wrappedFormat || b[1] != wrappedByKeychain {
		return id, nil, errWrappedFormat
	}
	if len(b) < wrappedHeaderSize {
		return id, nil, errNotWrapped
	}
	copy(id[:], b[2:wrappedHeaderSize])
	sealed := bytes.Clone(b[wrappedHeaderSize:])
	if err := crypto.CheckSealed(sealed, wrapLimits); err != nil {
		return id, nil, errNotWrapped
	}
	return id, sealed, nil
}

// marshalBundle writes the two private keys as one message. The caller wipes it.
func marshalBundle(o *Owner) ([]byte, error) {
	seed, err := o.Signing.Export()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	text, err := o.Identity.Export()
	if err != nil {
		return nil, err
	}
	defer clear(text)
	if len(seed) != crypto.SigningKeySize || len(text) != identityTextSize {
		return nil, errors.New("the owner's keys are not the size a wrapped file holds")
	}
	return append(bytes.Clone(seed), text...), nil
}

// parseBundle reads the two private keys from a message of exactly the size
// [marshalBundle] writes. Anything else is refused, and nothing is left behind.
func parseBundle(b []byte) (*Owner, error) {
	if len(b) != bundleSize {
		return nil, errNotWrapped
	}
	sk, err := crypto.ParseSigningKey(b[:crypto.SigningKeySize])
	if err != nil {
		return nil, errNotWrapped
	}
	id, err := crypto.ParseIdentity(b[crypto.SigningKeySize:])
	if err != nil {
		sk.Destroy()
		return nil, errNotWrapped
	}
	return &Owner{Identity: id, Signing: sk}, nil
}

// fileError says which file is damaged, in plain words, without any of it.
func fileError(path string, err error) error {
	if errors.Is(err, errWrappedFormat) {
		return fmt.Errorf("%s %w: update q-coffer", path, err)
	}
	return fmt.Errorf("%s %w: restore it from a backup (it is never replaced on its own)", path, err)
}
