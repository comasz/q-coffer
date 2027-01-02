package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
)

// Errors of moving plain keys under the keychain.
var (
	// ErrNoOwnerKeys means the folder holds no owner keys to move.
	ErrNoOwnerKeys = errors.New("this folder holds no owner keys")
	// ErrStorageIsFile means the settings keep the owner's keys out of the keychain.
	ErrStorageIsFile = errors.New("the setting keys.storage is \"file\", which keeps the owner's keys out of the keychain: set it to \"auto\" or \"keychain\" to move them under it")
)

// removeKeyFile removes a plain key file. It is a variable only so that a test
// can see what the file holds at the moment it goes, and make one fail.
var removeKeyFile = os.Remove

// Protect moves the owner's keys from plain files under the keychain, and says
// whether the move was made, to its end: keys that are wrapped already are left
// as they are, and are not "moved".
//
// The order is the one that cannot lose the keys. The plain files are read and
// the wrapped file is made beside them, the way [Dir.SaveOwner] makes it. Then the
// wrapped file is opened again, through the keychain, and must hold exactly the
// keys the plain files hold. Only then are the plain files overwritten and
// removed. Any failure before that leaves the plain files as they were and takes
// back what was made; the plain files are never touched until the wrapped keys
// have been shown to open.
//
// If it is stopped after the wrapped file was made and before the plain files
// are gone, the folder holds the keys twice ([ErrBothKinds]) and nothing opens
// them until Protect is run again, which opens the wrapped keys, checks that
// every plain file left holds the same keys (or nothing: a file that was
// overwritten and not yet removed), and removes them. A plain file that holds
// other keys is never removed.
//
// Removing a file does not erase what it held: a disk may keep the blocks, and a
// backup made before still has the plain keys. The files are overwritten first,
// which is all that can be done from here, and the owner is told the rest.
func (d *Dir) Protect(ctx context.Context) (moved bool, err error) {
	if d.role != ownerRole {
		// An agent's keys are put under the keychain when they are made, and moving
		// plain ones later is not built.
		return false, d.wrongRole("Protect", ownerRole)
	}
	wrapped, plain, err := d.kinds()
	switch {
	case err != nil:
		return false, err
	case !wrapped && !plain:
		return false, ErrNoOwnerKeys
	case wrapped && !plain:
		return false, nil
	case d.keychain == nil:
		return false, fmt.Errorf("%w (no keychain was given)", keychain.ErrUnavailable)
	case wrapped:
		err := d.finishProtect(ctx)
		return err == nil, err
	case d.storage == StorageFile:
		return false, ErrStorageIsFile
	}

	owner, err := d.loadPlain()
	if err != nil {
		return false, err
	}
	defer owner.Destroy()
	if err := d.saveWrapped(ctx, owner); err != nil {
		return false, err
	}
	// The wrapped keys are opened again, the way every later use will, and must be
	// the keys that are about to be removed.
	back, err := d.loadWrapped(ctx)
	if err == nil && !sameKeys(back, owner) {
		err = errors.New("the wrapped keys opened as other keys than the plain ones")
	}
	if back != nil {
		back.Destroy()
	}
	if err != nil {
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
		defer cancel()
		if rmErr := d.removeWrapped(late); rmErr != nil {
			err = fmt.Errorf("%w (and what was made could not be taken back: %w)", err, rmErr)
		}
		return false, fmt.Errorf("the owner's keys were not moved, and the plain files are as they were: %w", err)
	}
	// From here nothing is stopped by the context: the keys are safe in both
	// places, and a move that is left half done leaves the folder unusable until
	// it is run again.
	err = d.removePlain([]string{OwnerIdentityFile, OwnerSigningFile})
	return err == nil, err
}

// finishProtect finishes a move that was stopped: the folder holds the wrapped
// file and plain files.
func (d *Dir) finishProtect(ctx context.Context) error {
	opened, err := d.loadWrapped(ctx)
	if err != nil {
		return fmt.Errorf("the plain files were left alone, because the wrapped keys do not open: %w", err)
	}
	defer opened.Destroy()
	var leftover []string
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		has, err := d.present(name)
		if err != nil {
			return err
		}
		if !has {
			continue
		}
		if err := d.sameAsWrapped(name, opened); err != nil {
			return err
		}
		leftover = append(leftover, name)
	}
	return d.removePlain(leftover)
}

// sameAsWrapped checks that a plain file left over holds what the wrapped file
// holds, or nothing (it was overwritten and not removed). Anything else is the
// owner's, and is left alone.
func (d *Dir) sameAsWrapped(name string, owner *Owner) error {
	path := d.file(name)
	b, err := readPrivate(path, maxIdentityFile, 0)
	if err != nil {
		return fmt.Errorf("%s was left alone, because it could not be read as a key file: %w", path, err)
	}
	defer clear(b)
	if len(b) > 0 && bytes.Equal(b, make([]byte, len(b))) {
		return nil // overwritten, and only the removal is left
	}
	if name == OwnerIdentityFile {
		id, err := crypto.ParseIdentity(b)
		if err != nil {
			return fmt.Errorf("%s was left alone, because it does not hold an owner identity this version reads", path)
		}
		defer id.Destroy()
		if id.Recipient() != owner.Recipient() {
			return fmt.Errorf("%s was left alone, because it holds another identity than the wrapped keys do", path)
		}
		return nil
	}
	sk, err := crypto.ParseSigningKey(b)
	if err != nil {
		return fmt.Errorf("%s was left alone, because it does not hold an owner signing key this version reads", path)
	}
	defer sk.Destroy()
	if sk.VerifyingKey() != owner.VerifyingKey() {
		return fmt.Errorf("%s was left alone, because it holds another signing key than the wrapped keys do", path)
	}
	return nil
}

// removePlain overwrites plain key files with zeros and removes them. A file
// that is not a plain file is never written to.
func (d *Dir) removePlain(names []string) error {
	var first error
	for _, name := range names {
		path := d.file(name)
		wipe(path)
		if err := removeKeyFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = fmt.Errorf("%s could not be removed, though the keys are wrapped now: remove it yourself, or run the move again: %w", path, err)
		}
	}
	if err := syncFolder(d.path); err != nil && first == nil {
		first = fmt.Errorf("the folder of the owner's keys could not be flushed after the plain files were removed: %w", err)
	}
	return first
}

// wipe overwrites a plain file with zeros of the same length, and flushes it. It
// does nothing to what is not a plain file: a link is never written through.
func wipe(path string) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // the owner's own key file, checked to be a plain file
	if err != nil {
		return
	}
	defer f.Close() //nolint:errcheck // best effort, and the file is removed next
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return
	}
	if _, err := f.WriteAt(make([]byte, info.Size()), 0); err != nil {
		return
	}
	_ = f.Sync()
}

// removeWrapped takes back the wrapped file and the keychain entry that holds
// the key that wraps it, and touches nothing else. The entry is named by the file
// if it can be read, and by what this folder's own saves remember: a file that
// was damaged after it was written must not keep the entry from going.
func (d *Dir) removeWrapped(ctx context.Context) error {
	var first error
	accounts := d.forget()
	if b, err := readPrivate(d.file(d.role.wrapped), maxWrappedFile(), 0); err == nil {
		if id, _, err := parseWrapped(b); err == nil && !slices.Contains(accounts, id.account(d.role)) {
			accounts = append(accounts, id.account(d.role))
		}
		clear(b)
	}
	if err := os.Remove(d.file(d.role.wrapped)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		first = fmt.Errorf("%s could not be removed: %w", d.file(d.role.wrapped), err)
	}
	if d.keychain == nil {
		// Nothing here can ask the keychain, and the owner is told what is left.
		for _, account := range accounts {
			if first == nil {
				first = fmt.Errorf("the entry %q in the keychain, which held the key that wrapped %s, could not be removed, because no keychain was given (it wraps nothing now, so remove it by hand)", account, d.role.noun)
			}
		}
		return first
	}
	for _, account := range accounts {
		if err := d.keychain.Delete(ctx, account); err != nil && !errors.Is(err, keychain.ErrNotFound) && first == nil {
			first = fmt.Errorf("the entry %q in the keychain, which held the key that wrapped %s, could not be removed (it wraps nothing now, so remove it by hand): %w", account, d.role.noun, err)
		}
	}
	return first
}
