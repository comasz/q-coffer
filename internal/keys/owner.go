package keys

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// The two files that hold the owner's private keys on a device.
const (
	// OwnerIdentityFile holds the age identity that opens the owner's secrets. It
	// is an ordinary age identity file, so `age -d -i` takes it.
	OwnerIdentityFile = "owner-identity.key"
	// OwnerSigningFile holds the seed of the owner's ML-DSA-65 key, which signs
	// grants and the versions of secrets (34 bytes, not text).
	OwnerSigningFile = "owner-signing.key"
)

// maxIdentityFile is the most bytes read from the identity file, so that a path
// that points at something huge cannot fill the memory. A real file is under 200.
const maxIdentityFile = 4 << 10

// Owner is the owner's private keys: the age identity that opens what is sealed
// to the owner, and the ML-DSA-65 key that signs. They are made together, kept
// together, and one vault has exactly one pair.
type Owner struct {
	// Identity is the age hybrid identity and Signing the signing key. Neither is
	// ever written to a log, an error or the vault.
	Identity *crypto.Identity
	Signing  *crypto.SigningKey
}

// NewOwner makes the owner's two keys.
func NewOwner() (*Owner, error) {
	id, err := crypto.NewIdentity()
	if err != nil {
		return nil, err
	}
	sk, err := crypto.NewSigningKey()
	if err != nil {
		id.Destroy()
		return nil, err
	}
	return &Owner{Identity: id, Signing: sk}, nil
}

// Recipient is the public half of the age identity.
func (o *Owner) Recipient() crypto.Recipient { return o.Identity.Recipient() }

// VerifyingKey is the public half of the signing key.
func (o *Owner) VerifyingKey() crypto.VerifyingKey { return o.Signing.VerifyingKey() }

// Destroy ends all use of both keys.
func (o *Owner) Destroy() {
	if o != nil {
		o.Identity.Destroy()
		o.Signing.Destroy()
	}
}

// ErrKeysExist means the folder already holds an owner's keys. They are never
// replaced: whatever was sealed to them could not be opened again.
var ErrKeysExist = errors.New("this folder already holds owner keys, so none were made: they belong to the vault that was set up with them. To set up another vault, give another folder. If a setup stopped half way and you are sure no vault uses these keys, remove the two key files yourself")

// Dir is a folder on this device that holds the owner's private keys, in two
// files with mode 0600 inside a folder with mode 0700. It is the device's own
// place: nothing in it is ever sent anywhere.
//
// Today the files are plain, protected by their mode and by nothing else; the
// operating system's keychain is not used yet.
type Dir struct{ path string }

// OpenDir makes the folder if it is not there, or checks that the one that is
// there can be used: a folder that only its owner can open. It writes no key.
func OpenDir(path string) (*Dir, error) {
	if path == "" {
		return nil, errors.New("there is no folder for the owner's keys")
	}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(path, 0o700); err != nil {
			return nil, fmt.Errorf("the folder for the owner's keys (%s) could not be made: %w", path, err)
		}
		if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // a folder needs its search bit; the umask may have taken bits away, never added any
			return nil, fmt.Errorf("the folder for the owner's keys (%s) could not be made private: %w", path, err)
		}
	case err != nil:
		return nil, fmt.Errorf("the folder for the owner's keys (%s) could not be read: %w", path, err)
	case !info.IsDir():
		return nil, fmt.Errorf("%s is not a folder", path)
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("the folder for the owner's keys (%s) can be opened by other users; make it private first (chmod 700)", path)
	}
	return &Dir{path: path}, nil
}

// Path is the folder.
func (d *Dir) Path() string { return d.path }

func (d *Dir) file(name string) string { return filepath.Join(d.path, name) }

// HasOwner reports whether either of the two key files is there, whatever it
// holds. A link, a folder or a damaged file counts: nothing is written over it.
func (d *Dir) HasOwner() (bool, error) {
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		if _, err := os.Lstat(d.file(name)); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("%s could not be looked at: %w", d.file(name), err)
		}
	}
	return false, nil
}

// SaveOwner writes the owner's keys. Each file is written whole or not at all and
// is never put over a file that is already there; when it cannot be done, no
// file is left from this call. It returns [ErrKeysExist] if either file exists.
// created is written into the identity file as a comment, as age-keygen does.
func (d *Dir) SaveOwner(o *Owner, created time.Time) error {
	if o == nil || o.Identity == nil || o.Signing == nil {
		return errors.New("there are no owner keys to save")
	}
	if has, err := d.HasOwner(); err != nil {
		return err
	} else if has {
		return ErrKeysExist
	}
	identity, err := o.Identity.ExportFile(created.UTC().Truncate(time.Second))
	if err != nil {
		return err
	}
	defer clear(identity)
	seed, err := o.Signing.Export()
	if err != nil {
		return err
	}
	defer clear(seed)

	if err := writeNew(d.file(OwnerIdentityFile), identity); err != nil {
		return err
	}
	if err := writeNew(d.file(OwnerSigningFile), seed); err != nil {
		// What this call made is taken back, so that no half is left: the first
		// file is the one thing here that was written a moment ago, by this call.
		_ = os.Remove(d.file(OwnerIdentityFile))
		return err
	}
	return nil
}

// LoadOwner reads the owner's keys. A file that other users can read is made
// private first. Anything that is not exactly what SaveOwner writes is an error
// that says which file, and nothing is repaired or replaced.
func (d *Dir) LoadOwner() (*Owner, error) {
	idBytes, err := readPrivate(d.file(OwnerIdentityFile), maxIdentityFile, 0)
	if err != nil {
		return nil, err
	}
	defer clear(idBytes)
	id, err := crypto.ParseIdentity(idBytes)
	if err != nil {
		return nil, fmt.Errorf("%s does not hold an owner identity that this version reads: restore it from a backup (it is never replaced on its own)", d.file(OwnerIdentityFile))
	}
	seed, err := readPrivate(d.file(OwnerSigningFile), crypto.SigningKeySize, crypto.SigningKeySize)
	if err != nil {
		id.Destroy()
		return nil, err
	}
	defer clear(seed)
	sk, err := crypto.ParseSigningKey(seed)
	if err != nil {
		id.Destroy()
		return nil, fmt.Errorf("%s does not hold an owner signing key that this version reads: restore it from a backup (it is never replaced on its own)", d.file(OwnerSigningFile))
	}
	return &Owner{Identity: id, Signing: sk}, nil
}

// RemoveOwner removes the two key files. It is for taking back what a setup that
// did not finish had just made, and for nothing else.
func (d *Dir) RemoveOwner() error {
	var first error
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		if err := os.Remove(d.file(name)); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = fmt.Errorf("%s could not be removed: %w", d.file(name), err)
		}
	}
	return first
}

// readPrivate reads a private file. It refuses a link, a folder or a device in
// its place, makes a file other users can read private (on systems that have
// modes), and reads at most most bytes. If exact is not 0 the file must be
// exactly that long.
func readPrivate(path string, most, exact int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s is missing: restore it from a backup", path)
		}
		return nil, fmt.Errorf("%s could not be read: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file, so it was not used", path)
	}
	f, err := os.Open(path) //nolint:gosec // the path is in the owner's own key folder
	if err != nil {
		return nil, fmt.Errorf("%s could not be opened: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read only
	// What was opened must be the file that was looked at: a file that was swapped
	// for a link or a device between the two is not read.
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s is not a plain file, so it was not used", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return nil, fmt.Errorf("%s can be read by other users and could not be made private: %w", path, err)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(most)+1))
	if err != nil || len(b) > most || (exact != 0 && len(b) != exact) {
		clear(b)
		return nil, fmt.Errorf("%s is not a key file of this version (it could not be read, or is not the right size)", path)
	}
	return b, nil
}

// linkNew puts a finished file in its place without replacing one that is there.
// It is a variable only so that a test can make the second key file fail.
var linkNew = os.Link

// writeNew writes data to a new file with mode 0600, whole or not at all: it is
// written to a file of its own next to it, flushed, and linked into place, so a
// file that somebody made in the meantime is never overwritten and a reader never
// sees half a key.
func writeNew(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("%s could not be written: %w", path, err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("%s could not be written: %w", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("%s could not be written: %w", path, err)
	}
	defer func() { _ = os.Remove(name) }()
	if err := linkNew(name, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrKeysExist
		}
		return fmt.Errorf("%s could not be written: %w", path, err)
	}
	// The file is whole on disk, but its place in the folder is only in the cache
	// until the folder is flushed too: a power cut after the vault has been told
	// about the owner must not take the owner's only keys with it.
	if err := syncFolder(filepath.Dir(path)); err != nil {
		_ = os.Remove(path) // this call linked it a moment ago
		return fmt.Errorf("%s could not be made durable: %w", path, err)
	}
	return nil
}

// syncFolder flushes a folder, so that the files linked into it survive a power
// cut. It is a variable only so that a test can see it is called. A system whose
// folders cannot be flushed (Windows) is left to flush them itself.
var syncFolder = func(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir) //nolint:gosec // the owner's own key folder
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// sameKeys reports whether two owners hold the same keys, by their public halves.
func sameKeys(a, b *Owner) bool {
	return a.Recipient() == b.Recipient() && a.VerifyingKey() == b.VerifyingKey()
}
