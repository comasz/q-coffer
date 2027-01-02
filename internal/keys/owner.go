package keys

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/seen"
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
var ErrKeysExist = errors.New("this folder already holds owner keys, so none were made: they belong to the vault that was set up with them. To set up another vault, give another folder. If a setup stopped half way and you are sure no vault uses these keys, remove the key files yourself")

// ErrMemoryExists means the folder holds what a vault that was set up in it
// before had seen of that vault. A new vault must not start with it: its first look
// would find every secret of the old vault missing. It is never removed by a setup.
var ErrMemoryExists = errors.New("this folder holds what an earlier vault had seen of itself, and a new vault must not start with that")

// Errors of opening keys that are wrapped with the keychain. Like the crypto
// errors they hold none of the keys, and nothing the keychain said.
var (
	// ErrNoKeychain means the keys in the folder are wrapped and the program was
	// not given a keychain to open them with.
	ErrNoKeychain = errors.New("the owner's keys in this folder are wrapped with a key in this computer's keychain, and no keychain was given to open them with")
	// ErrDeviceKeyMissing means the keychain does not have the key that wraps the
	// owner's keys. It is not made again: a new key would not open the old file.
	ErrDeviceKeyMissing = errors.New("the key that wraps the owner's keys is not in this computer's keychain. It was removed or the keychain was reset, or this folder was copied here from another computer, and without it the keys in this folder cannot be opened. Restore the keychain from a backup of this computer. The recovery kit still opens every secret in this vault, and a new vault can be started")
	// ErrBothKinds means the folder holds the keys twice, wrapped and in plain
	// files.
	ErrBothKinds = errors.New("this folder holds the owner's keys twice, wrapped with the keychain and in plain files, which is what moving the plain files under the keychain leaves when it stops half way: run \"qcoffer keys protect\" to finish it. Nothing is used or removed until then")
)

// Storage says where a [Dir] puts new owner keys.
type Storage uint8

const (
	// StorageFile keeps them in plain files, protected by their mode alone. It is
	// the zero value, and what a [Dir] does when it is given no keychain.
	StorageFile Storage = iota
	// StorageAuto wraps them with a key in the keychain, and keeps them in plain
	// files only when this computer has no keychain at all ([keychain.ErrUnavailable]).
	// A keychain that is there and refuses is an error, never a reason to fall back.
	StorageAuto
	// StorageKeychain wraps them, or refuses.
	StorageKeychain
)

// Protection says how the owner's keys in a folder are kept.
type Protection uint8

const (
	// NotKept means the folder holds no owner keys.
	NotKept Protection = iota
	// InFiles means two plain files, protected by their mode alone.
	InFiles
	// InKeychain means one file, wrapped with a key in the keychain.
	InKeychain
)

// String says it in words, for the owner.
func (p Protection) String() string {
	switch p {
	case InFiles:
		return "in plain files that only you can read"
	case InKeychain:
		return "wrapped with a key in this computer's keychain"
	}
	return "nowhere"
}

// Dir is a folder on this device that holds the owner's private keys: either two
// plain files with mode 0600 or one wrapped file with mode 0600, inside a folder
// with mode 0700. It is the device's own place: nothing in it is ever sent
// anywhere.
//
// The plain files are protected by their mode and by nothing else. The wrapped
// file is sealed to a key that only the operating system's keychain holds (see
// [OwnerWrappedFile]), so a copy of the folder alone, from a backup or a synced
// folder, opens nothing. A program that runs as the same user while the keychain
// is unlocked can ask the keychain for the key, as q-coffer does.
type Dir struct {
	path     string
	role     *role
	storage  Storage
	keychain keychain.Keychain

	// made holds the accounts of the keychain entries this folder's own saves
	// made, so that taking a save back removes its entry even when the file that
	// names it cannot be read (it was damaged a moment after it was written).
	mu   sync.Mutex
	made map[string]struct{}
}

func (d *Dir) remember(account string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.made == nil {
		d.made = map[string]struct{}{}
	}
	d.made[account] = struct{}{}
}

// forget returns the accounts that were remembered, and forgets them.
func (d *Dir) forget() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.made))
	for a := range d.made {
		out = append(out, a)
	}
	d.made = nil
	return out
}

// DirOption changes how a [Dir] is opened.
type DirOption func(*Dir)

// WithKeychain gives the folder a keychain and says where new keys go. Keys that
// are wrapped already are opened with it whatever storage says.
func WithKeychain(kc keychain.Keychain, storage Storage) DirOption {
	return func(d *Dir) { d.keychain, d.storage = kc, storage }
}

// OpenDir makes the folder if it is not there, or checks that the one that is
// there can be used: a folder that only its owner can open. It writes no key.
// Without [WithKeychain] new keys go to plain files and wrapped keys cannot be
// opened.
func OpenDir(path string, opts ...DirOption) (*Dir, error) {
	return openDir(path, ownerRole, opts)
}

// openDir is [OpenDir] and [OpenAgentDir]: the same checks for either role.
func openDir(path string, r *role, opts []DirOption) (*Dir, error) {
	d := &Dir{path: path, role: r}
	for _, o := range opts {
		o(d)
	}
	if d.keychain == nil && d.storage != StorageFile {
		return nil, fmt.Errorf("%s were to be wrapped with the keychain, and there is no keychain", r.noun)
	}
	if err := privatefs.EnsureFolder(path, r.noun); err != nil {
		return nil, err
	}
	return d, nil
}

// Path is the folder.
func (d *Dir) Path() string { return d.path }

func (d *Dir) file(name string) string { return filepath.Join(d.path, name) }

// present reports whether a name is there at all, whatever it is: a link, a
// folder or a damaged file counts, and nothing is written over it.
func (d *Dir) present(name string) (bool, error) {
	if _, err := os.Lstat(d.file(name)); err == nil {
		return true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("%s could not be looked at: %w", d.file(name), err)
	}
	return false, nil
}

// kinds says which kinds of owner keys the folder holds: the wrapped file, and
// either of the two plain ones.
func (d *Dir) kinds() (wrapped, plain bool, err error) {
	if wrapped, err = d.present(d.role.wrapped); err != nil {
		return false, false, err
	}
	for _, name := range d.role.plain() {
		has, err := d.present(name)
		if err != nil {
			return false, false, err
		}
		plain = plain || has
	}
	return wrapped, plain, nil
}

// HasMemory reports whether the folder holds anything where what this computer has
// seen of a vault is kept ([seen.FolderName]), whatever it is.
func (d *Dir) HasMemory() (bool, error) { return d.present(seen.FolderName) }

// HasOwner reports whether any file of an owner's keys is there, whatever it
// holds.
func (d *Dir) HasOwner() (bool, error) {
	if d.role != ownerRole {
		return false, d.wrongRole("HasOwner", ownerRole)
	}
	return d.has()
}

// has reports whether any file of the keys of this folder's role is there.
func (d *Dir) has() (bool, error) {
	wrapped, plain, err := d.kinds()
	return wrapped || plain, err
}

// Protection says how the keys in the folder are kept, from the files that are
// there. It does not open them and does not ask the keychain.
func (d *Dir) Protection() (Protection, error) {
	wrapped, plain, err := d.kinds()
	switch {
	case err != nil:
		return NotKept, err
	case wrapped && plain:
		return NotKept, d.role.errBothKinds
	case wrapped:
		return InKeychain, nil
	case plain:
		return InFiles, nil
	}
	return NotKept, nil
}

// Plan is what [Dir.SaveOwner] is going to do.
type Plan struct {
	// Protection is how the keys will be kept.
	Protection Protection
	// Fallback is why they will not be wrapped, when the folder is set to
	// [StorageAuto] and this computer has no keychain at all. It is nil
	// otherwise.
	Fallback error
}

// Plan finds out, before anything is made, how new keys would be kept: it tries
// the keychain with an entry of its own, which holds nothing secret and is
// removed again. A keychain that is locked or refuses is asked now, while the
// owner is at the screen, and not after they have printed a recovery kit. Only
// [StorageAuto] and a computer with no keychain at all give a plan for plain
// files that was not asked for.
func (d *Dir) Plan(ctx context.Context) (Plan, error) {
	if d.storage == StorageFile {
		return Plan{Protection: InFiles}, nil
	}
	err := d.probe(ctx)
	switch {
	case err == nil:
		return Plan{Protection: InKeychain}, nil
	case d.storage == StorageAuto && errors.Is(err, keychain.ErrUnavailable):
		return Plan{Protection: InFiles, Fallback: err}, nil
	}
	return Plan{}, fmt.Errorf("%s cannot be wrapped with the keychain: %w", d.role.noun, err)
}

// probe keeps a harmless value in the keychain, reads it back and removes it.
func (d *Dir) probe(ctx context.Context) error {
	b, err := crypto.RandomBytes(keyIDSize)
	if err != nil {
		return err
	}
	account := "probe-" + hex.EncodeToString(b)
	const value = "q-coffer-keychain-check-nothing-secret"
	if err := d.keychain.Set(ctx, account, value); err != nil {
		return err
	}
	got, getErr := d.keychain.Get(ctx, account)
	late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	delErr := d.keychain.Delete(late, account)
	switch {
	case getErr != nil:
		return getErr
	case got != value:
		return errors.New("the keychain did not give back what was kept in it")
	case delErr != nil:
		return fmt.Errorf("the keychain did not let an entry of q-coffer's be removed: %w", delErr)
	}
	return nil
}

// SaveOwner writes the owner's keys, as the folder was opened to write them: in
// the keychain's wrapping, or in plain files, or in the keychain's wrapping when
// there is one and in plain files when there is none at all. It says which. The
// keys are written whole or not at all and never over keys that are already
// there; when it cannot be done, nothing is left from this call, in the folder
// or in the keychain. It returns [ErrKeysExist] if any key file exists. created
// is written into a plain identity file as a comment, as age-keygen does.
func (d *Dir) SaveOwner(ctx context.Context, o *Owner, created time.Time) (Protection, error) {
	if d.role != ownerRole {
		return NotKept, d.wrongRole("SaveOwner", ownerRole)
	}
	return d.save(ctx, o, created)
}

// save is SaveOwner and SaveAgent: the same two keys, kept the same way.
func (d *Dir) save(ctx context.Context, o *Owner, created time.Time) (Protection, error) {
	if o == nil || o.Identity == nil || o.Signing == nil {
		return NotKept, fmt.Errorf("there are no %s keys to save", d.role.kind)
	}
	if has, err := d.has(); err != nil {
		return NotKept, err
	} else if has {
		return NotKept, d.role.errExists
	}
	if d.storage != StorageFile {
		err := d.saveWrapped(ctx, o)
		switch {
		case err == nil:
			return InKeychain, nil
		case d.storage == StorageAuto && errors.Is(err, keychain.ErrUnavailable):
			// There is no keychain on this computer at all. Only that lets the keys
			// go to a file: a keychain that is there and says no does not.
		default:
			return NotKept, err
		}
	}
	if err := d.savePlain(o, created); err != nil {
		return NotKept, err
	}
	return InFiles, nil
}

// savePlain writes the two plain files.
func (d *Dir) savePlain(o *Owner, created time.Time) error {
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

	if err := writeNew(d.file(d.role.identity), identity, d.role.errExists); err != nil {
		return err
	}
	if err := writeNew(d.file(d.role.signing), seed, d.role.errExists); err != nil {
		// What this call made is taken back, so that no half is left: the first
		// file is the one thing here that was written a moment ago, by this call.
		_ = os.Remove(d.file(d.role.identity))
		return err
	}
	return nil
}

// saveWrapped makes the key that wraps the owner's keys, keeps it in the
// keychain, seals the keys to it and writes the file. The key goes to the
// keychain first, under a name that no entry has, so that no entry that was there
// can be replaced; and if anything fails after that, the entry is removed again.
func (d *Dir) saveWrapped(ctx context.Context, o *Owner) (err error) {
	if d.keychain == nil {
		return fmt.Errorf("%w (no keychain was given)", keychain.ErrUnavailable)
	}
	id, err := newKeyID()
	if err != nil {
		return err
	}
	device, err := crypto.NewIdentity()
	if err != nil {
		return err
	}
	defer device.Destroy()
	text, err := device.Export()
	if err != nil {
		return err
	}
	defer clear(text)
	account := id.account(d.role)

	// The keychain takes a string, and a Go string cannot be erased: the key that
	// wraps the owner's keys is wiped here wherever it can be, and no further.
	setErr := d.keychain.Set(ctx, account, string(text))
	if setErr != nil && !givenUp(setErr) {
		// The keychain said no, or that the entry is there (which is not ours to
		// touch): nothing was made.
		return fmt.Errorf("the key that wraps %s could not be kept in the keychain: %w", d.role.noun, setErr)
	}
	// From here an entry of ours may be in the keychain: a call that was given up
	// on may still be taken a moment later. If anything fails, it is removed.
	defer func() {
		if err == nil {
			return
		}
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
		defer cancel()
		if delErr := d.keychain.Delete(late, account); delErr != nil && !errors.Is(delErr, keychain.ErrNotFound) {
			err = fmt.Errorf("%w (and the entry %q that was made in the keychain could not be removed: it holds a key that wraps nothing, so remove it by hand)", err, account)
		}
	}()
	if setErr != nil {
		return fmt.Errorf("the key that wraps %s could not be kept in the keychain: %w", d.role.noun, setErr)
	}

	// What the keychain gives back must be what was given to it, before anything
	// is sealed to it: a keychain that keeps half a key would wrap the owner's keys
	// where nothing can open them.
	back, err := d.keychain.Get(ctx, account)
	if err != nil {
		return fmt.Errorf("the key that wraps %s could not be read back from the keychain: %w", d.role.noun, err)
	}
	if back != string(text) {
		return fmt.Errorf("the keychain did not keep the key that wraps %s as it was given", d.role.noun)
	}

	bundle, err := marshalBundle(o)
	if err != nil {
		return err
	}
	defer clear(bundle)
	sealed, err := crypto.Seal(bundle, []crypto.Recipient{device.Recipient()}, wrapLimits)
	if err != nil {
		return err
	}
	if err := writeNew(d.file(d.role.wrapped), marshalWrapped(id, sealed), d.role.errExists); err != nil {
		return err
	}
	d.remember(account)
	return nil
}

// givenUp reports whether a call to the keychain was stopped by the clock or by
// the owner, which says nothing about whether the keychain took what it was given.
func givenUp(err error) bool {
	return errors.Is(err, keychain.ErrTimeout) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// LoadOwner reads the owner's keys, from whichever of the two kinds the folder
// holds. A file that other users can read is made private first. Anything that is
// not exactly what SaveOwner writes is an error that says which file, and nothing
// is repaired or replaced. A folder that holds both kinds is [ErrBothKinds].
func (d *Dir) LoadOwner(ctx context.Context) (*Owner, error) {
	if d.role != ownerRole {
		return nil, d.wrongRole("LoadOwner", ownerRole)
	}
	return d.load(ctx)
}

// load is LoadOwner and LoadAgent.
func (d *Dir) load(ctx context.Context) (*Owner, error) {
	wrapped, plain, err := d.kinds()
	switch {
	case err != nil:
		return nil, err
	case wrapped && plain:
		return nil, d.role.errBothKinds
	case wrapped:
		return d.loadWrapped(ctx)
	}
	return d.loadPlain()
}

// loadWrapped reads the wrapped file and opens it with the key from the keychain.
func (d *Dir) loadWrapped(ctx context.Context) (*Owner, error) {
	path := d.file(d.role.wrapped)
	b, err := readPrivate(path, maxWrappedFile(), 0)
	if err != nil {
		return nil, err
	}
	id, sealed, err := parseWrapped(b)
	clear(b)
	if err != nil {
		return nil, fileError(path, err)
	}
	if d.keychain == nil {
		return nil, d.role.errNoKeychain
	}
	text, err := d.keychain.Get(ctx, id.account(d.role))
	switch {
	case errors.Is(err, keychain.ErrNotFound):
		return nil, d.role.errDeviceKeyMissing
	case err != nil:
		return nil, fmt.Errorf("%s could not be opened, because the keychain could not be used: %w", d.role.noun, err)
	}
	device, err := crypto.ParseIdentity([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("the keychain holds an entry for %s that is not a key this version reads: it was changed or damaged", d.role.noun)
	}
	defer device.Destroy()
	bundle, err := crypto.Open(sealed, device, wrapLimits)
	switch {
	case errors.Is(err, crypto.ErrWrongKey):
		return nil, fmt.Errorf("the key in the keychain is not the one that wrapped %s: the entry was replaced, so these keys cannot be opened", d.role.noun)
	case err != nil:
		return nil, fileError(path, errNotWrapped)
	}
	defer clear(bundle)
	o, err := parseBundle(bundle)
	if err != nil {
		return nil, fileError(path, err)
	}
	return o, nil
}

// loadPlain reads the two plain files.
func (d *Dir) loadPlain() (*Owner, error) {
	idBytes, err := readPrivate(d.file(d.role.identity), maxIdentityFile, 0)
	if err != nil {
		return nil, err
	}
	defer clear(idBytes)
	id, err := crypto.ParseIdentity(idBytes)
	if err != nil {
		return nil, fmt.Errorf("%s does not hold %s identity that this version reads: restore it from a backup (it is never replaced on its own)", d.file(d.role.identity), an(d.role.kind))
	}
	seed, err := readPrivate(d.file(d.role.signing), crypto.SigningKeySize, crypto.SigningKeySize)
	if err != nil {
		id.Destroy()
		return nil, err
	}
	defer clear(seed)
	sk, err := crypto.ParseSigningKey(seed)
	if err != nil {
		id.Destroy()
		return nil, fmt.Errorf("%s does not hold %s signing key that this version reads: restore it from a backup (it is never replaced on its own)", d.file(d.role.signing), an(d.role.kind))
	}
	return &Owner{Identity: id, Signing: sk}, nil
}

// RemoveOwner removes the owner's key files, and the entry in the keychain that
// holds the key that wrapped them. It is for taking back what a setup that did
// not finish had just made, and for nothing else.
func (d *Dir) RemoveOwner(ctx context.Context) error {
	if d.role != ownerRole {
		return d.wrongRole("RemoveOwner", ownerRole)
	}
	return d.remove(ctx)
}

// remove is RemoveOwner and RemoveAgent.
func (d *Dir) remove(ctx context.Context) error {
	first := d.removeWrapped(ctx)
	for _, name := range d.role.plain() {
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
	return privatefs.ReadFile(path, most, exact)
}

// linkNew puts a finished file in its place without replacing one that is there.
// It is a variable only so that a test can make the second key file fail.
var linkNew = os.Link

// writeNew writes data to a new file with mode 0600, whole or not at all, and
// flushes the folder (see [privatefs.Ops.WriteNew]). A file that is there is
// exists, the error of the folder's role for keys that are there already.
func writeNew(path string, data []byte, exists error) error {
	err := privatefs.Ops{Link: linkNew, SyncFolder: syncFolder}.WriteNew(path, data, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return exists
	}
	return err
}

// an puts the right article in front of a word of a message: "an owner", "an agent".
func an(word string) string { return "an " + word }

// syncFolder flushes a folder, so that the files linked into it survive a power
// cut. It is a variable only so that a test can see it is called.
var syncFolder = privatefs.SyncFolder

// sameKeys reports whether two owners hold the same keys, by their public halves.
func sameKeys(a, b *Owner) bool {
	return a.Recipient() == b.Recipient() && a.VerifyingKey() == b.VerifyingKey()
}
