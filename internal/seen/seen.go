package seen

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/privatefs"
)

// FolderName is the name of the memory's folder inside the folder of the owner's
// keys.
const FolderName = "seen"

// what the folder is for, in the words of its messages.
const what = "what this computer has seen of the vault"

// The bytes of a file. Every field has a fixed size and a fixed place; the name of
// the file says the same about the item and the number, and the two must agree.
//
//	offset size  field
//	0      1     the file format (1)
//	1      1     the kind of file (1: the newest version of an item that was seen)
//	2      16    the item id
//	18     8     the version number, big endian
//	26     64    the digest of that version ([crypto.ItemRecordDigest])
//
// A later format is a new format byte, never a change to these.
const (
	format      byte = 1
	kindVersion byte = 1

	fileLen = 2 + crypto.ItemIDSize + 8 + crypto.ItemDigestSize
)

// maxFiles is how many files the folder may hold before it is taken for damaged:
// one for each secret the vault holds, and a leftover or two. It is a bound on
// what is read, a fact about the folder, not a setting.
var maxFiles = 1_000_000

// ID is the random id of an item.
type ID = [crypto.ItemIDSize]byte

// Digest names one version of an item.
type Digest = crypto.ItemDigest

// Version is the newest version of an item that this computer has seen.
type Version struct {
	Number int
	Digest Digest
}

// Errors. None holds a name, a note or a value, and none holds more than the
// numbers of versions and the name of a file in the folder, which is an item id.
var (
	// ErrRolledBack means the vault shows a version of a secret that is older than
	// one this computer has seen: the vault was restored from an older copy, or
	// somebody who can change its file is hiding the newer versions.
	ErrRolledBack = errors.New("the vault shows an older version of this secret than this computer has seen")
	// ErrForked means the vault shows a version under a number this computer has
	// seen, and it is not the one it saw. The owner signed two versions with one
	// number (two devices, or a vault restored and then added to), or the vault made
	// one up that the owner's signature does not cover.
	ErrForked = errors.New("the vault shows another version of this secret under a number this computer has already seen")
	// ErrDamaged means a file in the folder is not one that this program wrote or
	// has been changed, and the memory is not used: a file that is ignored would
	// lower what it protects without a word.
	ErrDamaged = errors.New("what this computer remembers of the vault is damaged")
	// ErrBadVersion means a version to remember has no item id or a number below 1.
	ErrBadVersion = errors.New("a version to remember needs an item id and a number from 1")
)

// Memory is what this computer has seen of one vault. It is safe for concurrent
// use, and several handles on one folder (other commands, other programs) work
// together: each writes only files that are not there, so none can take away what
// another has written.
type Memory struct {
	dir   string
	files privatefs.Ops

	mu    sync.Mutex
	known map[ID]Version
	// onDisk is every number that has a file here, by item: the highest is in
	// known, and the older ones are removed when a newer one is written.
	onDisk map[ID][]int
}

// Open reads what the folder holds. A folder that is not there is a memory that
// holds nothing: it is made when the first version is written. A folder that
// other users can open is refused, as is any file in it that is not one this
// program wrote (see [ErrDamaged]). Files whose names begin with a dot, which are
// the half-written files of a command that was stopped, and what a file manager
// adds, are left alone.
func Open(dir string) (*Memory, error) {
	m := &Memory{dir: dir}
	if err := m.reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// errVanished means a file that was listed in the folder was gone when it was
// read. Another command removes the files of the older versions of an item once a
// newer one is written, so this is not damage: it means the folder has changed
// since it was listed, and a newer file is there to be found.
var errVanished = errors.New("a file of the memory was removed while it was read")

// scanPasses is how often the folder is read again when files vanish under the
// reader, which only a number of other commands removing old files at the same
// moment can make happen more than once.
const scanPasses = 8

// reload reads the folder again, and makes what it finds what this handle knows.
func (m *Memory) reload() error {
	for range scanPasses {
		known, onDisk, err := m.scan()
		if errors.Is(err, errVanished) {
			continue
		}
		if err != nil {
			return err
		}
		m.known, m.onDisk = known, onDisk
		return nil
	}
	return fmt.Errorf("the folder %s keeps changing while it is read, so it was not used: is another program writing to it?", m.dir)
}

// listed is called between the listing of the folder and the reading of its
// files; a test uses it to be another command that writes in that moment.
var listed func()

// scan reads every file in the folder once.
func (m *Memory) scan() (map[ID]Version, map[ID][]int, error) {
	known, onDisk := map[ID]Version{}, map[ID][]int{}
	// A link in the folder's place is not followed: the memory is private state,
	// and a folder that something else points at is not where it was left.
	switch info, err := os.Lstat(m.dir); {
	case errors.Is(err, fs.ErrNotExist):
		return known, onDisk, nil
	case err != nil:
		return nil, nil, fmt.Errorf("the folder %s could not be read: %w", m.dir, err)
	case !info.IsDir():
		return nil, nil, fmt.Errorf("%s is not a folder, so it was not used", m.dir)
	}
	if err := privatefs.EnsureFolder(m.dir, what); err != nil {
		return nil, nil, err
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, nil, fmt.Errorf("the folder %s could not be read: %w", m.dir, err)
	}
	if listed != nil {
		listed()
	}
	if len(entries) > maxFiles {
		return nil, nil, fmt.Errorf("%w: the folder %s holds more than %d files", ErrDamaged, m.dir, maxFiles)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		id, number, digest, err := readFile(filepath.Join(m.dir, name), name)
		if err != nil {
			return nil, nil, err
		}
		onDisk[id] = append(onDisk[id], number)
		if have, ok := known[id]; !ok || number > have.Number {
			known[id] = Version{Number: number, Digest: digest}
		}
	}
	return known, onDisk, nil
}

// Path is the folder.
func (m *Memory) Path() string { return m.dir }

// Len is the number of items this computer has seen.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.known)
}

// Highest is the newest version this computer has seen of an item, and false if
// it has seen none.
func (m *Memory) Highest(id ID) (Version, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.known[id]
	return v, ok
}

// IDs are the items this computer has seen, in the order of their ids.
func (m *Memory) IDs() []ID {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ID, 0, len(m.known))
	for id := range m.known {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b ID) int { return slices.Compare(a[:], b[:]) })
	return out
}

// Observe compares a version that the vault shows, and that the caller has
// checked with the owner's signature, with what this computer has seen of the
// item, and remembers it if it is new or newer.
//
//   - A number below the highest seen is [ErrRolledBack]; nothing is written.
//   - The highest number with another digest is [ErrForked]; nothing is written.
//   - The highest number with the same digest is the version again; nothing is
//     written.
//   - A higher number, or an item not seen before, is written to the folder, and
//     only after it is flushed does Observe return nil. If it cannot be written
//     the error says so and nothing is remembered: a vault that cannot be
//     remembered is not one to carry on with as if it were.
//
// The number can only go up: there is no way to lower or remove one, except
// [Forget] for all of them.
func (m *Memory) Observe(id ID, number int, digest Digest) error {
	if id == (ID{}) || number < 1 {
		return ErrBadVersion
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for range scanPasses {
		if have, ok := m.known[id]; ok {
			switch {
			case number < have.Number:
				return fmt.Errorf("%w (it shows version %d, and this computer has seen version %d)", ErrRolledBack, number, have.Number)
			case number == have.Number && digest != have.Digest:
				return fmt.Errorf("%w (version %d)", ErrForked, number)
			case number == have.Number:
				return nil
			}
		}
		err := m.write(id, number, digest)
		if errors.Is(err, errVanished) {
			// The file in the way was another command's, and it is gone again
			// because that command wrote a newer version. Look at the folder as it
			// is now, and decide again.
			if err := m.reload(); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		m.known[id] = Version{Number: number, Digest: digest}
		m.onDisk[id] = append(m.onDisk[id], number)
		m.prune(id, number)
		return nil
	}
	return fmt.Errorf("the folder %s keeps changing while it is written, so nothing was remembered: is another program writing to it?", m.dir)
}

// write puts the file of a version in the folder. A file that is there already
// was written by another handle on the folder: it is the same version, or the
// vault has shown two. If that file is gone again by the time it is read, the
// answer is errVanished.
func (m *Memory) write(id ID, number int, digest Digest) error {
	if err := m.ensureFolder(); err != nil {
		return err
	}
	name := fileName(id, number)
	path := filepath.Join(m.dir, name)
	err := m.files.WriteNew(path, encode(id, number, digest), 0o600)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		_, _, have, err := readFile(path, name)
		if err != nil {
			return err
		}
		if have != digest {
			return fmt.Errorf("%w (version %d)", ErrForked, number)
		}
		return nil
	}
	return fmt.Errorf("this computer could not remember what the vault shows: %w", err)
}

// ensureFolder makes the folder if it is not there, and flushes the folder that
// holds it, so that a power cut does not take the new folder away with the files
// that were reported kept.
func (m *Memory) ensureFolder() error {
	_, err := os.Stat(m.dir)
	missing := errors.Is(err, fs.ErrNotExist)
	if err := privatefs.EnsureFolder(m.dir, what); err != nil {
		return err
	}
	if !missing {
		return nil
	}
	sync := m.files.SyncFolder
	if sync == nil {
		sync = privatefs.SyncFolder
	}
	if err := sync(filepath.Dir(m.dir)); err != nil {
		return fmt.Errorf("the folder %s could not be made durable: %w", m.dir, err)
	}
	return nil
}

// prune removes the files of the item's versions below number. It is for tidiness
// only: the highest number counts, so a file that cannot be removed is left
// where it is and changes nothing, and is not tried again.
func (m *Memory) prune(id ID, number int) {
	kept := m.onDisk[id][:0]
	for _, n := range m.onDisk[id] {
		if n >= number {
			kept = append(kept, n)
			continue
		}
		_ = os.Remove(filepath.Join(m.dir, fileName(id, n)))
	}
	m.onDisk[id] = kept
}

// fileName is the name of the file of one version of one item.
func fileName(id ID, number int) string {
	return hex.EncodeToString(id[:]) + "-" + strconv.Itoa(number)
}

// parseName reads a file name back. There is one spelling for each version (the
// id in lower case hex, the number in decimal with no sign and no leading zero),
// and anything else is not a name.
func parseName(name string) (ID, int, bool) {
	idPart, numPart, ok := strings.Cut(name, "-")
	if !ok || len(idPart) != 2*crypto.ItemIDSize {
		return ID{}, 0, false
	}
	b, err := hex.DecodeString(idPart)
	if err != nil || hex.EncodeToString(b) != idPart {
		return ID{}, 0, false
	}
	n, err := strconv.ParseInt(numPart, 10, 0)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != numPart {
		return ID{}, 0, false
	}
	id := ID(b)
	if id == (ID{}) {
		return ID{}, 0, false
	}
	return id, int(n), true
}

// encode returns the bytes of a version's file.
func encode(id ID, number int, digest Digest) []byte {
	b := make([]byte, 0, fileLen)
	b = append(b, format, kindVersion)
	b = append(b, id[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(number)) //nolint:gosec // checked to be 1 or more by every caller
	return append(b, digest[:]...)
}

func damaged(name, why string) error {
	return fmt.Errorf("%w: the file %s %s", ErrDamaged, name, why)
}

// parseFile checks the bytes of a file against its name and reads them.
func parseFile(name string, b []byte) (ID, int, Digest, error) {
	id, number, ok := parseName(name)
	if !ok {
		return ID{}, 0, Digest{}, damaged(name, "is not one that this program makes")
	}
	if len(b) != fileLen || b[0] != format || b[1] != kindVersion {
		return ID{}, 0, Digest{}, damaged(name, "is not in a form this program reads")
	}
	if ID(b[2:2+crypto.ItemIDSize]) != id || binary.BigEndian.Uint64(b[2+crypto.ItemIDSize:]) != uint64(number) { //nolint:gosec // number is 1 or more
		return ID{}, 0, Digest{}, damaged(name, "says something other than its name")
	}
	return id, number, Digest(b[2+crypto.ItemIDSize+8:]), nil
}

// readFile reads one file of the folder. Only a plain file is read, never a link
// or a folder in its place, and a file other users can read is made private.
func readFile(path, name string) (ID, int, Digest, error) {
	if _, _, ok := parseName(name); !ok {
		return ID{}, 0, Digest{}, damaged(name, "is not one that this program makes")
	}
	f, err := privatefs.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ID{}, 0, Digest{}, errVanished
		}
		return ID{}, 0, Digest{}, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	defer f.Close() //nolint:errcheck // read only
	if err := privatefs.Tighten(f, path); err != nil {
		return ID{}, 0, Digest{}, err
	}
	b, err := io.ReadAll(io.LimitReader(f, fileLen+1))
	if err != nil {
		return ID{}, 0, Digest{}, fmt.Errorf("the file %s could not be read: %w", name, err)
	}
	return parseFile(name, b)
}

// Forgotten says what [Forget] took away.
type Forgotten struct {
	// Items is how many items this computer had seen.
	Items int
	// Left are the names of what was in the folder and is not this program's,
	// which was not touched and which [Open] would refuse. Names with a dot in
	// front, which [Open] leaves alone, are not in it.
	Left []string
}

// Forget removes everything this program keeps in the folder, whether it can be
// read or not, so that the next [Open] has seen nothing and takes what the vault
// shows as its starting point. It is how the owner says "I know the vault is older
// now, I restored it". It never follows a link, and leaves anything it did not
// write (see [Forgotten.Left]); the folder goes too if nothing at all is left in
// it. A
// folder that is not there is nothing to forget.
func Forget(dir string) (Forgotten, error) {
	var out Forgotten
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return out, nil
	case err != nil:
		return out, fmt.Errorf("the folder %s could not be read: %w", dir, err)
	case !info.IsDir():
		return out, fmt.Errorf("%s is not a folder", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out, fmt.Errorf("the folder %s could not be read: %w", dir, err)
	}
	ids := map[ID]bool{}
	for _, e := range entries {
		name := e.Name()
		id, _, isVersion := parseName(name)
		if !isVersion && !isLeftover(name) {
			// A name with a dot in front is not read by Open and so is no harm to
			// the memory; it is not this program's to remove, and not worth a word.
			if !strings.HasPrefix(name, ".") {
				out.Left = append(out.Left, name)
			}
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, fmt.Errorf("the file %s could not be removed: %w", name, err)
		}
		if isVersion {
			ids[id] = true
		}
	}
	out.Items = len(ids)
	if len(out.Left) == 0 {
		_ = os.Remove(dir) // a folder with something in it stays
	}
	return out, nil
}

// isLeftover says whether a name is a half-written file of this program: a dot,
// the name of a version, and ".tmp-" with whatever follows.
func isLeftover(name string) bool {
	rest, ok := strings.CutPrefix(name, ".")
	if !ok {
		return false
	}
	version, _, ok := strings.Cut(rest, ".tmp-")
	if !ok {
		return false
	}
	_, _, ok = parseName(version)
	return ok
}
