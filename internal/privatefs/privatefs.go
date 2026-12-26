package privatefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// EnsureFolder makes the folder at path with mode 0700, or checks that the one
// that is there can be used: a directory that only its owner can open. what says
// in plain words what the folder is for ("the owner's keys"), for the messages.
// A folder that other users can open is refused, never changed, because the files
// already in it may have been read.
func EnsureFolder(path, what string) error {
	if path == "" {
		return fmt.Errorf("there is no folder for %s", what)
	}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("the folder for %s (%s) could not be made: %w", what, path, err)
		}
		// A folder needs its search bit; the umask may have taken bits away, and
		// this never adds any that the owner does not have.
		if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // see above
			return fmt.Errorf("the folder for %s (%s) could not be made private: %w", what, path, err)
		}
	case err != nil:
		return fmt.Errorf("the folder for %s (%s) could not be read: %w", what, path, err)
	case !info.IsDir():
		return fmt.Errorf("%s is not a folder", path)
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("the folder for %s (%s) can be opened by other users; make it private first (chmod 700)", what, path)
	}
	return nil
}

// missing is the error for a file that is not there. It says what to do, and
// still answers errors.Is(err, fs.ErrNotExist) so that a caller can tell a first
// start from a damaged file.
type missing struct{ path string }

func (m missing) Error() string        { return m.path + " is missing: restore it from a backup" }
func (m missing) Is(target error) bool { return target == fs.ErrNotExist }

// Open opens a regular file for reading and refuses a link, a folder or a device
// in its place. What was opened must be the file that was looked at: a file that
// was swapped for a link or a device in between is not used. A missing file
// is an error that satisfies errors.Is(err, fs.ErrNotExist).
func Open(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, missing{path}
		}
		return nil, fmt.Errorf("%s could not be read: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file, so it was not used", path)
	}
	f, err := os.Open(path) //nolint:gosec // the caller names a file in its own private folder
	if err != nil {
		return nil, fmt.Errorf("%s could not be opened: %w", path, err)
	}
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a plain file, so it was not used", path)
	}
	return f, nil
}

// ReadFile reads a private file with [Open]. A file other users can read is made
// private first (on systems that have modes), and at most most bytes are read: a
// longer file is refused. If exact is not 0 the file must be exactly that long.
func ReadFile(path string, most, exact int) ([]byte, error) {
	f, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read only
	if err := Tighten(f, path); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(most)+1))
	if err != nil || len(b) > most || (exact != 0 && len(b) != exact) {
		clear(b)
		return nil, fmt.Errorf("%s is not a key file of this version (it could not be read, or is not the right size)", path)
	}
	return b, nil
}

// Tighten makes an open file private to its owner if other users can read it, on
// systems that have modes. path is for the message only.
func Tighten(f *os.File, path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%s could not be read: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("%s can be read by other users and could not be made private: %w", path, err)
		}
	}
	return nil
}

// Ops are the two system calls that a test may need to make fail. The zero value
// uses the real ones.
type Ops struct {
	// Link puts a finished file in its place without replacing one that is there
	// (os.Link).
	Link func(oldname, newname string) error
	// SyncFolder flushes a folder (SyncFolder).
	SyncFolder func(dir string) error
}

// WriteNew writes data to a new file with the given mode, whole or not at all: it
// is written to a file of its own next to it, flushed, and linked into place, so
// a file that somebody made in the meantime is never overwritten and a reader
// never sees half a file. The folder is flushed too, so that a power cut cannot
// take the file's place in it away after the caller has been told it is kept.
// If the path is taken the error satisfies errors.Is(err, fs.ErrExist).
func (o Ops) WriteNew(path string, data []byte, mode os.FileMode) error {
	link, syncFolder := o.Link, o.SyncFolder
	if link == nil {
		link = os.Link
	}
	if syncFolder == nil {
		syncFolder = SyncFolder
	}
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
	if err := tmp.Chmod(mode); err != nil {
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
	if err := link(name, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fs.ErrExist
		}
		return fmt.Errorf("%s could not be written: %w", path, err)
	}
	if err := syncFolder(filepath.Dir(path)); err != nil {
		_ = os.Remove(path) // this call linked it a moment ago
		return fmt.Errorf("%s could not be made durable: %w", path, err)
	}
	return nil
}

// SyncFolder flushes a folder, so that the files linked into it survive a power
// cut. A system whose folders cannot be flushed (Windows) is left to flush them
// itself.
func SyncFolder(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir) //nolint:gosec // a private folder the caller chose
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
