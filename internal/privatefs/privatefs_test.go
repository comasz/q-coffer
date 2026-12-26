package privatefs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const fakeContent = "test-value-not-a-real-secret"

func skipWithoutModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("modes are not kept on this system")
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test's own temporary folder
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEnsureFolderMakesAPrivateFolderEvenWithAnOpenUmask(t *testing.T) {
	skipWithoutModes(t)
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	path := filepath.Join(t.TempDir(), "a", "keys")
	if err := EnsureFolder(path, "the test's keys"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v: %v", info, err)
	}
	// Used again as it is.
	if err := EnsureFolder(path, "the test's keys"); err != nil {
		t.Fatalf("a private folder was refused: %v", err)
	}
}

func TestEnsureFolderRefusesWhatCannotBeUsedAndNamesIt(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ path, want string }{
		"no path":      {"", "there is no folder for the test's keys"},
		"a file":       {file, file + " is not a folder"},
		"under a file": {filepath.Join(file, "x"), "the folder for the test's keys (" + filepath.Join(file, "x") + ")"},
	} {
		err := EnsureFolder(tc.path, "the test's keys")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want it to say %q", name, err, tc.want)
		}
	}
	skipWithoutModes(t)
	loose := filepath.Join(dir, "loose")
	if err := os.Mkdir(loose, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o750, 0o705, 0o755, 0o770} {
		if err := os.Chmod(loose, mode); err != nil { //nolint:gosec // a test folder, made loose on purpose
			t.Fatal(err)
		}
		err := EnsureFolder(loose, "the test's keys")
		if err == nil || !strings.Contains(err.Error(), "can be opened by other users") {
			t.Errorf("mode %v: %v", mode, err)
		}
		// Refused, and left as it was.
		if info, _ := os.Stat(loose); info.Mode().Perm() != mode {
			t.Errorf("a refused folder was changed from %v to %v", mode, info.Mode().Perm())
		}
	}
}

func TestOpenRefusesAnythingButAPlainFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte(fakeContent), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	for name, path := range map[string]string{"a link": link, "a folder": dir} {
		f, err := Open(path)
		if err == nil || !strings.Contains(err.Error(), "is not a plain file") {
			if f != nil {
				_ = f.Close()
			}
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestAMissingFileIsNotExistAndSaysWhatToDo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gone")
	for name, call := range map[string]func() error{
		"Open":     func() error { _, err := Open(path); return err },
		"ReadFile": func() error { _, err := ReadFile(path, 10, 0); return err },
	} {
		err := call()
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v is not ErrNotExist", name, err)
		}
		if err == nil || !strings.Contains(err.Error(), path+" is missing: restore it from a backup") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Something else that is wrong with the path is not "missing".
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(file, "x")); err == nil || strings.Contains(err.Error(), "restore it from a backup") {
		t.Errorf("a path under a file: %v", err)
	}
}

func TestReadFileHoldsTheSizeAndTightensTheMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte(fakeContent), 0o600); err != nil {
		t.Fatal(err)
	}
	n := len(fakeContent)
	for name, tc := range map[string]struct {
		most, exact int
		ok          bool
	}{
		"exact":            {n, n, true},
		"most equals size": {n, 0, true},
		"room to spare":    {n + 100, 0, true},
		"one too many":     {n - 1, 0, false},
		"exact too small":  {n + 100, n - 1, false},
		"exact too big":    {n + 100, n + 1, false},
	} {
		b, err := ReadFile(path, tc.most, tc.exact)
		if tc.ok && (err != nil || string(b) != fakeContent) {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if !tc.ok && (err == nil || b != nil || !strings.Contains(err.Error(), "not the right size")) {
			t.Errorf("%s: got %q %v", name, b, err)
		}
		if err != nil && strings.Contains(err.Error(), fakeContent) {
			t.Errorf("%s: the error holds the file's content", name)
		}
	}
	skipWithoutModes(t)
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // a loose file on purpose
		t.Fatal(err)
	}
	if _, err := ReadFile(path, n, n); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("a file other users could read was left at %v", info.Mode().Perm())
	}
}

func TestWriteNewWritesWholeFilesWithTheModeAskedFor(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o600, 0o644} {
		path := filepath.Join(dir, "file-"+mode.String())
		if err := (Ops{}).WriteNew(path, []byte(fakeContent), mode); err != nil {
			t.Fatal(err)
		}
		if got := read(t, path); got != fakeContent {
			t.Errorf("the file holds %q", got)
		}
		if runtime.GOOS != "windows" {
			if info, _ := os.Stat(path); info.Mode().Perm() != mode {
				t.Errorf("mode %v, want %v", info.Mode().Perm(), mode)
			}
		}
	}
	if got := names(t, dir); len(got) != 2 {
		t.Fatalf("what is left in the folder: %v", got)
	}
}

func TestWriteNewNeverReplacesAFileThatIsThere(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("an earlier file"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := (Ops{}).WriteNew(path, []byte(fakeContent), 0o600)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got %v, want ErrExist", err)
	}
	if got := read(t, path); got != "an earlier file" {
		t.Fatalf("the file that was there now holds %q", got)
	}
	if got := names(t, dir); len(got) != 1 {
		t.Fatalf("a temporary file was left: %v", got)
	}
	// Not through a link either: the link is a file that is there.
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if err := (Ops{}).WriteNew(link, []byte(fakeContent), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("a link in the place: %v", err)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the file was written through the link")
	}
}

func TestWriteNewFailuresLeaveNothingBehind(t *testing.T) {
	boom := errors.New("the disk said no")
	for name, tc := range map[string]struct {
		ops     Ops
		want    string
		isExist bool
	}{
		"the link fails":   {Ops{Link: func(string, string) error { return boom }}, "could not be written", false},
		"the folder fails": {Ops{SyncFolder: func(string) error { return boom }}, "could not be made durable", false},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		err := tc.ops.WriteNew(path, []byte(fakeContent), 0o600)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, boom) {
			t.Errorf("%s: got %v", name, err)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%s: left %v", name, got)
		}
		if err != nil && strings.Contains(err.Error(), fakeContent) {
			t.Errorf("%s: the error holds the content", name)
		}
	}
	// A folder that is not there cannot be written to.
	if err := (Ops{}).WriteNew(filepath.Join(t.TempDir(), "no", "key"), []byte(fakeContent), 0o600); err == nil {
		t.Fatal("a file was written in a folder that is not there")
	}
}

func TestWriteNewFlushesTheFolderAfterTheLinkAndOnlyThen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	var order []string
	ops := Ops{
		Link: func(o, n string) error {
			order = append(order, "link")
			return os.Link(o, n)
		},
		SyncFolder: func(d string) error {
			if d != dir {
				t.Errorf("flushed %s, want %s", d, dir)
			}
			// The file is in its place when the folder is flushed.
			if got := read(t, path); got != fakeContent {
				t.Errorf("at the flush the file holds %q", got)
			}
			order = append(order, "sync")
			return nil
		},
	}
	if err := ops.WriteNew(path, []byte(fakeContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "link,sync" {
		t.Fatalf("order: %v", order)
	}
	// A path that is taken is not flushed: nothing was written.
	order = nil
	if err := ops.WriteNew(path, []byte("other"), 0o600); !errors.Is(err, fs.ErrExist) || strings.Join(order, ",") != "link" {
		t.Fatalf("a taken path: %v, %v", err, order)
	}
}

func TestRacingWritersLeaveExactlyOneWinnerAndWholeContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	const writers = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	won, lost := 0, 0
	bodies := make([][]byte, writers)
	for i := range bodies {
		bodies[i] = bytes.Repeat([]byte{byte('a' + i)}, 4096)
	}
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := (Ops{}).WriteNew(path, bodies[i], 0o600)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won++
			case errors.Is(err, fs.ErrExist):
				lost++
			default:
				t.Errorf("writer %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if won != 1 || lost != writers-1 {
		t.Fatalf("%d won and %d lost", won, lost)
	}
	got := []byte(read(t, path))
	whole := false
	for _, b := range bodies {
		whole = whole || bytes.Equal(got, b)
	}
	if !whole {
		t.Fatal("the file is a mixture of writers")
	}
	if left := names(t, dir); len(left) != 1 {
		t.Fatalf("left in the folder: %v", left)
	}
}

func TestSyncFolderNeedsAFolderThatIsThere(t *testing.T) {
	if err := SyncFolder(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := SyncFolder(filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Fatal("a folder that is not there was flushed")
	}
}
