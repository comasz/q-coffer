package seen

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/q-coffer/internal/privatefs"
)

// small turns a small number of a test into a byte.
func small(n int) byte { return byte(n) } //nolint:gosec // the test's numbers are small

// id and digest make fake ones that differ from each other.
func id(n byte) ID {
	var out ID
	for i := range out {
		out[i] = n + byte(i)
	}
	return out
}

func digest(n byte) Digest {
	var out Digest
	for i := range out {
		out[i] = n ^ byte(i)
	}
	return out
}

// folder is a memory folder that is not there yet, inside a private folder like
// the owner's keys folder.
func folder(t *testing.T) string {
	t.Helper()
	keys := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(keys, FolderName)
}

func open(t *testing.T, dir string) *Memory {
	t.Helper()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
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

// modelFile writes the bytes of a file as the package doc says, without the code
// under test.
func modelFile(i ID, number uint64, d Digest) []byte {
	b := []byte{1, 1}
	b = append(b, i[:]...)
	b = binary.BigEndian.AppendUint64(b, number)
	return append(b, d[:]...)
}

func hexID(i ID) string { return hex.EncodeToString(i[:]) }

func modelName(i ID, number int) string {
	return fmt.Sprintf("%s-%d", hexID(i), number)
}

func TestNothingIsRememberedOfAVaultThatWasNeverSeen(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if m.Len() != 0 || len(m.IDs()) != 0 {
		t.Errorf("a new memory holds %d items", m.Len())
	}
	if _, ok := m.Highest(id(1)); ok {
		t.Error("a new memory has seen an item")
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("opening a memory made its folder: %v", err)
	}
	if m.Path() != dir {
		t.Errorf("path %q", m.Path())
	}
}

func TestAVersionIsRememberedInAFileOfTheSpecifiedForm(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 3, digest(7)); err != nil {
		t.Fatal(err)
	}
	want := modelName(id(1), 3)
	if got := names(t, dir); !slices.Equal(got, []string{want}) {
		t.Fatalf("the folder holds %v, want [%s]", got, want)
	}
	b, err := os.ReadFile(filepath.Join(dir, want)) //nolint:gosec // the test's own folder
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, modelFile(id(1), 3, digest(7))) || len(b) != 90 || fileLen != 90 {
		t.Errorf("the file holds %x (%d bytes, constant %d)", b, len(b), fileLen)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{dir, filepath.Join(dir, want)} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s can be opened by other users: %v", p, info.Mode())
			}
		}
	}
	// A new handle on the folder has seen the same.
	again := open(t, dir)
	if v, ok := again.Highest(id(1)); !ok || v.Number != 3 || v.Digest != digest(7) || again.Len() != 1 {
		t.Errorf("reopened: %+v %v", v, ok)
	}
}

func TestANewerVersionReplacesTheOlderOnesAndNothingElse(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	for _, n := range []int{1, 2, 3} {
		if err := m.Observe(id(1), n, digest(small(n))); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Observe(id(2), 5, digest(9)); err != nil {
		t.Fatal(err)
	}
	want := []string{modelName(id(1), 3), modelName(id(2), 5)}
	slices.Sort(want)
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("the folder holds %v, want %v", got, want)
	}
	again := open(t, dir)
	if v, _ := again.Highest(id(1)); v.Number != 3 || v.Digest != digest(3) {
		t.Errorf("item 1: %+v", v)
	}
	if v, _ := again.Highest(id(2)); v.Number != 5 {
		t.Errorf("item 2: %+v", v)
	}
}

func TestTheSameVersionAgainWritesNothing(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 2, digest(1)); err != nil {
		t.Fatal(err)
	}
	links := 0
	m.files = privatefs.Ops{Link: func(a, b string) error { links++; return os.Link(a, b) }}
	for range 3 {
		if err := m.Observe(id(1), 2, digest(1)); err != nil {
			t.Fatal(err)
		}
	}
	if links != 0 {
		t.Errorf("the same version was written %d times", links)
	}
}

func TestAnOlderVersionIsARollbackAndNothingIsChanged(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 3, digest(3)); err != nil {
		t.Fatal(err)
	}
	before := names(t, dir)
	for _, n := range []int{1, 2} {
		err := m.Observe(id(1), n, digest(small(n)))
		if !errors.Is(err, ErrRolledBack) {
			t.Fatalf("version %d: %v", n, err)
		}
		// The words say both numbers, so that the owner sees what is wrong.
		if text := err.Error(); !strings.Contains(text, fmt.Sprintf("version %d", n)) || !strings.Contains(text, "version 3") {
			t.Errorf("the error does not say which versions: %v", err)
		}
	}
	if got := names(t, dir); !slices.Equal(got, before) {
		t.Errorf("the folder changed: %v", got)
	}
	if v, _ := m.Highest(id(1)); v.Number != 3 {
		t.Errorf("a rollback lowered what was seen: %+v", v)
	}
	// And so does a handle that opens the folder afresh.
	if err := open(t, dir).Observe(id(1), 2, digest(2)); !errors.Is(err, ErrRolledBack) {
		t.Errorf("after reopening: %v", err)
	}
}

func TestTheSameNumberWithAnotherDigestIsAForkAndNothingIsChanged(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 3, digest(3)); err != nil {
		t.Fatal(err)
	}
	err := m.Observe(id(1), 3, digest(4))
	if !errors.Is(err, ErrForked) || errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	if v, _ := m.Highest(id(1)); v.Digest != digest(3) {
		t.Error("a fork replaced what was seen")
	}
	b, _ := os.ReadFile(filepath.Join(dir, modelName(id(1), 3))) //nolint:gosec // the test's own folder
	if !bytes.Equal(b, modelFile(id(1), 3, digest(3))) {
		t.Error("a fork changed the file")
	}
}

func TestAVersionThatCannotBeRememberedIsRefused(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	for name, c := range map[string]struct {
		id ID
		n  int
	}{
		"no item": {ID{}, 1}, "number 0": {id(1), 0}, "number -1": {id(1), -1},
	} {
		if err := m.Observe(c.id, c.n, digest(1)); !errors.Is(err, ErrBadVersion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a refused version made the folder")
	}
}

// A long run of what a vault might show, against a model that says what has been
// seen: the highest number, with the digest that came with it. The memory never
// goes down, whatever the order, and a new handle on the folder agrees with it at
// every step.
func TestWhatWasSeenOnlyEverGoesUp(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a fixed seed, so that the run can be repeated
	dir := folder(t)
	m := open(t, dir)
	model := map[ID]Version{}
	for step := range 400 {
		i := id(small(1 + rng.IntN(4)))
		n := 1 + rng.IntN(6)
		d := digest(small(rng.IntN(3)))
		err := m.Observe(i, n, d)
		have, ok := model[i]
		switch {
		case ok && n < have.Number:
			if !errors.Is(err, ErrRolledBack) {
				t.Fatalf("step %d: %v", step, err)
			}
		case ok && n == have.Number && d != have.Digest:
			if !errors.Is(err, ErrForked) {
				t.Fatalf("step %d: %v", step, err)
			}
		default:
			if err != nil {
				t.Fatalf("step %d: %v", step, err)
			}
			if !ok || n > have.Number {
				model[i] = Version{n, d}
			}
		}
		if step%25 == 0 {
			m = open(t, dir) // another command, later
		}
		for item, want := range model {
			got, _ := m.Highest(item)
			if got != want {
				t.Fatalf("step %d: item %v has %+v, the model says %+v", step, item[0], got, want)
			}
		}
		if m.Len() != len(model) {
			t.Fatalf("step %d: %d items, the model has %d", step, m.Len(), len(model))
		}
	}
	// The folder holds one file for each item, the highest.
	var want []string
	for item, v := range model {
		want = append(want, modelName(item, v.Number))
	}
	slices.Sort(want)
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Errorf("the folder holds %v, want %v", got, want)
	}
}

func TestIDsAreInTheOrderOfTheirIDs(t *testing.T) {
	m := open(t, folder(t))
	for _, n := range []byte{9, 3, 7, 1} {
		if err := m.Observe(id(n), 1, digest(n)); err != nil {
			t.Fatal(err)
		}
	}
	got := m.IDs()
	if len(got) != 4 || !slices.IsSortedFunc(got, func(a, b ID) int { return slices.Compare(a[:], b[:]) }) {
		t.Errorf("ids: %v", got)
	}
}

// What was written to disk is checked when it is read: a file that is not the
// program's own is an error and never skipped, because a skipped file is a number
// that is quietly forgotten.
func TestDamageInTheFolderIsRefusedNotSkipped(t *testing.T) {
	good := modelName(id(1), 3)
	goodBytes := modelFile(id(1), 3, digest(1))
	cases := map[string]func(t *testing.T, dir string){
		"a file that is too short": func(t *testing.T, dir string) { write(t, dir, good, goodBytes[:89]) },
		"a file that is too long":  func(t *testing.T, dir string) { write(t, dir, good, append(bytes.Clone(goodBytes), 0)) },
		"an empty file":            func(t *testing.T, dir string) { write(t, dir, good, nil) },
		"another format": func(t *testing.T, dir string) {
			b := bytes.Clone(goodBytes)
			b[0] = 2
			write(t, dir, good, b)
		},
		"another kind": func(t *testing.T, dir string) {
			b := bytes.Clone(goodBytes)
			b[1] = 2
			write(t, dir, good, b)
		},
		"an item that is not the one in the name": func(t *testing.T, dir string) {
			b := bytes.Clone(goodBytes)
			b[2] ^= 1
			write(t, dir, good, b)
		},
		"a number that is not the one in the name": func(t *testing.T, dir string) {
			write(t, dir, good, modelFile(id(1), 4, digest(1)))
		},
		"a number of zero": func(t *testing.T, dir string) {
			write(t, dir, modelName(id(1), 0), modelFile(id(1), 0, digest(1)))
		},
		"the name of a number that is not canonical": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1))+"-03", modelFile(id(1), 3, digest(1)))
		},
		"a number with a sign": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1))+"-+3", modelFile(id(1), 3, digest(1)))
		},
		"a negative number": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1))+"--3", modelFile(id(1), 3, digest(1)))
		},
		"a number too large for a number": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1))+"-99999999999999999999", goodBytes)
		},
		"an item in capitals": func(t *testing.T, dir string) {
			write(t, dir, strings.ToUpper(hexID(id(1)))+"-3", goodBytes)
		},
		"an item that is too short": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1))[:30]+"-3", goodBytes)
		},
		"an item of zeros": func(t *testing.T, dir string) {
			write(t, dir, modelName(ID{}, 3), modelFile(ID{}, 3, digest(1)))
		},
		"a name with no number": func(t *testing.T, dir string) {
			write(t, dir, hexID(id(1)), goodBytes)
		},
		"a file that is none of the program's": func(t *testing.T, dir string) {
			write(t, dir, good, goodBytes)
			write(t, dir, "notes.txt", []byte("test-note-not-a-real-note"))
		},
		"a folder in the place of a file": func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, good), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a link in the place of a file": func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, goodBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, good)); err != nil {
				t.Skip("no links here")
			}
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			dir := folder(t)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			damage(t, dir)
			m, err := Open(dir)
			if !errors.Is(err, ErrDamaged) {
				t.Fatalf("opened: %v, %v", m, err)
			}
			// The error names the file and holds no more than the file name has.
			if strings.Contains(err.Error(), "test-note") {
				t.Errorf("the error holds the file's contents: %v", err)
			}
		})
	}
}

func write(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A damaged file next to good ones is still refused: the memory does not use what
// it can read and drop what it cannot.
func TestOneDamagedFileRefusesTheWholeMemory(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	for n := byte(1); n <= 3; n++ {
		if err := m.Observe(id(n), 2, digest(n)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, dir, modelName(id(9), 1), []byte("short"))
	if _, err := Open(dir); !errors.Is(err, ErrDamaged) {
		t.Fatalf("got %v", err)
	}
}

func TestFilesThatAreNotTheMemorysAreLeftAloneIfTheyBeginWithADot(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 2, digest(1)); err != nil {
		t.Fatal(err)
	}
	// What a stopped command leaves, and what a file manager adds.
	write(t, dir, "."+modelName(id(1), 5)+".tmp-12345", []byte("half"))
	write(t, dir, ".DS_Store", []byte("test-not-a-real-file"))
	again := open(t, dir)
	if v, _ := again.Highest(id(1)); v.Number != 2 || again.Len() != 1 {
		t.Errorf("a half-written file changed what was seen: %+v", v)
	}
}

func TestAFolderThatIsNotAFolderOrNotPrivateIsRefused(t *testing.T) {
	dir := folder(t)
	write(t, filepath.Dir(dir), FolderName, []byte("a file"))
	if _, err := Open(dir); err == nil {
		t.Error("a file in the place of the folder was taken")
	}
	if runtime.GOOS == "windows" {
		return
	}
	loose := folder(t)
	if err := os.Mkdir(loose, 0o755); err != nil { //nolint:gosec // the test makes a folder that others can open
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	if _, err := Open(loose); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a folder others can open: %v", err)
	}

	linked := folder(t)
	real := filepath.Join(filepath.Dir(linked), "elsewhere")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, linked); err != nil {
		t.Skip("no links here")
	}
	if _, err := Open(linked); err == nil {
		t.Error("a link in the place of the folder was followed")
	}
}

func TestAFileOthersCouldReadIsMadePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes here")
	}
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 2, digest(1)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, modelName(id(1), 2))
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the test loosens it
		t.Fatal(err)
	}
	open(t, dir)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
}

// A file that is not the program's is refused, and left exactly as it was: the
// program does not change the mode of what is not its own.
func TestAFileThatIsNotTheProgramsIsNotTouched(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes here")
	}
	dir := folder(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(path, []byte("test-note-not-a-real-note"), 0o644); err != nil { //nolint:gosec // loose on purpose
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrDamaged) {
		t.Fatalf("got %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the mode of a file that is not the program's changed: %v %v", info.Mode(), err)
	}
}

func TestAFolderOfMoreFilesThanThereCouldBeIsRefused(t *testing.T) {
	old := maxFiles
	maxFiles = 3
	t.Cleanup(func() { maxFiles = old })
	dir := folder(t)
	m := open(t, dir)
	for n := byte(1); n <= 3; n++ {
		if err := m.Observe(id(n), 1, digest(n)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("exactly the most: %v", err)
	}
	if err := m.Observe(id(4), 1, digest(4)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("one more: %v", err)
	}
}

// A disk that cannot take the file leaves the memory as it was: nothing half
// written is taken for a version that was seen, and the next try works.
func TestAVersionThatCannotBeWrittenIsNotRemembered(t *testing.T) {
	broken := errors.New("test-disk-full")
	for name, ops := range map[string]privatefs.Ops{
		"the file cannot be put in place": {Link: func(string, string) error { return broken }},
		"the folder cannot be flushed":    {SyncFolder: func(string) error { return broken }},
	} {
		t.Run(name, func(t *testing.T) {
			dir := folder(t)
			m := open(t, dir)
			m.files = ops
			// The first write also makes the folder, and flushes the one that holds it.
			err := m.Observe(id(1), 2, digest(1))
			if !errors.Is(err, broken) {
				t.Fatalf("got %v", err)
			}
			if _, ok := m.Highest(id(1)); ok || m.Len() != 0 {
				t.Error("a version that was not written was remembered")
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("the folder holds %v", names(t, dir))
			}
			if again := open(t, dir); again.Len() != 0 {
				t.Error("a new handle sees a version that was never written")
			}
			m.files = privatefs.Ops{}
			if err := m.Observe(id(1), 2, digest(1)); err != nil {
				t.Errorf("the next try: %v", err)
			}
		})
	}
}

func TestAFolderThatCannotBeFlushedIsNotRemembered(t *testing.T) {
	broken := errors.New("test-disk-full")
	dir := folder(t)
	m := open(t, dir)
	calls := 0
	m.files = privatefs.Ops{SyncFolder: func(path string) error {
		calls++
		if calls == 1 && path != filepath.Dir(dir) {
			t.Errorf("the first folder flushed is %s, want the one that holds the memory", path)
		}
		if calls == 1 {
			return broken
		}
		return nil
	}}
	if err := m.Observe(id(1), 2, digest(1)); !errors.Is(err, broken) {
		t.Fatalf("got %v", err)
	}
	if m.Len() != 0 {
		t.Error("remembered")
	}
}

// A second handle on the folder, as another command at the same time, makes its
// own files and takes none away; what the first one has not heard about is found
// when a file it wants to write is already there.
func TestTwoHandlesOnOneFolderDoNotTakeAnythingFromEachOther(t *testing.T) {
	dir := folder(t)
	a, b := open(t, dir), open(t, dir)
	if err := b.Observe(id(1), 3, digest(3)); err != nil {
		t.Fatal(err)
	}
	// a has not heard. The same version is fine; another under the number is a fork.
	if err := a.Observe(id(1), 3, digest(3)); err != nil {
		t.Errorf("the same version: %v", err)
	}
	// A handle that opened before another wrote does not know it, and learns of a
	// version under the same number when its own file is in the way.
	unaware := open(t, dir)
	d := open(t, dir)
	if err := d.Observe(id(2), 4, digest(4)); err != nil {
		t.Fatal(err)
	}
	if err := unaware.Observe(id(2), 4, digest(5)); !errors.Is(err, ErrForked) {
		t.Errorf("another version under the same number: %v", err)
	}
	if v, ok := unaware.Highest(id(2)); ok && v.Digest == digest(5) {
		t.Error("a fork was remembered")
	}
	// A new handle knows from the start.
	e := open(t, dir)
	if err := e.Observe(id(2), 4, digest(5)); !errors.Is(err, ErrForked) {
		t.Errorf("another version under the same number, for a handle that read it: %v", err)
	}
	// A stale handle that did not hear of version 4 writes version 5, and then 6 is
	// there: the highest counts.
	stale := open(t, dir)
	if err := d.Observe(id(2), 6, digest(6)); err != nil {
		t.Fatal(err)
	}
	if err := stale.Observe(id(2), 5, digest(5)); err != nil {
		t.Fatal(err) // it has not heard of 4 or 6, so 5 is news to it
	}
	final := open(t, dir)
	if v, _ := final.Highest(id(2)); v.Number != 6 || v.Digest != digest(6) {
		t.Errorf("the highest is %+v, want 6", v)
	}
	if err := final.Observe(id(2), 5, digest(5)); !errors.Is(err, ErrRolledBack) {
		t.Errorf("version 5 after 6: %v", err)
	}
}

// Many commands at once: whatever order they run in, what is remembered at the end
// is the highest number of each item, with the digest that came with it.
func TestManyWritersAtOnceLoseNothing(t *testing.T) {
	dir := folder(t)
	const handles, items, versions = 4, 6, 8
	var wg sync.WaitGroup
	for h := range handles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := Open(dir)
			if err != nil {
				t.Error(err)
				return
			}
			rng := rand.New(rand.NewPCG(uint64(h), 99)) //nolint:gosec // a fixed seed, so that the run can be repeated
			for _, k := range rng.Perm(items * versions) {
				i, n := id(small(1+k%items)), 1+k/items
				// The digest is the same for the same version in every handle.
				switch err := m.Observe(i, n, digest(small(n))); {
				case err == nil, errors.Is(err, ErrRolledBack):
				default:
					t.Errorf("item %d version %d: %v", i[0], n, err)
				}
			}
		}()
	}
	wg.Wait()
	m := open(t, dir)
	if m.Len() != items {
		t.Fatalf("%d items, want %d", m.Len(), items)
	}
	for k := range items {
		v, ok := m.Highest(id(small(1 + k)))
		if !ok || v.Number != versions || v.Digest != digest(versions) {
			t.Errorf("item %d: %+v", k, v)
		}
	}
}

// Another command removes the files of the older versions once a newer one is
// there. A file that is listed and gone when it is read is that, and not damage;
// the folder is read again, and the newer file is found.
func TestAFileThatVanishesWhileTheFolderIsReadIsNotDamage(t *testing.T) {
	dir := folder(t)
	other := open(t, dir)
	if err := other.Observe(id(1), 2, digest(2)); err != nil {
		t.Fatal(err)
	}
	passes := 0
	listed = func() {
		passes++
		if passes == 1 { // after the first listing, as another command would
			if err := other.Observe(id(1), 3, digest(3)); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { listed = nil })
	m, err := Open(dir)
	if err != nil {
		t.Fatalf("a file that vanished was taken for damage: %v", err)
	}
	if v, _ := m.Highest(id(1)); v.Number != 3 || v.Digest != digest(3) || passes != 2 {
		t.Errorf("the highest is %+v after %d readings, want version 3 after 2", v, passes)
	}
	if got := names(t, dir); !slices.Equal(got, []string{modelName(id(1), 3)}) {
		t.Errorf("the folder holds %v", got)
	}
}

func TestAFolderThatNeverStopsChangingIsNotUsed(t *testing.T) {
	dir := folder(t)
	if err := open(t, dir).Observe(id(1), 1, digest(1)); err != nil {
		t.Fatal(err)
	}
	n := 1
	listed = func() {
		if err := os.Remove(filepath.Join(dir, modelName(id(1), n))); err != nil {
			t.Error(err)
		}
		n++
		write(t, dir, modelName(id(1), n), modelFile(id(1), uint64(n), digest(1))) //nolint:gosec // small
	}
	t.Cleanup(func() { listed = nil })
	if _, err := Open(dir); err == nil || errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), "keeps changing") {
		t.Errorf("got %v", err)
	}
}

// The file in the way when a version is written is another command's. If that
// command has written a newer version and removed this one by the time it is
// read, the version is older than what was seen, and it is said so.
func TestAFileInTheWayThatVanishesMeansAnOlderVersion(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	other := open(t, dir)
	m.files = privatefs.Ops{Link: func(string, string) error {
		// Another command has just written version 4, and the file in the way, the
		// one for version 3, is gone: it is what that command removed.
		if err := other.Observe(id(1), 4, digest(4)); err != nil {
			t.Error(err)
		}
		return fs.ErrExist
	}}
	err := m.Observe(id(1), 3, digest(3))
	if !errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), "version 4") {
		t.Fatalf("got %v", err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{modelName(id(1), 4)}) {
		t.Errorf("the folder holds %v", got)
	}
}

func TestAFileInTheWayThatIsNeverThereIsGivenUpOn(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	tries := 0
	m.files = privatefs.Ops{Link: func(string, string) error { tries++; return fs.ErrExist }}
	err := m.Observe(id(1), 3, digest(3))
	if err == nil || !strings.Contains(err.Error(), "keeps changing") || tries != scanPasses {
		t.Fatalf("got %v after %d tries", err, tries)
	}
	if m.Len() != 0 {
		t.Error("remembered")
	}
}

func TestForgetTakesEverythingTheMemoryWroteAndNothingElse(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	for n := byte(1); n <= 3; n++ {
		if err := m.Observe(id(n), 2, digest(n)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, dir, "."+modelName(id(1), 9)+".tmp-1", []byte("half"))
	got, err := Forget(dir)
	if err != nil || got.Items != 3 || len(got.Left) != 0 {
		t.Fatalf("forgot %+v, %v", got, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an empty folder was left: %v", err)
	}
	if open(t, dir).Len() != 0 {
		t.Error("something is still remembered")
	}
	// And it can be remembered again, afresh.
	if err := open(t, dir).Observe(id(1), 1, digest(1)); err != nil {
		t.Errorf("after forgetting: %v", err)
	}
}

func TestForgetLeavesWhatItDidNotWriteAndSaysSo(t *testing.T) {
	dir := folder(t)
	m := open(t, dir)
	if err := m.Observe(id(1), 2, digest(1)); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "notes.txt", []byte("test-note-not-a-real-note"))
	write(t, dir, ".DS_Store", []byte("test-not-a-real-file"))
	// Half a name of the program's is not the program's: a dot, something, ".tmp-".
	write(t, dir, ".other.tmp-12", []byte("test-not-a-real-file"))
	write(t, dir, "."+hexID(id(1))+"-x.tmp-12", []byte("test-not-a-real-file"))
	got, err := Forget(dir)
	// The name with a dot is what a file manager adds and Open leaves alone: it
	// stays, and is not a word in the report.
	if err != nil || got.Items != 1 || !slices.Equal(got.Left, []string{"notes.txt"}) {
		t.Fatalf("forgot %+v, %v", got, err)
	}
	if left, want := names(t, dir), []string{".DS_Store", "." + hexID(id(1)) + "-x.tmp-12", ".other.tmp-12", "notes.txt"}; !slices.Equal(left, slices.Sorted(slices.Values(want))) {
		t.Errorf("the folder holds %v", left)
	}
}

// Forgetting is the way out of a memory that is damaged, so it takes damaged
// files too.
func TestForgetTakesDamagedFilesToo(t *testing.T) {
	dir := folder(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, dir, modelName(id(1), 3), []byte("short"))
	write(t, dir, modelName(id(2), 4), modelFile(id(9), 4, digest(1)))
	if _, err := Open(dir); !errors.Is(err, ErrDamaged) {
		t.Fatalf("setup: %v", err)
	}
	got, err := Forget(dir)
	if err != nil || got.Items != 2 {
		t.Fatalf("forgot %+v, %v", got, err)
	}
	if _, err := Open(dir); err != nil {
		t.Errorf("after forgetting: %v", err)
	}
}

func TestForgetNeverFollowsALink(t *testing.T) {
	dir := folder(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("test-not-a-real-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, modelName(id(1), 3))); err != nil {
		t.Skip("no links here")
	}
	if _, err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "test-not-a-real-file" { //nolint:gosec // the test's own file
		t.Errorf("what the link pointed at: %q, %v", b, err)
	}
	// A link in the place of the folder itself is not followed either.
	real := filepath.Join(t.TempDir(), "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, real, modelName(id(1), 3), modelFile(id(1), 3, digest(1)))
	linked := filepath.Join(t.TempDir(), FolderName)
	if err := os.Symlink(real, linked); err != nil {
		t.Skip("no links here")
	}
	if _, err := Forget(linked); err == nil {
		t.Error("a link in the place of the folder was followed")
	}
	if len(names(t, real)) != 1 {
		t.Error("what the folder link pointed at was changed")
	}
}

func TestForgettingWhatIsNotThereIsNothing(t *testing.T) {
	got, err := Forget(folder(t))
	if err != nil || got.Items != 0 || len(got.Left) != 0 {
		t.Errorf("forgot %+v, %v", got, err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Forget(file); err == nil {
		t.Error("a file was taken for the folder")
	}
}

func TestEveryErrorIsAConstantWithNoDataInIt(t *testing.T) {
	for _, err := range []error{ErrRolledBack, ErrForked, ErrDamaged, ErrBadVersion} {
		if err.Error() == "" {
			t.Errorf("%v has no words", err)
		}
	}
	// An error out of Observe holds numbers and nothing from the digest.
	m := open(t, folder(t))
	d := digest(0xAB)
	if err := m.Observe(id(1), 3, d); err != nil {
		t.Fatal(err)
	}
	err := m.Observe(id(1), 3, digest(0xCD))
	if err == nil || strings.Contains(err.Error(), hex.EncodeToString(d[:4])) {
		t.Errorf("the error holds a digest: %v", err)
	}
}
