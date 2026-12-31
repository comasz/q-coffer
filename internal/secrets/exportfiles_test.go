package secrets

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// someBackup is a backup of three secrets whose files hold what a file holds only
// as far as these tests look: the bytes that are written must be the bytes that
// are read back.
func someBackup(t *testing.T) Backup {
	t.Helper()
	f := newFixture(t)
	f.add("TEST_NAME_ONE", "test-note-one", "test-value-one")
	f.add("TEST_NAME_TWO", "", "test-value-two")
	f.add("TEST_NAME_THREE", "", "test-value-three")
	b, err := f.backup()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// folderNames are the names in a folder, sorted.
func folderNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func exportTime() time.Time { return time.Date(2026, 12, 29, 0, 30, 0, 0, time.FixedZone("x", 3600)) }

func TestAnExportWritesTwoFilesForEverySecretAndTheReadmeLast(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "export")
	var order []string
	backupFiles.Link = func(oldname, newname string) error {
		order = append(order, filepath.Base(newname))
		return os.Link(oldname, newname)
	}
	t.Cleanup(func() { backupFiles.Link = nil })
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, item := range b.Items {
		want = append(want, item.ID.String()+".age", item.ID.String()+".meta.age")
	}
	want = append(want, "README.txt")
	sort.Strings(want)
	if got := folderNames(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("files %v, want %v", got, want)
	}
	if order[len(order)-1] != "README.txt" || len(order) != 7 {
		t.Errorf("the README must come last: %v", order)
	}
	for _, item := range b.Items {
		for suffix, content := range map[string][]byte{".age": item.Value, ".meta.age": item.Metadata} {
			path := filepath.Join(dir, item.ID.String()+suffix)
			got, err := os.ReadFile(path) //nolint:gosec // the test's own folder
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("%s does not hold what it should: %v", filepath.Base(path), err)
			}
			if runtime.GOOS != "windows" {
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("%s: mode %v, %v", filepath.Base(path), info.Mode(), err)
				}
			}
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("the folder: mode %v, %v", info.Mode(), err)
		}
	}
}

func TestTheReadmeSaysHowToOpenTheFilesAndNamesNothing(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "export")
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "README.txt")) //nolint:gosec // the test's own folder
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	first := b.Items[0].ID.String()
	for _, want := range []string{
		// 00:30 on the 29th at +01:00 is still the 28th in UTC.
		"3 secrets", "2026-12-28 (UTC)", "age -d -i recovery.key " + first + ".age",
		"age -d -i recovery.key " + first + ".meta.age", "AGE-SECRET-KEY-PQ-1", "version 1.3", "newest version",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the README lacks %q", want)
		}
	}
	for _, name := range []string{"TEST_NAME_ONE", "TEST_NAME_TWO", "TEST_NAME_THREE", "test-note-one", "test-value"} {
		if strings.Contains(text, name) {
			t.Errorf("the README holds %q", name)
		}
	}
	// Nothing that a person has written is in a file name.
	for _, name := range folderNames(t, dir) {
		if strings.Contains(name, "TEST") || strings.Contains(strings.ToLower(name), "name") {
			t.Errorf("a file name holds a name: %s", name)
		}
	}
}

func TestTheReadmeForOneSecretSaysSo(t *testing.T) {
	b := someBackup(t)
	b.Items = b.Items[:1]
	dir := filepath.Join(t.TempDir(), "export")
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "README.txt")) //nolint:gosec // the test's own folder
	if err != nil || !strings.Contains(string(raw), "1 secret from") || strings.Contains(string(raw), "1 secrets") {
		t.Errorf("README: %v\n%s", err, raw)
	}
}

func TestAnExportCanGoIntoAnEmptyFolderAndLeavesItsMode(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "usb")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // a folder that others may open, as a drive's is
		t.Fatal(err)
	}
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	if len(folderNames(t, dir)) != 7 {
		t.Errorf("files: %v", folderNames(t, dir))
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("the folder's mode was changed: %v, %v", info.Mode(), err)
		}
	}
}

func TestAnExportMakesTheFoldersAbove(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "a", "b", "export")
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	if len(folderNames(t, dir)) != 7 {
		t.Errorf("files: %v", folderNames(t, dir))
	}
}

func TestAnExportNeverGoesIntoAFolderThatHoldsSomething(t *testing.T) {
	b := someBackup(t)
	for name, prepare := range map[string]func(dir string){
		"a file":          func(dir string) { mustWrite(t, filepath.Join(dir, "notes.txt"), "test-value-not-a-real-secret") },
		"a hidden file":   func(dir string) { mustWrite(t, filepath.Join(dir, ".keep"), "") },
		"a folder":        func(dir string) { _ = os.Mkdir(filepath.Join(dir, "old"), 0o700) },
		"an earlier copy": func(dir string) { mustWrite(t, filepath.Join(dir, b.Items[0].ID.String()+".age"), "x") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "export")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			prepare(dir)
			before := folderNames(t, dir)
			err := WriteBackup(dir, b, exportTime())
			if !errors.Is(err, ErrExportFolderUsed) {
				t.Fatalf("error: %v", err)
			}
			if got := folderNames(t, dir); strings.Join(got, ",") != strings.Join(before, ",") {
				t.Errorf("the folder changed: %v, was %v", got, before)
			}
		})
	}
}

func mustWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnExportRefusesAFileOrALinkInPlaceOfTheFolder(t *testing.T) {
	b := someBackup(t)
	root := t.TempDir()
	file := filepath.Join(root, "file")
	mustWrite(t, file, "x")
	if err := WriteBackup(file, b, exportTime()); !errors.Is(err, ErrExportFolderUsed) {
		t.Errorf("a file: %v", err)
	}
	if got, _ := os.ReadFile(file); string(got) != "x" { //nolint:gosec // the test's own file
		t.Error("the file was changed")
	}
	if runtime.GOOS == "windows" {
		return
	}
	target := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackup(link, b, exportTime()); !errors.Is(err, ErrExportFolderUsed) {
		t.Errorf("a link: %v", err)
	}
	if got := folderNames(t, target); len(got) != 0 {
		t.Errorf("something was written through the link: %v", got)
	}
}

func TestAnExportWithNothingInItWritesNothingAndMakesNoFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "export")
	if err := WriteBackup(dir, Backup{}, exportTime()); !errors.Is(err, ErrNothingToExport) {
		t.Errorf("error: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a folder was made: %v", err)
	}
	if err := WriteBackup("", someBackup(t), exportTime()); err == nil {
		t.Error("an empty path was accepted")
	}
}

// All or none: whichever of the seven files fails, nothing of the export is left,
// and the folder goes too if the export made it.
func TestAnExportThatFailsAnywhereLeavesNothing(t *testing.T) {
	b := someBackup(t)
	for _, existed := range []bool{false, true} {
		for failAt := 1; failAt <= 7; failAt++ {
			for _, how := range []string{"link", "flush"} {
				dir := filepath.Join(t.TempDir(), "export")
				if existed {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				calls := 0
				boom := errors.New("test-disk-is-full")
				backupFiles.Link = func(oldname, newname string) error {
					calls++
					if how == "link" && calls == failAt {
						return boom
					}
					return os.Link(oldname, newname)
				}
				backupFiles.SyncFolder = func(string) error {
					if how == "flush" && calls == failAt {
						return boom
					}
					return nil
				}
				err := WriteBackup(dir, b, exportTime())
				backupFiles.Link, backupFiles.SyncFolder = nil, nil
				if !errors.Is(err, boom) {
					t.Fatalf("existed=%v, %s %d: error %v", existed, how, failAt, err)
				}
				if existed {
					if got := folderNames(t, dir); len(got) != 0 {
						t.Errorf("existed=%v, %s %d: left %v", existed, how, failAt, got)
					}
				} else if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("existed=%v, %s %d: the folder this export made is still there: %v", existed, how, failAt, err)
				}
			}
		}
	}
}

// A file that somebody makes while the export is being written is not written
// over, and is not removed either: only what the export wrote is taken back.
func TestAnExportNeverWritesOverAFileThatAppears(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "export")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	calls := 0
	var theirs string
	backupFiles.Link = func(oldname, newname string) error {
		calls++
		if calls == 3 {
			theirs = newname
			mustWrite(t, newname, "somebody else's file")
		}
		return os.Link(oldname, newname)
	}
	t.Cleanup(func() { backupFiles.Link = nil })
	err := WriteBackup(dir, b, exportTime())
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error: %v", err)
	}
	got := folderNames(t, dir)
	if len(got) != 1 || filepath.Join(dir, got[0]) != theirs {
		t.Fatalf("left: %v", got)
	}
	if text, _ := os.ReadFile(theirs); string(text) != "somebody else's file" { //nolint:gosec // the test's own file
		t.Error("their file was written over")
	}
}

func TestAnExportLeavesNoTemporaryFileBehind(t *testing.T) {
	b := someBackup(t)
	dir := filepath.Join(t.TempDir(), "export")
	if err := WriteBackup(dir, b, exportTime()); err != nil {
		t.Fatal(err)
	}
	for _, name := range folderNames(t, dir) {
		if strings.HasPrefix(name, ".") || strings.Contains(name, ".tmp-") {
			t.Errorf("a temporary file is left: %s", name)
		}
	}
}
