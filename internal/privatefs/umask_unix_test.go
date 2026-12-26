//go:build !windows

package privatefs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestEnsureFolderMakesAPrivateFolderEvenWithAnOpenUmask(t *testing.T) {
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

// A strict umask takes the owner's own bits away from a new folder (0277 leaves
// 0500), and a folder its owner cannot write to or search is no use for keys.
func TestEnsureFolderGivesTheOwnerBackTheBitsAUmaskTookAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys") // the test's folder is made before the umask changes
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	if err := EnsureFolder(path, "the test's keys"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v: %v", info, err)
	}
	if err := (Ops{}).WriteNew(filepath.Join(path, "key"), []byte(fakeContent), 0o600); err != nil {
		t.Fatalf("the new folder cannot be written to: %v", err)
	}
}
