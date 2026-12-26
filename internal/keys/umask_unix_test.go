//go:build !windows

package keys

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A strict umask can take away the bit a folder needs to be opened. The folder for
// the owner's keys is made private, which is its owner's read, write and search
// bits and nothing for anybody else, whatever the umask says.
func TestANewFolderIsUsableWhateverTheUmaskTakesAway(t *testing.T) {
	root := t.TempDir() // made before the umask changes, or the test could not make its own folder
	old := syscall.Umask(0o100)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := filepath.Join(root, "owner")
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v: %v", fi.Mode().Perm(), err)
	}
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatalf("a key could not be saved in the new folder: %v", err)
	}
}
