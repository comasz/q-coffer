package secrets

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/privatefs"
)

// The names of the files in an export. A secret is written under its id, which is
// random and says nothing about it, and never under its name.
const (
	// BackupValueSuffix ends the name of the file that holds a secret's value.
	BackupValueSuffix = ".age"
	// BackupMetaSuffix ends the name of the file that holds a secret's name and
	// note.
	BackupMetaSuffix = ".meta.age"
	// BackupReadme is the file that says how to open the others without q-coffer.
	// It is written last, so a folder that has it is a whole export.
	BackupReadme = "README.txt"
)

// ErrExportFolderUsed means the folder for an export holds something already, or
// is not a plain folder, so nothing was written to it.
var ErrExportFolderUsed = errors.New("an export goes into a folder that is new or empty, and this one is not")

// backupFiles is how files are written; a test replaces its calls to make a write
// fail.
var backupFiles privatefs.Ops

// WriteBackup writes an export to dir: the value and the name and note of every
// secret as an age file named by the secret's id, and then a README that says how
// to open them with the age tool. The folder is made, private to its owner, if it
// is not there, and otherwise it must be empty: an export is never mixed with
// other files, and no file is ever written over another. A link in place of the
// folder is refused. Every file is written whole, flushed, and has mode 0600.
//
// It is all or none. If anything fails, the files this call wrote are removed
// again, and so is the folder if this call made it, so a folder that has the
// README is a whole export and one that has not is not one. at is the date the
// README gives.
//
// The files hold what the vault holds, sealed to the owner's key and the recovery
// key, and nothing else: no name appears in a file name or in the README.
func WriteBackup(dir string, b Backup, at time.Time) (err error) {
	if len(b.Items) == 0 {
		return ErrNothingToExport
	}
	created, err := prepareExportFolder(dir)
	if err != nil {
		return err
	}
	var written []string
	defer func() {
		if err == nil {
			return
		}
		for _, name := range written {
			_ = os.Remove(name)
		}
		if created {
			_ = os.Remove(dir) // only if it is empty again
		}
	}()
	put := func(name string, data []byte) error {
		path := filepath.Join(dir, name)
		if err := backupFiles.WriteNew(path, data, 0o600); err != nil {
			return err
		}
		written = append(written, path)
		return nil
	}
	for _, item := range b.Items {
		id := item.ID.String()
		if err := put(id+BackupValueSuffix, item.Value); err != nil {
			return err
		}
		if err := put(id+BackupMetaSuffix, item.Metadata); err != nil {
			return err
		}
	}
	return put(BackupReadme, []byte(backupReadme(b, at)))
}

// prepareExportFolder makes the folder, or checks that the one that is there is a
// plain, empty folder. It says whether it made it.
func prepareExportFolder(dir string) (created bool, err error) {
	if dir == "" {
		return false, errors.New("there is no folder to export to")
	}
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, fmt.Errorf("the folder %s could not be made: %w", dir, err)
		}
		return true, nil
	case err != nil:
		return false, fmt.Errorf("the folder %s could not be read: %w", dir, err)
	case !info.IsDir():
		return false, fmt.Errorf("%s is not a plain folder (a file or a link is there): %w", dir, ErrExportFolderUsed)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("the folder %s could not be read: %w", dir, err)
	}
	if len(entries) > 0 {
		return false, fmt.Errorf("%s is not empty: %w", dir, ErrExportFolderUsed)
	}
	return false, nil
}

// backupReadme is the text that says how to open an export. It names no secret.
func backupReadme(b Backup, at time.Time) string {
	first := b.Items[0].ID.String()
	noun := "secrets"
	if len(b.Items) == 1 {
		noun = "secret"
	}
	var w strings.Builder
	fmt.Fprintf(&w, `q-coffer export
===============

This folder is a copy of %d %s from a q-coffer vault, made on %s (UTC).
Everything in it is encrypted. You can open it without q-coffer, with the
standard age tool.

The files
---------
  %s%s
      the value of one secret
  %s%s
      the name and the note of that secret, as a short text
  %s
      this file

The part before the dot is a random number that says nothing about the secret.
Names are not used in file names. There are two files for each secret.

Opening a file
--------------
You need age, version 1.3 or newer (it can use post-quantum keys): https://age-encryption.org
And you need a key that the files were sealed to. Your recovery key does it: it is
the line that starts with AGE-SECRET-KEY-PQ-1 on your recovery kit.

  1. Put the key line, and nothing else, in a file called recovery.key
  2. Run:    age -d -i recovery.key %s%s
     It prints the value.
  3. Run:    age -d -i recovery.key %s%s
     It prints the name and the note, like {"v":1,"name":"...","note":"..."}

To see the name of every secret at once:

  for f in *%s; do echo "$f"; age -d -i recovery.key "$f"; echo; done

Take care
---------
  - An opened file shows the secret in plain text. Do not save it in a place that
    you do not control, and delete recovery.key when you are done.
  - The key is not in this folder, and nothing here opens without it. Keep the
    recovery kit on paper, offline.
  - This is the newest version of each secret on the day it was made. Secrets that
    were removed from the vault are not in it, and neither are older versions.
`,
		len(b.Items), noun, at.UTC().Format("2006-01-02"),
		first, BackupValueSuffix, first, BackupMetaSuffix, BackupReadme,
		first, BackupValueSuffix, first, BackupMetaSuffix,
		BackupMetaSuffix)
	return w.String()
}
