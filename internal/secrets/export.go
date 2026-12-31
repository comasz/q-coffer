package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

// Errors of an export. Like every error here they hold no name, no note and no
// value.
var (
	// ErrNothingToExport means the vault holds no secret that is not removed.
	ErrNothingToExport = errors.New("there are no secrets in this vault to export")
	// ErrCannotExport means some secret could not be read as the owner's, or does
	// not match what this computer has seen of the vault, so nothing was
	// exported: a backup that quietly leaves a secret out would look whole.
	ErrCannotExport = errors.New("some secrets in this vault could not be read as yours, or do not match what this computer has seen of it, so nothing was exported; a backup that leaves a secret out would look whole")
)

// BackupItem is one secret as an export holds it: the bytes the vault holds, as
// age files. Both are sealed to the owner's key and the recovery key, so either
// opens them with the age tool ("age -d -i KEY FILE"), and neither is changed in
// any way by being exported.
type BackupItem struct {
	ID store.ID
	// Version is the number of the newest version, the one that is exported.
	Version int
	// Value is the age file that holds the value.
	Value []byte
	// Metadata is the age file that holds the name and the note, as a small JSON
	// text.
	Metadata []byte
}

// Backup is what [Session.Backup] found: every secret that is not removed, in
// the order of their ids. It holds no plaintext.
type Backup struct {
	Items []BackupItem
	// Problems are the secrets that could not be read as the owner's. When there
	// are any, Items is empty and the error is [ErrCannotExport].
	Problems []Problem
	// FirstLook is true when this computer had seen nothing of the vault before
	// this command and the vault holds secrets, as in [Listing].
	FirstLook bool
}

// Backup reads the newest version of every secret, checks it as [Session.Open]
// does, and returns it as the age files that an export writes. Nothing leaves the
// vault in the clear and nothing is sealed again: each version is what the owner
// signed, so a copy of it is what the owner made, and anyone who holds the
// recovery key can open it without q-coffer.
//
// Each version is opened once with the owner's key before it is returned, and
// what was opened is erased at once: a backup of something that does not open
// would be worth nothing, and the owner learns it now and not when the vault is
// gone. Each version is checked against what this computer has seen, and written
// down if it is newer, so that a vault that shows an older version than before
// is not exported ([seen.ErrRolledBack], [seen.ErrForked], [ErrItemGone]). A
// secret whose newest version is the owner's removal of it is left out, with all
// of its older versions: the export is of what the owner has now.
//
// It is all or none. If any secret cannot be read as the owner's the error is
// [ErrCannotExport] and the Problems say which ones; a vault with nothing to
// export is [ErrNothingToExport]; a vault that is not this owner's is
// [ErrWrongVault]; and what the vault shows that could not be written down is
// [ErrNotRemembered].
func (s *Session) Backup(ctx context.Context) (Backup, error) {
	if err := CheckOwner(ctx, s.st, s.owner); err != nil {
		return Backup{}, err
	}
	items, err := s.st.Items(ctx)
	if err != nil {
		return Backup{}, err
	}
	out := Backup{FirstLook: s.mem.Len() == 0 && len(items) > 0}
	present := make(map[seen.ID]bool, len(items))
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return Backup{}, err
		}
		present[seen.ID(it.ID)] = true
		item, err := s.backupItem(ctx, it.ID)
		switch {
		case errors.Is(err, ErrNotRemembered):
			return Backup{}, err
		case errors.Is(err, ErrRemoved):
			continue
		case err != nil:
			out.Problems = append(out.Problems, Problem{ID: it.ID, Err: err})
			continue
		}
		out.Items = append(out.Items, item)
	}
	out.Problems = append(out.Problems, s.goneProblems(present)...)
	if len(out.Problems) > 0 {
		return Backup{Problems: out.Problems, FirstLook: out.FirstLook}, ErrCannotExport
	}
	if len(out.Items) == 0 {
		return Backup{FirstLook: out.FirstLook}, ErrNothingToExport
	}
	slices.SortFunc(out.Items, func(a, b BackupItem) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out, nil
}

// backupItem reads one secret, opens it to see that it opens, and returns its
// sealed value and metadata as age files.
func (s *Session) backupItem(ctx context.Context, id store.ID) (BackupItem, error) {
	e, value, v, err := s.readVersion(ctx, id, true)
	clear(value)
	if err != nil {
		return BackupItem{}, err
	}
	ageValue, err := crypto.AgeFile(v.Value)
	if err != nil {
		return BackupItem{}, fmt.Errorf("its value is not a sealed message: %w", err)
	}
	ageMeta, err := crypto.AgeFile(v.Metadata)
	if err != nil {
		return BackupItem{}, fmt.Errorf("its name and note are not a sealed message: %w", err)
	}
	return BackupItem{ID: id, Version: e.Version, Value: ageValue, Metadata: ageMeta}, nil
}
