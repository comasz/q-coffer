package secrets

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

var (
	// ErrNothingToAdd means the list of secrets to add is empty.
	ErrNothingToAdd = errors.New("there is nothing to add")
	// ErrNameRepeated means two secrets of the list have the same name.
	ErrNameRepeated = errors.New("two of the secrets to add have the same name")
)

// NewSecret is a secret to add: what [Session.Add] takes, as one value.
type NewSecret struct {
	Name  string
	Note  string
	Value []byte
}

// ItemError says which secret of a list an error is about, counted from 0 in the
// order the list was given. Like every error here it holds no name, no note and
// no value.
type ItemError struct {
	Index int
	Err   error
}

func (e *ItemError) Error() string {
	return fmt.Sprintf("secret %d of the list: %v", e.Index+1, e.Err)
}

func (e *ItemError) Unwrap() error { return e.Err }

// NamesUsedError says which secrets of a list have a name that the vault holds
// already. It satisfies errors.Is(err, [ErrNameUsed]).
type NamesUsedError struct {
	// Indexes are the places in the list, counted from 0, in order.
	Indexes []int
}

func (e *NamesUsedError) Error() string {
	return fmt.Sprintf("%v (%d of the secrets to add)", ErrNameUsed, len(e.Indexes))
}

// Is makes errors.Is(err, ErrNameUsed) true.
func (e *NamesUsedError) Is(target error) bool { return target == ErrNameUsed }

// AddedMany says what [Session.AddAll] made.
type AddedMany struct {
	// IDs are the ids of the new items, in the order of the list that was given.
	IDs []store.ID
	// At is when they were added, as signed.
	At time.Time
	// Recovery is the recovery key they were sealed to besides the owner's key.
	Recovery crypto.Recipient
	// FirstLook is true when this computer had seen nothing of the vault before
	// this command, and the vault already held secrets (see [Added.FirstLook]).
	FirstLook bool
}

// AddAll adds several new secrets, each as a new item with its first version,
// sealed and signed as [Session.Add] does, and either all of them are kept or
// none is. The vault is read once: no name may be used already or be given twice
// in the list, and a vault that holds a secret that cannot be read refuses
// ([ErrVaultUnreadable]), as it does for Add. Everything is sealed, opened again
// and signed before the vault is given anything, and the vault keeps all of it in
// one transaction, so an error leaves the vault as it was.
//
// An error about one secret is an [*ItemError], which says which; names that the
// vault uses are a [*NamesUsedError], which lists every one of them, so that the
// owner does not find them one at a time.
//
// The secrets that were kept are written down in what this computer has seen of
// the vault. If that cannot be done they are in the vault all the same: AddAll
// returns them, with an error that satisfies [ErrNotRemembered].
//
// AddAll does not change the values and does not keep them; the caller erases
// them.
func (s *Session) AddAll(ctx context.Context, list []NewSecret) (AddedMany, error) {
	if len(list) == 0 {
		return AddedMany{}, ErrNothingToAdd
	}
	plainMetas := make([][]byte, len(list))
	defer func() {
		for _, m := range plainMetas {
			clear(m)
		}
	}()
	firstWith := make(map[string]int, len(list))
	for i, n := range list {
		if len(n.Value) == 0 {
			return AddedMany{}, &ItemError{Index: i, Err: ErrNoValue}
		}
		m, err := Meta{Name: n.Name, Note: n.Note}.encode()
		if err != nil {
			return AddedMany{}, &ItemError{Index: i, Err: err}
		}
		plainMetas[i] = m
		if first, dup := firstWith[n.Name]; dup {
			return AddedMany{}, &ItemError{Index: i, Err: fmt.Errorf("%w: it is secret %d of the list", ErrNameRepeated, first+1)}
		}
		firstWith[n.Name] = i
	}

	to, err := s.Recipients(ctx)
	if err != nil {
		return AddedMany{}, err
	}
	have, err := s.List(ctx)
	if err != nil {
		return AddedMany{}, err
	}
	if len(have.Problems) > 0 {
		return AddedMany{}, ErrVaultUnreadable
	}
	var used []int
	for _, e := range have.Entries {
		if i, ok := firstWith[e.Name]; ok {
			used = append(used, i)
		}
	}
	if len(used) > 0 {
		sort.Ints(used)
		return AddedMany{}, &NamesUsedError{Indexes: used}
	}

	at := s.now().UTC().Truncate(time.Second)
	records := make([]crypto.ItemRecord, len(list))
	versions := make([]store.Version, len(list))
	for i, n := range list {
		records[i], versions[i], err = s.firstVersion(to, plainMetas[i], n.Value, at)
		if err != nil {
			return AddedMany{}, &ItemError{Index: i, Err: err}
		}
	}
	if err := s.st.CreateItems(ctx, s.owner.VerifyingKey(), versions, s.lim); err != nil {
		return AddedMany{}, fmt.Errorf("the secrets could not be kept, and none was: %w", err)
	}
	added := AddedMany{IDs: make([]store.ID, len(versions)), At: at, Recovery: to.Recovery, FirstLook: have.FirstLook}
	for i, v := range versions {
		added.IDs[i] = v.ItemID
	}
	// Only now, that the vault has them. Every one is written down, even when one
	// could not be, so that as much as possible is remembered.
	var first error
	for _, rec := range records {
		if err := s.remember(rec); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return added, fmt.Errorf("the secrets were kept in the vault, but %w", first)
	}
	return added, nil
}
