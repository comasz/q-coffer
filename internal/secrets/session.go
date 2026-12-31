package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/store"
)

// Errors of a session. Like every error here they hold no name, no note and no
// value.
var (
	// ErrWrongVault means the owner key in the vault is not the one in the keys
	// folder of this device: the vault is not the one these keys belong to, or its
	// file was changed. Nothing is added to it and nothing is read as the owner's.
	ErrWrongVault = errors.New("the owner key in this vault is not the one in your keys folder, so this is not the vault these keys belong to, or its file was changed")
	// ErrRecoveryKey means the recovery key could not be taken through the record
	// the owner signed, so nothing is sealed to it.
	ErrRecoveryKey = errors.New("the recovery key in this vault is not one that you signed, so nothing was sealed. Anyone who can write the vault file may have put a key of their own in its place")
	// ErrNoValue means there is nothing to keep.
	ErrNoValue = errors.New("a secret needs a value, and this one is empty")
	// ErrNameUsed means another secret has this name already.
	ErrNameUsed = errors.New("a secret with this name exists already")
	// ErrVaultUnreadable means the vault holds something that could not be read
	// as the owner's, or that does not match what this computer has seen of it, so
	// nothing was added or removed: a name could not be checked against it.
	ErrVaultUnreadable = errors.New("the vault holds secrets that could not be read as yours, or that do not match what this computer has seen, so nothing was changed; list them to see which")
	// ErrItemGone means the vault does not show a secret that this computer has
	// seen in it: it was removed from the vault's file, or the vault was restored
	// from a copy that is older than the secret.
	ErrItemGone = errors.New("the vault no longer shows a secret that this computer has seen in it: it was removed from the vault, or the vault was restored from an older copy")
	// ErrNotRemembered means this computer could not write down what the vault
	// shows. What was read is not to be relied on, because the next look could not
	// tell an older vault from this one, and nothing is carried on with as if it
	// were remembered.
	ErrNotRemembered = errors.New("this computer could not write down what the vault shows, so it would not notice an older vault later")
	// ErrNotSealedRight means what was just sealed did not open again, and was
	// not sent to the vault.
	ErrNotSealedRight = errors.New("what was sealed did not open again with your owner key, so nothing was stored")
	// ErrNoSuchSecret means no secret has the name that was given. Names are
	// compared byte for byte: a different case or an added space is another name.
	ErrNoSuchSecret = errors.New("there is no secret with this name: names must match exactly, and \"qcoffer ls\" shows them")
	// ErrNameAmbiguous means two or more secrets have the name that was given, so
	// none was touched: the one the owner meant cannot be told from the others.
	ErrNameAmbiguous = errors.New("more than one secret has this name, so none was removed")
	// ErrRemoved means the secret was removed by its owner: its newest version is
	// the owner's signed removal of it. Its value is not opened.
	ErrRemoved = errors.New("this secret was removed")
)

// Session is the owner's device working with one vault: the owner's private keys
// from this device's keys folder, the vault's store, and what this device has
// seen of the vault. It seals, signs and opens; the store keeps what it is given
// and checks the signatures again; the memory notices a vault that shows less
// than it did.
//
// A Session is for one command at a time. A name is checked against the names in
// the vault before a secret is added, and nothing stops a second command from
// adding the same name between the check and the add: a vault is a personal one.
type Session struct {
	st    *store.Store
	owner *keys.Owner
	lim   store.ItemLimits
	mem   *seen.Memory
	// now is the clock; it is a field so that a test can fix it.
	now func() time.Time
}

// NewSession makes a session. owner must be the keys of the vault's owner, as
// [keys.Dir.LoadOwner] returns them from this device's folder, lim the limits
// from the settings, and mem what this device has seen of the vault, which lives
// beside the owner's keys and never in the vault; the caller keeps owning all
// three. A session with no memory is refused, because a reader that remembers
// nothing cannot notice a vault that shows less than it did.
func NewSession(st *store.Store, owner *keys.Owner, lim store.ItemLimits, mem *seen.Memory) (*Session, error) {
	if st == nil || owner == nil || owner.Identity == nil || owner.Signing == nil || mem == nil {
		return nil, errors.New("a session needs a vault, the owner's keys and what this computer has seen of the vault")
	}
	if lim.Value.MaxSealedSize() == 0 || lim.Metadata.MaxSealedSize() == 0 {
		return nil, crypto.ErrBadLimits
	}
	return &Session{st: st, owner: owner, lim: lim, mem: mem, now: time.Now}, nil
}

// seal is [crypto.Seal]; a test replaces it to see what a session does when
// sealing goes wrong.
var seal = crypto.Seal

// CheckOwner says whether the vault belongs to this owner: it holds exactly one
// owner key, and it is the one in the keys folder of this device. The vault is
// not trusted for the owner's key: a vault file that anyone can write could hold
// another owner key, and everything signed under it would look right to a reader
// that took the key from the file. It returns [ErrWrongVault], or the store's
// error if the vault could not be read.
func CheckOwner(ctx context.Context, st *store.Store, owner *keys.Owner) error {
	mine, err := st.PublicKeys(ctx, store.KeyOwner)
	if err != nil {
		return err
	}
	if len(mine) != 1 || mine[0].Signing != owner.VerifyingKey() || mine[0].Recipient != owner.Recipient() {
		return ErrWrongVault
	}
	return nil
}

// Recipients are the keys a new secret is sealed to besides the owner's own.
type Recipients struct {
	// Recovery is the recovery key the owner signed. Its fingerprint is on the
	// recovery kit.
	Recovery crypto.Recipient
}

// Recipients returns the keys that [Session.Add] seals to, taken as the owner
// signed them and not as the vault lists them. It returns [ErrWrongVault] for a
// vault that is not this owner's and [ErrRecoveryKey] for a recovery key that is
// missing, unsigned or not the one signed.
func (s *Session) Recipients(ctx context.Context) (Recipients, error) {
	if err := CheckOwner(ctx, s.st, s.owner); err != nil {
		return Recipients{}, err
	}
	// Only the owner key from this device's folder checks the record, never one
	// that the vault holds.
	rec, err := s.st.TrustedRecipient(ctx, s.owner.VerifyingKey(), crypto.RoleRecovery)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Recipients{}, fmt.Errorf("%w (the vault holds no recovery key)", ErrRecoveryKey)
		}
		return Recipients{}, fmt.Errorf("%w (%w)", ErrRecoveryKey, err)
	}
	return Recipients{Recovery: rec.Recipient}, nil
}

// Added says what [Session.Add] made.
type Added struct {
	// ID is the opaque id of the new item, which is all the vault knows of it.
	ID store.ID
	// Version is 1.
	Version int
	// At is when it was added, as signed.
	At time.Time
	// Recovery is the recovery key it was sealed to besides the owner's key.
	Recovery crypto.Recipient
	// FirstLook is true when this computer had seen nothing of the vault before
	// this command, and the vault already held secrets: it took what the vault
	// showed as its starting point, on trust (see [Listing.FirstLook]).
	FirstLook bool
}

// Add seals a new secret, signs it and keeps it in the vault, as a new item with
// its first version. The value and the metadata (the name and the note) are each
// sealed to the owner's key and the recovery key, and never to the break-glass
// key. The vault gets nothing in the clear, and keeps the item only if the
// owner's signature on it is right.
//
// Before anything is sealed the vault is checked to be the owner's
// ([ErrWrongVault]), the recovery key is taken through the owner's signed record
// ([ErrRecoveryKey]), and every secret already there is read to see that the name
// is not used ([ErrNameUsed]); a vault with one that cannot be read refuses
// ([ErrVaultUnreadable]). An empty value is [ErrNoValue], and a name or a note
// that cannot be kept is [ErrBadName] or [ErrBadNote]. A value or a note that
// does not fit the limits is [crypto.ErrTooLarge]. What was sealed is opened once
// more before it is sent, and a message that does not open is [ErrNotSealedRight].
//
// A secret that was kept is written down in what this computer has seen. If that
// cannot be done the secret is in the vault all the same: Add returns it, with an
// error that satisfies [ErrNotRemembered], so that a caller says both.
//
// Add does not change value and does not keep it; the caller erases it.
func (s *Session) Add(ctx context.Context, name, note string, value []byte) (Added, error) {
	if len(value) == 0 {
		return Added{}, ErrNoValue
	}
	plainMeta, err := Meta{Name: name, Note: note}.encode()
	if err != nil {
		return Added{}, err
	}
	defer clear(plainMeta)

	to, err := s.Recipients(ctx)
	if err != nil {
		return Added{}, err
	}
	list, err := s.List(ctx)
	if err != nil {
		return Added{}, err
	}
	if len(list.Problems) > 0 {
		return Added{}, ErrVaultUnreadable
	}
	for _, e := range list.Entries {
		if e.Name == name {
			return Added{}, ErrNameUsed
		}
	}

	at := s.now().UTC().Truncate(time.Second)
	rec, v, err := s.firstVersion(to, plainMeta, value, at)
	if err != nil {
		return Added{}, err
	}
	if err := s.st.CreateItem(ctx, s.owner.VerifyingKey(), v, s.lim); err != nil {
		return Added{}, fmt.Errorf("the secret could not be kept: %w", err)
	}
	added := Added{ID: v.ItemID, Version: 1, At: at, Recovery: to.Recovery, FirstLook: list.FirstLook}
	// Only now, that the vault has it: a version that the vault never got must not
	// be one it is later blamed for not showing.
	if err := s.remember(rec); err != nil {
		return added, fmt.Errorf("the secret was kept in the vault, but %w", err)
	}
	return added, nil
}

// firstVersion makes the first version of a new item with a new random id: the
// value and the metadata sealed to the owner's key and the recovery key and
// opened once to see that they come back, and the owner's signature on the
// whole. It returns the record the memory is told of and the version the vault
// is given.
func (s *Session) firstVersion(to Recipients, plainMeta, value []byte, at time.Time) (crypto.ItemRecord, store.Version, error) {
	recipients := []crypto.Recipient{s.owner.Recipient(), to.Recovery}
	sealedValue, err := s.sealChecked(value, recipients, s.lim.Value)
	if err != nil {
		return crypto.ItemRecord{}, store.Version{}, err
	}
	sealedMeta, err := s.sealChecked(plainMeta, recipients, s.lim.Metadata)
	if err != nil {
		return crypto.ItemRecord{}, store.Version{}, err
	}
	id, err := store.NewID()
	if err != nil {
		return crypto.ItemRecord{}, store.Version{}, err
	}
	rec := crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: at.Unix(), Value: sealedValue, Metadata: sealedMeta,
	}
	sig, err := crypto.SignItemRecord(s.owner.Signing, rec)
	if err != nil {
		return crypto.ItemRecord{}, store.Version{}, err
	}
	return rec, store.Version{ItemID: id, Number: 1, Value: sealedValue, Metadata: sealedMeta, CreatedAt: at, Signature: sig}, nil
}

// Removal says what [Session.Remove] did.
type Removal struct {
	// ID is the item that was removed.
	ID store.ID
	// Name is the name it had.
	Name string
	// Version is the number of the version that is the removal: one more than the
	// newest the secret had.
	Version int
	// At is when it was removed, as signed.
	At time.Time
	// FirstLook is true when this computer had seen nothing of the vault before
	// this command, and the vault already held secrets (see [Listing.FirstLook]).
	FirstLook bool
}

// Remove takes the secret with this name away from the owner's list, for good: it
// signs the owner's removal of the item as its next version and gives it to the
// vault. A removal is a version like any other, and the last the item gets, so
// that this computer writes it down like one, and a vault that hides it, to show
// the secret as if it were still there, is caught as a vault that shows an older
// version than was seen. Nothing in the vault is trusted to delete: a secret is
// gone for the owner only because the owner signed that it is.
//
// The secret's earlier versions stay in the vault as they were, sealed to the
// owner and the recovery key, and the removal does not erase a byte of them: it
// hides the secret, and a value that others may have seen has to be replaced where
// it is used. The removal itself holds a sealed empty value and an empty sealed
// name, to the owner and the recovery key like any version, and nothing that a
// reader could use.
//
// The name is matched byte for byte. Nothing is removed if two or more secrets
// have it ([ErrNameAmbiguous]), if the vault is not this owner's
// ([ErrWrongVault]), or if its recovery key is not the one the owner signed
// ([ErrRecoveryKey]). A vault that shows something that cannot be read as the
// owner's, or that does not match what this computer has seen, does not stop the
// removal of a secret that was read and has the name: the one that cannot be read
// is no part of this, and being able to remove a secret that may have leaked must
// not depend on the rest of the vault. When no secret that was read has the name,
// and the vault shows such a problem, the secret meant may be that one, and the
// answer is [ErrVaultUnreadable] and not that there is no such secret; with no
// problem it is [ErrNoSuchSecret]. A secret that changed in the vault between the
// look and the removal, because another device got there first, is not removed
// (the error satisfies [store.ErrConflict]), and one that was removed meanwhile is
// [ErrRemoved] (and satisfies [store.ErrRemoved]).
//
// A removal that was kept is written down as seen. If that cannot be done it is in
// the vault all the same: Remove returns it, with an error that satisfies
// [ErrNotRemembered].
//
// The removal carries the time of this computer's clock, which is signed but only
// informational: what orders the versions of a secret is the version number, and
// a removal is the version after the one it replaces whatever time it shows.
func (s *Session) Remove(ctx context.Context, name string) (Removal, error) {
	if err := checkName(name); err != nil {
		return Removal{}, err
	}
	to, err := s.Recipients(ctx)
	if err != nil {
		return Removal{}, err
	}
	list, err := s.List(ctx)
	if err != nil {
		return Removal{}, err
	}
	var found []Entry
	for _, e := range list.Entries {
		if e.Name == name {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		if len(list.Problems) > 0 {
			return Removal{}, ErrVaultUnreadable
		}
		return Removal{}, ErrNoSuchSecret
	case 1:
	default:
		ids := make([]string, len(found))
		for i, e := range found {
			ids[i] = e.ID.String()
		}
		return Removal{}, fmt.Errorf("%w (items %s)", ErrNameAmbiguous, strings.Join(ids, ", "))
	}
	target := found[0]

	recipients := []crypto.Recipient{s.owner.Recipient(), to.Recovery}
	sealedValue, err := s.sealChecked(nil, recipients, s.lim.Value)
	if err != nil {
		return Removal{}, err
	}
	sealedMeta, err := s.sealChecked(nil, recipients, s.lim.Metadata)
	if err != nil {
		return Removal{}, err
	}
	at := s.now().UTC().Truncate(time.Second)
	rec := crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(target.ID), Number: target.Version + 1, CreatedAt: at.Unix(),
		Value: sealedValue, Metadata: sealedMeta, Removed: true,
	}
	sig, err := crypto.SignItemRecord(s.owner.Signing, rec)
	if err != nil {
		return Removal{}, err
	}
	err = s.st.AddVersion(ctx, s.owner.VerifyingKey(), store.Version{
		ItemID: target.ID, Number: rec.Number, Value: sealedValue, Metadata: sealedMeta, CreatedAt: at, Signature: sig, Removed: true,
	}, s.lim)
	switch {
	case errors.Is(err, store.ErrRemoved):
		return Removal{}, fmt.Errorf("%w already, by another command or device (%w)", ErrRemoved, err)
	case errors.Is(err, store.ErrConflict):
		return Removal{}, fmt.Errorf("the secret changed in the vault while it was being removed, so nothing was removed; list the secrets and try again: %w", err)
	case err != nil:
		return Removal{}, fmt.Errorf("the removal could not be kept: %w", err)
	}
	removal := Removal{ID: target.ID, Name: target.Name, Version: rec.Number, At: at, FirstLook: list.FirstLook}
	// Only now, that the vault has it, as for a new secret.
	if err := s.remember(rec); err != nil {
		return removal, fmt.Errorf("the secret was removed in the vault, but %w", err)
	}
	return removal, nil
}

// remember writes down a version that the owner signed or that was checked with
// the owner's signature, in what this computer has seen. It returns an error that
// satisfies [ErrNotRemembered] if that cannot be done, [seen.ErrRolledBack] if the
// version is older than one seen and [seen.ErrForked] if it is another version
// under a number that was seen.
func (s *Session) remember(rec crypto.ItemRecord) error {
	digest, err := crypto.ItemRecordDigest(rec)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotRemembered, err)
	}
	if err := s.mem.Observe(rec.ItemID, rec.Number, digest); err != nil {
		if errors.Is(err, seen.ErrRolledBack) || errors.Is(err, seen.ErrForked) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrNotRemembered, err)
	}
	return nil
}

// sealChecked seals plaintext and opens the result with the owner's key before
// it is used: a secret that was stored and cannot be opened is worse than one
// that was refused.
func (s *Session) sealChecked(plaintext []byte, to []crypto.Recipient, lim crypto.Limits) ([]byte, error) {
	sealed, err := seal(plaintext, to, lim)
	if err != nil {
		return nil, err
	}
	back, err := crypto.Open(sealed, s.owner.Identity, lim)
	defer clear(back)
	if err != nil || !bytes.Equal(back, plaintext) {
		return nil, ErrNotSealedRight
	}
	return sealed, nil
}

// Entry is one secret as a list shows it. It holds no value.
type Entry struct {
	ID   store.ID
	Name string
	Note string
	// Version is the number of the newest version, and Changed when the owner
	// signed it.
	Version int
	Changed time.Time
}

// Problem is a secret that could not be read as the owner's, with why. The
// reason holds no name and no value.
type Problem struct {
	ID  store.ID
	Err error
}

// Listing is what [Session.List] found: the secrets that could be read, by name,
// and the ones that could not.
type Listing struct {
	Entries  []Entry
	Problems []Problem
	// FirstLook is true when this computer had seen nothing of the vault before
	// this command and the vault holds secrets: what it shows now was taken as the
	// starting point, on trust. A vault that was already rolled back at this moment
	// is not noticed; every later look is compared with this one.
	FirstLook bool
}

// List reads every secret's newest version through the owner's verifying key
// from this device, and opens its sealed name and note with the owner's identity.
// The entries are in the order of their names, then ids. A secret whose
// signature is wrong, whose name does not open, or whose name is not in the form
// this program writes is put in Problems and does not stop the others from being
// listed.
//
// Each version that checks out is compared with what this computer has seen of
// the secret, and written down if it is newer. A vault that shows an older
// version than was seen ([seen.ErrRolledBack]), another version under a number
// that was seen ([seen.ErrForked]), or no secret where one was seen
// ([ErrItemGone]) is a Problem too, and that secret is not in Entries: it is not
// to be used, because its value may be one that the owner has since replaced. A
// secret whose newest version is the owner's removal of it is in neither list.
//
// It returns an error if the vault is not this owner's ([ErrWrongVault]), if its
// list of secrets could not be read at all, or if what the vault shows could not
// be written down ([ErrNotRemembered]): then nothing is listed, because a list
// that cannot be remembered would let an older vault pass at the next look.
func (s *Session) List(ctx context.Context) (Listing, error) {
	if err := CheckOwner(ctx, s.st, s.owner); err != nil {
		return Listing{}, err
	}
	items, err := s.st.Items(ctx)
	if err != nil {
		return Listing{}, err
	}
	out := Listing{FirstLook: s.mem.Len() == 0 && len(items) > 0}
	present := make(map[seen.ID]bool, len(items))
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return Listing{}, err
		}
		present[seen.ID(it.ID)] = true
		e, _, err := s.read(ctx, it.ID, false)
		if errors.Is(err, ErrNotRemembered) {
			return Listing{}, err
		}
		if errors.Is(err, ErrRemoved) {
			// The owner removed it, and the newest version is the owner's signed
			// say so, written down like any other: neither an entry nor a problem. A
			// vault that hides the removal shows an older version, which the memory
			// refuses as it refuses any other.
			continue
		}
		if err != nil {
			out.Problems = append(out.Problems, Problem{ID: it.ID, Err: err})
			continue
		}
		out.Entries = append(out.Entries, e)
	}
	out.Problems = append(out.Problems, s.goneProblems(present)...)
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return bytes.Compare(a.ID[:], b.ID[:]) < 0
	})
	return out, nil
}

// goneProblems are the secrets this computer has seen that the vault does not
// show now: present holds the ids it does show. The ones seen for the first time
// in the same call are in present, so they are not here.
func (s *Session) goneProblems(present map[seen.ID]bool) []Problem {
	var out []Problem
	for _, id := range s.mem.IDs() {
		if present[id] {
			continue
		}
		v, _ := s.mem.Highest(id)
		out = append(out, Problem{
			ID:  store.ID(id),
			Err: fmt.Errorf("%w (this computer has seen version %d of it)", ErrItemGone, v.Number),
		})
	}
	return out
}

// Secret is an opened secret.
type Secret struct {
	Entry
	// Value is the secret itself. The caller erases it with Wipe when done.
	Value []byte
}

// Wipe overwrites the value.
func (s *Secret) Wipe() { clear(s.Value) }

// Open reads one secret's newest version and opens its value and name with the
// owner's key. It is [store.ErrNotFound] for an id the vault does not have, and it
// refuses, before the value is opened, a version that is older than one this
// computer has seen ([seen.ErrRolledBack]) or another one under the same number
// ([seen.ErrForked]): the value of a version that the owner has since replaced may
// be one that was leaked. A version that checks out is written down as seen, and
// if that cannot be done the error satisfies [ErrNotRemembered] and no value is
// returned. A secret that its owner removed is [ErrRemoved], and nothing of it is
// opened.
func (s *Session) Open(ctx context.Context, id store.ID) (Secret, error) {
	if err := CheckOwner(ctx, s.st, s.owner); err != nil {
		return Secret{}, err
	}
	e, value, err := s.read(ctx, id, true)
	if err != nil {
		return Secret{}, err
	}
	return Secret{Entry: e, Value: value}, nil
}

// read gets the newest version of an item, checked with the owner's key, compares
// it with what this computer has seen and writes it down if it is newer, and then
// opens its metadata, and its value if asked. Nothing is opened of a version that
// is older than one seen, or that is the owner's removal of the item
// ([ErrRemoved]).
func (s *Session) read(ctx context.Context, id store.ID, withValue bool) (Entry, []byte, error) {
	e, value, _, err := s.readVersion(ctx, id, withValue)
	return e, value, err
}

// readVersion is read, and it returns the version it read too, as the vault
// holds it (sealed): what an export writes.
func (s *Session) readVersion(ctx context.Context, id store.ID, withValue bool) (Entry, []byte, store.Version, error) {
	v, err := s.st.Latest(ctx, s.owner.VerifyingKey(), id)
	if err != nil {
		return Entry{}, nil, store.Version{}, err
	}
	if err := s.remember(crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: v.Number, CreatedAt: v.CreatedAt.Unix(), Value: v.Value, Metadata: v.Metadata,
		Removed: v.Removed,
	}); err != nil {
		return Entry{}, nil, store.Version{}, err
	}
	// The owner's removal is the newest version: what it holds is not opened, and
	// whatever the vault shows in its place is not the secret.
	if v.Removed {
		return Entry{}, nil, store.Version{}, ErrRemoved
	}
	plainMeta, err := crypto.Open(v.Metadata, s.owner.Identity, s.lim.Metadata)
	if err != nil {
		return Entry{}, nil, store.Version{}, fmt.Errorf("its name and note do not open with your owner key: %w", err)
	}
	defer clear(plainMeta)
	meta, err := decodeMeta(plainMeta)
	if err != nil {
		return Entry{}, nil, store.Version{}, err
	}
	e := Entry{ID: id, Name: meta.Name, Note: meta.Note, Version: v.Number, Changed: v.CreatedAt}
	if !withValue {
		return e, nil, v, nil
	}
	value, err := crypto.Open(v.Value, s.owner.Identity, s.lim.Value)
	if err != nil {
		return Entry{}, nil, store.Version{}, fmt.Errorf("its value does not open with your owner key: %w", err)
	}
	return e, value, v, nil
}
