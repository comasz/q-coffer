package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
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
	// as the owner's, so no new secret was added: the new name could not be
	// checked against it.
	ErrVaultUnreadable = errors.New("the vault holds secrets that could not be read, so nothing was added; list them to see which")
	// ErrNotSealedRight means what was just sealed did not open again, and was
	// not sent to the vault.
	ErrNotSealedRight = errors.New("what was sealed did not open again with your owner key, so nothing was stored")
)

// Session is the owner's device working with one vault: the owner's private keys
// from this device's keys folder, and the vault's store. It seals, signs and
// opens; the store keeps what it is given and checks the signatures again.
//
// A Session is for one command at a time. A name is checked against the names in
// the vault before a secret is added, and nothing stops a second command from
// adding the same name between the check and the add: a vault is a personal one.
type Session struct {
	st    *store.Store
	owner *keys.Owner
	lim   store.ItemLimits
	// now is the clock; it is a field so that a test can fix it.
	now func() time.Time
}

// NewSession makes a session. owner must be the keys of the vault's owner, as
// [keys.Dir.LoadOwner] returns them from this device's folder, and lim the
// limits from the settings; the caller keeps owning both.
func NewSession(st *store.Store, owner *keys.Owner, lim store.ItemLimits) (*Session, error) {
	if st == nil || owner == nil || owner.Identity == nil || owner.Signing == nil {
		return nil, errors.New("a session needs a vault and the owner's keys")
	}
	if lim.Value.MaxSealedSize() == 0 || lim.Metadata.MaxSealedSize() == 0 {
		return nil, crypto.ErrBadLimits
	}
	return &Session{st: st, owner: owner, lim: lim, now: time.Now}, nil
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
}

// Add seals a new secret, signs it and keeps it in the vault, as a new item with
// its first version. The value and the metadata (the name and the note) are each
// sealed to the owner's key and the recovery key, and never to the break-glass
// key. The vault gets nothing in the clear, and keeps the item only if the
// owner's signature on it is right.
//
// Before anything is sealed the vault is checked to be the owner's
// ([ErrWrongVault]), the recovery key is taken through the owner's signed record
// ([ErrRecoveryKey]), the name and the note are checked ([ErrBadName],
// [ErrBadNote]), and every secret already there is read to see that the name is
// not used ([ErrNameUsed]); a vault with one that cannot be read refuses
// ([ErrVaultUnreadable]). An empty value is [ErrNoValue]. A value or a note that
// does not fit the limits is [crypto.ErrTooLarge]. What was sealed is opened once
// more before it is sent, and a message that does not open is [ErrNotSealedRight].
//
// Add does not change value and does not keep it; the caller erases it.
func (s *Session) Add(ctx context.Context, name, note string, value []byte) (Added, error) {
	meta := Meta{Name: name, Note: note}
	if err := meta.Validate(); err != nil {
		return Added{}, err
	}
	if len(value) == 0 {
		return Added{}, ErrNoValue
	}
	plainMeta, err := meta.encode()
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

	recipients := []crypto.Recipient{s.owner.Recipient(), to.Recovery}
	sealedValue, err := s.sealChecked(value, recipients, s.lim.Value)
	if err != nil {
		return Added{}, err
	}
	sealedMeta, err := s.sealChecked(plainMeta, recipients, s.lim.Metadata)
	if err != nil {
		return Added{}, err
	}

	id, err := store.NewID()
	if err != nil {
		return Added{}, err
	}
	at := s.now().UTC().Truncate(time.Second)
	sig, err := crypto.SignItemRecord(s.owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: at.Unix(), Value: sealedValue, Metadata: sealedMeta,
	})
	if err != nil {
		return Added{}, err
	}
	err = s.st.CreateItem(ctx, s.owner.VerifyingKey(), store.Version{
		ItemID: id, Number: 1, Value: sealedValue, Metadata: sealedMeta, CreatedAt: at, Signature: sig,
	}, s.lim)
	if err != nil {
		return Added{}, fmt.Errorf("the secret could not be kept: %w", err)
	}
	return Added{ID: id, Version: 1, At: at, Recovery: to.Recovery}, nil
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
	if err != nil {
		return nil, ErrNotSealedRight
	}
	defer clear(back)
	if !bytes.Equal(back, plaintext) {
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
}

// List reads every secret's newest version through the owner's verifying key
// from this device, and opens its sealed name and note with the owner's identity.
// The entries are in the order of their names, then ids. A secret whose
// signature is wrong, whose name does not open, or whose name is not in the form
// this program writes is put in Problems and does not stop the others from being
// listed. It returns an error only if the vault is not this owner's
// ([ErrWrongVault]) or its list of secrets could not be read at all.
//
// An older version of a secret that the vault shows again, with its own valid
// signature, is not noticed here: that needs the newest number the owner has
// seen, which is not kept yet.
func (s *Session) List(ctx context.Context) (Listing, error) {
	if err := CheckOwner(ctx, s.st, s.owner); err != nil {
		return Listing{}, err
	}
	items, err := s.st.Items(ctx)
	if err != nil {
		return Listing{}, err
	}
	var out Listing
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return Listing{}, err
		}
		e, _, err := s.read(ctx, it.ID, false)
		if err != nil {
			out.Problems = append(out.Problems, Problem{ID: it.ID, Err: err})
			continue
		}
		out.Entries = append(out.Entries, e)
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return bytes.Compare(a.ID[:], b.ID[:]) < 0
	})
	return out, nil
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
// owner's key. It is [store.ErrNotFound] for an id the vault does not have.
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

// read gets the newest version of an item, checked with the owner's key, and
// opens its metadata, and its value if asked.
func (s *Session) read(ctx context.Context, id store.ID, withValue bool) (Entry, []byte, error) {
	v, err := s.st.Latest(ctx, s.owner.VerifyingKey(), id)
	if err != nil {
		return Entry{}, nil, err
	}
	plainMeta, err := crypto.Open(v.Metadata, s.owner.Identity, s.lim.Metadata)
	if err != nil {
		return Entry{}, nil, fmt.Errorf("its name and note do not open with your owner key: %w", err)
	}
	defer clear(plainMeta)
	meta, err := decodeMeta(plainMeta)
	if err != nil {
		return Entry{}, nil, err
	}
	e := Entry{ID: id, Name: meta.Name, Note: meta.Note, Version: v.Number, Changed: v.CreatedAt}
	if !withValue {
		return e, nil, nil
	}
	value, err := crypto.Open(v.Value, s.owner.Identity, s.lim.Value)
	if err != nil {
		return Entry{}, nil, fmt.Errorf("its value does not open with your owner key: %w", err)
	}
	return e, value, nil
}
