package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// ShareLimits are the limits the owner's share of the break-glass key is sealed
// and opened under. A share is at most 1046 bytes by its format (a secret of at
// most 1024 bytes and 22 bytes of header) and is sealed to one recipient, so
// these are facts about the format and not settings: nothing a person changes in
// the settings can make a share that was sealed unreadable.
var ShareLimits = crypto.Limits{MaxPlaintext: 1046, MaxRecipients: 1}

// finishTimeout is the longest setup waits, after its own work was cancelled, for
// the things that must be finished or looked at whatever happens: the entry that
// says a setup failed, the look at whether the vault holds a setup it reported an
// error for, and the check of what was kept.
const finishTimeout = 10 * time.Second

// Errors a setup reports. Like the crypto errors they are written for the owner
// and hold none of the keys.
var (
	// ErrNotConfirmed means the kit has not been checked: nothing is kept until
	// the owner has shown they can read it.
	ErrNotConfirmed = errors.New("the recovery kit has not been checked yet, so nothing was kept")
	// ErrUnknownOutcome means the vault reported an error for the setup and could
	// not be asked whether it holds it, so the owner's keys were left in their
	// folder and the vault may hold the recovery key's public half.
	ErrUnknownOutcome = errors.New("the vault may or may not hold the setup")
	// ErrCheckFailed means the keys were kept, and the check made afterwards found
	// that what was kept is not what was made.
	ErrCheckFailed = errors.New("the vault was set up, but a check made straight afterwards failed, so it should not be used: remove the vault file and the owner's key files, and set up again")
)

// Setup is the keys of a new vault: the owner's, the recovery key and the
// break-glass key, made in memory and not kept anywhere until [Setup.Keep]. The
// private half of the recovery key is on the kit and nowhere else, and the whole
// break-glass key is gone before NewSetup returns: only its public half and the
// two shares it was split into are kept.
type Setup struct {
	owner  *Owner
	kit    *Kit
	record store.Setup

	made       time.Time
	confirmed  bool
	protection Protection
}

// NewSetup makes the three identities. It writes and sends nothing.
func NewSetup(now time.Time) (s *Setup, err error) {
	s = &Setup{made: now.UTC()}
	defer func() {
		if err != nil {
			s.Destroy()
			s = nil
		}
	}()

	if s.owner, err = NewOwner(); err != nil {
		return s, err
	}
	recovery, err := crypto.NewIdentity()
	if err != nil {
		return s, err
	}
	defer recovery.Destroy()
	if s.kit, err = NewKit(recovery, s.owner.VerifyingKey(), s.made); err != nil {
		return s, err
	}
	s.record = store.Setup{
		OwnerSigning: s.owner.VerifyingKey(), OwnerRecipient: s.owner.Recipient(),
		RecoveryRecipient: recovery.Recipient(), At: s.made,
	}
	for _, id := range []*store.ID{&s.record.OwnerID, &s.record.RecoveryID, &s.record.BreakGlassID} {
		if *id, err = store.NewID(); err != nil {
			return s, err
		}
	}
	if err = s.splitBreakGlass(); err != nil {
		return s, err
	}
	if err = s.signRecipients(); err != nil {
		return s, err
	}
	return s, nil
}

// signRecipients has the owner sign which key the recovery role and which key
// the break-glass role seal to. The vault keeps the signatures with the keys, and
// every device that later seals a secret to one of them checks them first, with
// the owner's key from its own folder: that is what stops somebody who can write
// the vault file from putting a key of their own in the recovery key's place.
func (s *Setup) signRecipients() error {
	var err error
	if s.record.RecoverySignature, err = crypto.SignRecipientRecord(s.owner.Signing, crypto.RecipientRecord{
		Role: crypto.RoleRecovery, KeyID: s.record.RecoveryID, Serial: store.FirstRecipientSerial, Recipient: s.record.RecoveryRecipient,
	}); err != nil {
		return err
	}
	s.record.BreakGlassSignature, err = crypto.SignRecipientRecord(s.owner.Signing, crypto.RecipientRecord{
		Role: crypto.RoleBreakGlass, KeyID: s.record.BreakGlassID, Serial: store.FirstRecipientSerial, Recipient: s.record.BreakGlassRecipient,
	})
	return err
}

// splitBreakGlass makes the break-glass identity, splits it into the owner's
// share, sealed to the owner, and the server's share, checks that the two give
// the key back and that the owner's share opens, and wipes the key.
func (s *Setup) splitBreakGlass() error {
	glass, err := crypto.NewIdentity()
	if err != nil {
		return err
	}
	defer glass.Destroy()
	s.record.BreakGlassRecipient = glass.Recipient()
	text, err := glass.Export()
	if err != nil {
		return err
	}
	defer clear(text)
	shares, err := crypto.Split(text, 2, 2)
	if err != nil {
		return err
	}
	owner, server := shares[0], shares[1]
	defer owner.Destroy()
	s.record.ServerShare = server

	// The two shares must give back exactly this key, and the key they give back
	// must be one identity with this public half. Split checks its own work; this
	// checks that what was handed to it is what comes out.
	whole, err := crypto.Combine(shares)
	if err != nil {
		return err
	}
	defer clear(whole)
	back, err := crypto.ParseIdentity(whole)
	if err != nil {
		return errors.New("the break-glass key could not be put back together from its shares")
	}
	defer back.Destroy()
	if !bytes.Equal(whole, text) || back.Recipient() != glass.Recipient() {
		return errors.New("the break-glass key could not be put back together from its shares")
	}

	plain, err := owner.Export()
	if err != nil {
		return err
	}
	defer clear(plain)
	if s.record.OwnerShare, err = crypto.Seal(plain, []crypto.Recipient{s.owner.Recipient()}, ShareLimits); err != nil {
		return err
	}
	opened, err := crypto.Open(s.record.OwnerShare, s.owner.Identity, ShareLimits)
	if err != nil {
		return errors.New("the owner's share of the break-glass key could not be opened again")
	}
	defer clear(opened)
	if !bytes.Equal(opened, plain) {
		return errors.New("the owner's share of the break-glass key could not be opened again")
	}
	return nil
}

// Kit is the recovery kit: write it out, have the owner save it, and then
// [Setup.Confirm] it.
func (s *Setup) Kit() *Kit { return s.kit }

// Owner is the owner's keys, as [Setup.Keep] will keep them.
func (s *Setup) Owner() *Owner { return s.owner }

// Protection says how [Setup.Keep] kept the owner's keys: wrapped with the
// keychain or in plain files. It is [NotKept] until they were kept.
func (s *Setup) Protection() Protection { return s.protection }

// OwnerID is the id the owner's key entry has in the vault, which is also the
// owner's id in the audit log.
func (s *Setup) OwnerID() store.ID { return s.record.OwnerID }

// Confirm checks the last n characters of the recovery key that the owner typed
// from the kit they saved. Only a right answer lets [Setup.Keep] go on; a wrong
// answer after a right one does not take it back.
func (s *Setup) Confirm(typed string, n int) bool {
	if s.kit.Check(typed, n) {
		s.confirmed = true
		return true
	}
	return false
}

// Destroy ends all use of the keys, the kit's text and the server's share. Call
// it when the setup is done, whether it was kept or not.
func (s *Setup) Destroy() {
	if s == nil {
		return
	}
	s.owner.Destroy()
	s.kit.Destroy()
	s.record.ServerShare.Destroy()
}

// Where is where a setup keeps what it made.
type Where struct {
	// Store is the vault, which gets the public keys and the two shares.
	Store *store.Store
	// Dir is the folder on this device that gets the owner's private keys.
	Dir *Dir
	// Log, if there is one, gets an entry for the setup before anything is
	// kept, and an entry that it failed if the vault then refuses. A nil Log
	// writes none: the vault has no server key yet.
	Log *audit.Log
}

// CheckFree says whether nothing stands in the way of a setup: a folder that
// holds owner keys already is [ErrKeysExist], a folder that holds what an earlier
// vault had seen of itself is [ErrMemoryExists], and a vault that holds an owner, a
// recovery or a break-glass key is [store.ErrAlreadySetUp]. It writes nothing, so
// it can be asked before the owner is asked to do anything; [Setup.Keep] asks it
// again, because the answer can change in between.
func (w Where) CheckFree(ctx context.Context) error {
	if w.Store == nil || w.Dir == nil {
		return errors.New("there is no vault or no folder to keep the keys in")
	}
	if has, err := w.Dir.HasOwner(); err != nil {
		return err
	} else if has {
		return ErrKeysExist
	}
	if has, err := w.Dir.HasMemory(); err != nil {
		return err
	} else if has {
		return ErrMemoryExists
	}
	for _, kind := range []store.KeyKind{store.KeyOwner, store.KeyRecovery, store.KeyBreakGlass} {
		have, err := w.Store.PublicKeys(ctx, kind)
		if err != nil {
			return err
		}
		if len(have) > 0 {
			return store.ErrAlreadySetUp
		}
	}
	return nil
}

// Keep keeps what the setup made: the owner's private keys in the folder, the
// public keys and the two shares in the vault, and an entry in the audit log. It
// does nothing until the kit was confirmed, and it makes nothing twice: a folder
// that holds owner keys already is [ErrKeysExist] and a vault that is set up is
// [store.ErrAlreadySetUp], found before anything is written.
//
// The order is the one that loses nothing. The owner's keys go to the folder
// first, because they exist nowhere else: a vault with an owner whose keys were
// lost cannot be used. Then the audit entry, which is written before the thing it
// says happened. Then the vault, in one transaction. If any step fails, what the
// earlier steps made is taken back, so nothing is left half done. Last, what was
// kept is read back from where it is kept, with the key that was saved, and the
// owner's share is opened and put together with the server's: if that does not
// give the break-glass key back, [ErrCheckFailed].
func (s *Setup) Keep(ctx context.Context, w Where) (err error) {
	if !s.confirmed {
		return ErrNotConfirmed
	}
	if err := w.CheckFree(ctx); err != nil {
		return err
	}

	protection, err := w.Dir.SaveOwner(ctx, s.owner, s.made)
	if err != nil {
		return err
	}
	s.protection = protection
	kept := false
	defer func() {
		if !kept {
			// Taking the keys back must not stop because the setup was stopped: an
			// entry that is left in the keychain wraps nothing.
			late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
			defer cancel()
			if rmErr := w.Dir.RemoveOwner(late); rmErr != nil {
				err = fmt.Errorf("%w (and the owner's keys that were just made could not be taken back: %w)", err, rmErr)
			}
		}
	}()
	saved, err := w.Dir.LoadOwner(ctx)
	if err != nil {
		return err
	}
	same := sameKeys(saved, s.owner)
	saved.Destroy()
	if !same {
		return errors.New("the owner's keys were written, but reading them back gave other keys, so nothing was kept")
	}

	event := audit.Event{ActorKind: crypto.ActorOwner, Actor: s.record.OwnerID, Action: audit.VaultCreated, Result: audit.OK}
	if w.Log != nil {
		if _, err := w.Log.Append(ctx, event); err != nil {
			return fmt.Errorf("the audit log could not be written, so nothing was kept: %w", err)
		}
	}
	if err := initialize(ctx, w.Store, s.record); err != nil {
		// A vault can report an error for a setup that it took (a connection that
		// broke after the commit). The keys in their folder are the only copy of the
		// owner's, so they are never taken back before the vault has been asked
		// whether it holds the setup, and never when it cannot be asked.
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
		defer cancel()
		held, lookErr := w.holds(late, s.record.OwnerID)
		switch {
		case lookErr != nil:
			kept = true
			return fmt.Errorf("%w: the vault reported an error (%w) and could not be asked, so the owner's keys were left in their folder: check the vault before setting up again", ErrUnknownOutcome, err)
		case !held:
			if w.Log != nil {
				event.Result = audit.Failed
				_, _ = w.Log.Append(late, event)
			}
			return err
		}
		// The vault holds the setup: carry on and check it.
	}
	kept = true
	beforeVerify()
	// A Ctrl-C that comes now must not make a good setup look bad.
	late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	return s.verify(late, w)
}

// initialize is how a setup is handed to the vault. It is a variable only so that
// a test can make the vault report an error for a setup it took.
var initialize = func(ctx context.Context, st *store.Store, rec store.Setup) error {
	return st.Initialize(ctx, rec, ShareLimits)
}

// holds reports whether the vault has this owner key entry.
func (w Where) holds(ctx context.Context, owner store.ID) (bool, error) {
	k, err := w.Store.PublicKey(ctx, owner)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return k.Kind == store.KeyOwner, nil
}

// KeepsTheKit says whether the recovery kit of a setup that ended with this error
// must be kept: the vault holds, or may hold, the public half of the recovery key,
// and the kit is the only place its private half is. A kit is removed only when
// the setup is known not to have been kept.
func KeepsTheKit(err error) bool {
	return errors.Is(err, ErrCheckFailed) || errors.Is(err, ErrUnknownOutcome)
}

// beforeVerify runs between the last write of a setup and the check made on what
// it wrote. It is a variable only so that a test can damage what was kept at that
// moment and see that the check is made, and that nothing is taken back once the
// vault holds the setup.
var beforeVerify = func() {}

// verify reads back what Keep kept, from where it is kept.
func (s *Setup) verify(ctx context.Context, w Where) error {
	fail := func(what string) error { return fmt.Errorf("%w (%s)", ErrCheckFailed, what) }
	disk, err := w.Dir.LoadOwner(ctx)
	if err != nil {
		return fail("the owner's keys could not be read from their folder")
	}
	defer disk.Destroy()
	if !sameKeys(disk, s.owner) {
		return fail("the owner's keys in their folder are not the ones that were made")
	}
	for _, want := range []store.PublicKey{
		{ID: s.record.OwnerID, Kind: store.KeyOwner, Signing: s.record.OwnerSigning, Recipient: s.record.OwnerRecipient},
		{ID: s.record.RecoveryID, Kind: store.KeyRecovery, Recipient: s.record.RecoveryRecipient},
		{ID: s.record.BreakGlassID, Kind: store.KeyBreakGlass, Recipient: s.record.BreakGlassRecipient},
	} {
		got, err := w.Store.PublicKey(ctx, want.ID)
		if err != nil || got.Kind != want.Kind || got.Signing != want.Signing || got.Recipient != want.Recipient {
			return fail("a public key in the vault is not the one that was made")
		}
	}
	// The owner's signature on the recovery and break-glass keys must check with
	// the owner's key as it is in the folder, which is where every later device
	// takes it from: a vault whose keys check only with a key of its own is no use.
	for _, want := range []struct {
		role crypto.RecipientRole
		id   store.ID
		key  crypto.Recipient
	}{
		{crypto.RoleRecovery, s.record.RecoveryID, s.record.RecoveryRecipient},
		{crypto.RoleBreakGlass, s.record.BreakGlassID, s.record.BreakGlassRecipient},
	} {
		got, err := w.Store.TrustedRecipient(ctx, disk.VerifyingKey(), want.role)
		if err != nil || got.KeyID != want.id || got.Recipient != want.key || got.Serial != store.FirstRecipientSerial {
			return fail("the owner's signature on the " + want.role.String() + " key does not check with the owner's saved key")
		}
	}
	shares, err := w.Store.BreakGlassShares(ctx, s.record.BreakGlassID)
	if err != nil {
		return fail("the shares of the break-glass key could not be read from the vault")
	}
	defer shares.Server.Destroy()
	// The owner's share opens with the key that was saved to the folder, not the
	// one in memory: that is the key the owner will have after a restart.
	plain, err := crypto.Open(shares.Owner, disk.Identity, ShareLimits)
	if err != nil {
		return fail("the owner's share does not open with the owner's saved key")
	}
	defer clear(plain)
	mine, err := crypto.ParseShare(plain)
	if err != nil {
		return fail("the owner's share is not a share")
	}
	defer mine.Destroy()
	whole, err := crypto.Combine([]*crypto.Share{mine, shares.Server})
	if err != nil {
		return fail("the two shares do not belong together")
	}
	defer clear(whole)
	back, err := crypto.ParseIdentity(whole)
	if err != nil {
		return fail("the two shares do not give a break-glass key")
	}
	defer back.Destroy()
	if back.Recipient() != s.record.BreakGlassRecipient {
		return fail("the two shares give another break-glass key than the one on record")
	}
	return nil
}
