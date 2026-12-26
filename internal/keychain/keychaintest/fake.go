// Package keychaintest is a keychain that lives in memory, for tests. It shares
// no code with the system's keychain and reaches no real one, so a test that uses
// it touches no real account. It has a knob for every way a real keychain
// misbehaves: locked, denied, slow, gone, forgetful, or saying that a call failed
// that did in fact take effect.
package keychaintest

import (
	"context"
	"maps"
	"sort"
	"sync"

	"github.com/comasz/q-coffer/internal/keychain"
)

// Op names a call to a keychain, for [Fake.Before] and [Fake.After].
type Op string

// The three calls.
const (
	OpGet    Op = "get"
	OpSet    Op = "set"
	OpDelete Op = "delete"
)

// Fake is a [keychain.Keychain] in memory, safe for use from several goroutines.
type Fake struct {
	mu      sync.Mutex
	entries map[string]string
	calls   []string
	faults  map[Op]error

	// Before, if set, runs ahead of every call, without the lock held, and an
	// error it returns is the answer: the call does nothing. It may block (to be
	// slow) until the context ends.
	Before func(ctx context.Context, op Op, account string) error
	// After, if set, runs after a call took effect, and an error it returns
	// replaces the answer: the keychain did what it was asked and says it did not,
	// as a call that timed out does when it lands afterwards.
	After func(op Op, account string) error
}

// New returns an empty keychain.
func New() *Fake { return &Fake{entries: map[string]string{}, faults: map[Op]error{}} }

var _ keychain.Keychain = (*Fake)(nil)

// Unavailable makes every call answer that there is no keychain on this computer.
func (f *Fake) Unavailable() {
	for _, op := range []Op{OpGet, OpSet, OpDelete} {
		f.Fail(op, keychain.ErrUnavailable)
	}
}

// Fail makes every call of one kind answer err, and does nothing else. A nil err
// puts it right again.
func (f *Fake) Fail(op Op, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.faults, op)
		return
	}
	f.faults[op] = err
}

func (f *Fake) record(op Op, account string) {
	f.calls = append(f.calls, string(op)+" "+account)
}

func (f *Fake) before(ctx context.Context, op Op, account string) error {
	f.mu.Lock()
	hook := f.Before
	fault := f.faults[op]
	f.record(op, account)
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if fault != nil {
		return fault
	}
	if hook != nil {
		return hook(ctx, op, account)
	}
	return nil
}

func (f *Fake) after(op Op, account string) error {
	f.mu.Lock()
	hook := f.After
	f.mu.Unlock()
	if hook != nil {
		return hook(op, account)
	}
	return nil
}

// Get implements [keychain.Keychain].
func (f *Fake) Get(ctx context.Context, account string) (string, error) {
	if err := keychain.CheckEntry(account, "", false); err != nil {
		return "", err
	}
	if err := f.before(ctx, OpGet, account); err != nil {
		return "", err
	}
	f.mu.Lock()
	v, ok := f.entries[account]
	f.mu.Unlock()
	if !ok {
		return "", keychain.ErrNotFound
	}
	if err := f.after(OpGet, account); err != nil {
		return "", err
	}
	return v, nil
}

// Set implements [keychain.Keychain]: it never replaces an entry.
func (f *Fake) Set(ctx context.Context, account, value string) error {
	if err := keychain.CheckEntry(account, value, true); err != nil {
		return err
	}
	if err := f.before(ctx, OpSet, account); err != nil {
		return err
	}
	f.mu.Lock()
	if _, ok := f.entries[account]; ok {
		f.mu.Unlock()
		return keychain.ErrExists
	}
	f.entries[account] = value
	f.mu.Unlock()
	return f.after(OpSet, account)
}

// Delete implements [keychain.Keychain].
func (f *Fake) Delete(ctx context.Context, account string) error {
	if err := keychain.CheckEntry(account, "", false); err != nil {
		return err
	}
	if err := f.before(ctx, OpDelete, account); err != nil {
		return err
	}
	f.mu.Lock()
	if _, ok := f.entries[account]; !ok {
		f.mu.Unlock()
		return keychain.ErrNotFound
	}
	delete(f.entries, account)
	f.mu.Unlock()
	return f.after(OpDelete, account)
}

// Entries returns a copy of everything the keychain holds, by account.
func (f *Fake) Entries() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string, len(f.entries))
	maps.Copy(out, f.entries)
	return out
}

// Accounts returns the accounts that hold an entry, in order.
func (f *Fake) Accounts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.entries))
	for k := range f.entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Put writes an entry whatever is there, without a call being counted: for a
// test that plays a keychain that was changed behind q-coffer's back.
func (f *Fake) Put(account, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[account] = value
}

// Remove drops an entry without a call being counted, as a keychain that was
// reset does.
func (f *Fake) Remove(account string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, account)
}

// Calls returns every call made so far, as "get ACCOUNT", "set ACCOUNT" and
// "delete ACCOUNT", in order.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
