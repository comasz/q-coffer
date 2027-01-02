package keys

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
)

var bg = context.Background()

// newWrapped returns a key folder that wraps new keys with a keychain the test
// holds, in the given way.
func newWrapped(t *testing.T, storage Storage) (*Dir, *keychaintest.Fake) {
	t.Helper()
	kc := keychaintest.New()
	d, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(kc, storage))
	if err != nil {
		t.Fatal(err)
	}
	return d, kc
}

// saveWrappedOwner saves a new owner into a folder and requires that the keys
// were wrapped.
func saveWrappedOwner(t *testing.T, d *Dir) *Owner {
	t.Helper()
	o := newOwner(t)
	p, err := d.SaveOwner(bg, o, madeAt)
	if err != nil || p != InKeychain {
		t.Fatalf("SaveOwner: %v %v", p, err)
	}
	return o
}

// onlyEntry returns the one entry the keychain holds.
func onlyEntry(t *testing.T, kc *keychaintest.Fake) (account, value string) {
	t.Helper()
	e := kc.Entries()
	if len(e) != 1 {
		t.Fatalf("the keychain holds %d entries, want one: %v", len(e), kc.Accounts())
	}
	for a, v := range e {
		return a, v
	}
	return "", ""
}

// nothingWritten fails if any call made after the first n changed the keychain.
func nothingWritten(t *testing.T, kc *keychaintest.Fake, n int) {
	t.Helper()
	for _, c := range kc.Calls()[n:] {
		if strings.HasPrefix(c, "set ") || strings.HasPrefix(c, "delete ") {
			t.Fatalf("the keychain was written to: %v", kc.Calls())
		}
	}
}

func folderEntries(t *testing.T, d *Dir) []string {
	t.Helper()
	list, err := os.ReadDir(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestWrappedKeysRoundTripAndWorkAfterwards(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	o := saveWrappedOwner(t, d)
	if p, err := d.Protection(); err != nil || p != InKeychain {
		t.Fatalf("Protection: %v %v", p, err)
	}
	if has, err := d.HasOwner(); err != nil || !has {
		t.Fatalf("HasOwner: %v %v", has, err)
	}
	got, err := loadOwnerWith(d)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if !sameKeys(got, o) {
		t.Fatal("the keys that were read are not the keys that were saved")
	}
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{o.Recipient()}, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := crypto.Open(sealed, got.Identity, ShareLimits); err != nil || string(plain) != "test-value-not-a-real-secret" {
		t.Fatalf("the loaded identity does not open what is sealed to the original: %v", err)
	}
	sig, err := crypto.Sign(got.Signing, crypto.PurposeItem, []byte("test-message"))
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.Verify(o.VerifyingKey(), crypto.PurposeItem, []byte("test-message"), sig); err != nil {
		t.Fatalf("what the loaded key signs does not check out: %v", err)
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries in the keychain", len(kc.Entries()))
	}
}

func loadOwnerWith(d *Dir) (*Owner, error) { return d.LoadOwner(bg) }

// The format, rebuilt from the description in the docs and not from the code: a
// header, an id, and a sealed message of the signing key and then the identity,
// opened with the key the keychain holds under the name made from the id.
func TestTheWrappedFileIsExactlyWhatTheFormatSays(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	o := saveWrappedOwner(t, d)
	b := readFile(t, filepath.Join(d.Path(), OwnerWrappedFile))
	if b[0] != 1 || b[1] != 1 {
		t.Fatalf("header % x", b[:2])
	}
	account, value := onlyEntry(t, kc)
	if want := "owner-keys-" + hex.EncodeToString(b[2:18]); account != want {
		t.Fatalf("the entry is %q, the file names %q", account, want)
	}
	device, err := crypto.ParseIdentity([]byte(value))
	if err != nil {
		t.Fatalf("the keychain does not hold an identity: %v", err)
	}
	defer device.Destroy()
	if device.Recipient() == o.Recipient() {
		t.Fatal("the key that wraps the owner's keys is the owner's own")
	}
	plain, err := crypto.Open(b[18:], device, crypto.Limits{MaxPlaintext: 111, MaxRecipients: 1})
	if err != nil {
		t.Fatalf("the sealed part does not open with the key from the keychain: %v", err)
	}
	seed, _ := o.Signing.Export()
	text, _ := o.Identity.Export()
	if !bytes.Equal(plain, append(append([]byte{}, seed...), text...)) {
		t.Fatal("the sealed part is not the signing key and then the identity")
	}
	// It is sealed to exactly one recipient, and the owner's identity does not open it.
	if _, err := crypto.Open(b[18:], o.Identity, crypto.Limits{MaxPlaintext: 111, MaxRecipients: 1}); !errors.Is(err, crypto.ErrWrongKey) {
		t.Fatalf("the owner's own identity opens the wrapped file: %v", err)
	}
	// And the age tool's file is what is inside, once the two header bytes of a
	// sealed message are off.
	if _, err := crypto.AgeFile(b[18:]); err != nil {
		t.Fatalf("what is inside is not a sealed message: %v", err)
	}
}

func TestNothingOfAKeyIsInTheFolderInTheClear(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	o := saveWrappedOwner(t, d)
	_, value := onlyEntry(t, kc)
	seed, _ := o.Signing.Export()
	text, _ := o.Identity.Export()
	for _, secret := range map[string][]byte{"the owner's signing key": seed, "the owner's identity": text, "the key that wraps them": []byte(value)} {
		for _, part := range [][]byte{secret, secret[:len(secret)/2], secret[len(secret)/2:], secret[4 : len(secret)/2]} {
			for _, name := range folderEntries(t, d) {
				if bytes.Contains(readFile(t, filepath.Join(d.Path(), name)), part) {
					t.Fatalf("%s is in %s in the clear", "a key", name)
				}
			}
		}
	}
}

func TestTheFolderHoldsOnlyTheWrappedFileAndItIsPrivate(t *testing.T) {
	noMode(t)
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	if names := folderEntries(t, d); len(names) != 1 || names[0] != OwnerWrappedFile {
		t.Fatalf("the folder holds %v", names)
	}
	fi, err := os.Stat(filepath.Join(d.Path(), OwnerWrappedFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v: %v", fi.Mode().Perm(), err)
	}
}

func TestTwoVaultsOnOneComputerHaveKeysOfTheirOwn(t *testing.T) {
	kc := keychaintest.New()
	var dirs [2]*Dir
	var owners [2]*Owner
	for i := range dirs {
		d, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(kc, StorageKeychain))
		if err != nil {
			t.Fatal(err)
		}
		dirs[i], owners[i] = d, saveWrappedOwner(t, d)
	}
	if len(kc.Entries()) != 2 {
		t.Fatalf("%d entries", len(kc.Entries()))
	}
	for i, d := range dirs {
		got, err := loadOwnerWith(d)
		if err != nil || !sameKeys(got, owners[i]) {
			t.Fatalf("vault %d: %v", i, err)
		}
		got.Destroy()
	}
}

func TestOpeningNeedsTheEntryAndNeverMakesOrReplacesOne(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	account, value := onlyEntry(t, kc)
	before := len(kc.Calls())

	// The entry is gone (a reset keychain, a folder from another computer).
	kc.Remove(account)
	o, err := loadOwnerWith(d)
	if !errors.Is(err, ErrDeviceKeyMissing) || o != nil {
		t.Fatalf("a missing entry gave %v %v", o, err)
	}
	if len(kc.Entries()) != 0 {
		t.Fatal("opening made an entry")
	}

	// The entry was replaced by another key.
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	text, _ := other.Export()
	kc.Put(account, string(text))
	o, err = loadOwnerWith(d)
	if err == nil || o != nil || errors.Is(err, ErrDeviceKeyMissing) || !strings.Contains(err.Error(), "the entry was replaced") {
		t.Fatalf("a replaced entry gave %v %v", o, err)
	}
	if kc.Entries()[account] != string(text) {
		t.Fatal("opening changed the entry")
	}

	// The entry holds something that is not a key, or a classic key, or a key
	// that is not canonical; the error never repeats it.
	for _, bad := range []string{"test-not-a-key", "", " " + value, value + " ", strings.ToLower(value), "AGE-SECRET-KEY-1" + strings.Repeat("q", 58)} {
		kc.Put(account, bad)
		o, err = loadOwnerWith(d)
		if err == nil || o != nil || !strings.Contains(err.Error(), "changed or damaged") {
			t.Fatalf("an entry %q gave %v %v", bad, o, err)
		}
		if bad != "" && strings.Contains(err.Error(), strings.TrimSpace(bad)) {
			t.Fatalf("the error repeats the entry: %v", err)
		}
	}
	kc.Put(account, value)
	if got, err := loadOwnerWith(d); err != nil {
		t.Fatalf("the right entry again: %v", err)
	} else {
		got.Destroy()
	}
	for _, c := range kc.Calls()[before:] {
		if !strings.HasPrefix(c, "get ") {
			t.Fatalf("opening did more than read: %v", kc.Calls()[before:])
		}
	}
}

func TestAKeychainThatSaysNoOpensNothingAndChangesNothing(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	account, value := onlyEntry(t, kc)
	file := readFile(t, filepath.Join(d.Path(), OwnerWrappedFile))
	made := len(kc.Calls())
	for name, cause := range map[string]error{
		"locked":      errors.New("test-keychain-is-locked"),
		"timed out":   keychain.ErrTimeout,
		"unavailable": keychain.ErrUnavailable,
		"denied":      errors.New("test-access-denied"),
	} {
		kc.Fail(keychaintest.OpGet, cause)
		o, err := loadOwnerWith(d)
		if o != nil || !errors.Is(err, cause) {
			t.Errorf("%s: %v %v", name, o, err)
		}
		if errors.Is(err, ErrDeviceKeyMissing) {
			t.Errorf("%s: a keychain that is locked is not a keychain that has lost the key", name)
		}
	}
	kc.Fail(keychaintest.OpGet, nil)
	if kc.Entries()[account] != value || !bytes.Equal(file, readFile(t, filepath.Join(d.Path(), OwnerWrappedFile))) {
		t.Fatal("something changed")
	}
	nothingWritten(t, kc, made)
}

func TestWrappedKeysCannotBeOpenedWithoutAKeychain(t *testing.T) {
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	bare, err := OpenDir(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(bare); !errors.Is(err, ErrNoKeychain) || o != nil {
		t.Fatalf("%v %v", o, err)
	}
}

func TestAFolderSetToFilesStillOpensWrappedKeys(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	o := saveWrappedOwner(t, d)
	files, err := OpenDir(d.Path(), WithKeychain(kc, StorageFile))
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadOwnerWith(files)
	if err != nil || !sameKeys(got, o) {
		t.Fatalf("%v", err)
	}
	got.Destroy()
}

func TestAnyChangeToTheWrappedFileIsRefusedAndNeverGivesKeys(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	path := filepath.Join(d.Path(), OwnerWrappedFile)
	good := readFile(t, path)
	refuse := func(what string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if o, err := loadOwnerWith(d); err == nil || o != nil {
			t.Fatalf("%s was opened: %v", what, err)
		} else if strings.Contains(err.Error(), "AGE-SECRET-KEY") {
			t.Fatalf("%s: the error holds a key", what)
		}
	}
	// Every bit of the header and the id, and a bit in every 16th byte beyond.
	for i := 0; i < len(good); i++ {
		if i >= wrappedHeaderSize && i%16 != 0 {
			continue
		}
		for bit := 0; bit < 8; bit++ {
			b := bytes.Clone(good)
			b[i] ^= 1 << bit
			refuse("a flipped bit", b)
		}
	}
	// Cut anywhere, and added to.
	for n := 0; n < len(good); n += 7 {
		refuse("a cut file", good[:n])
	}
	for n := 0; n <= wrappedHeaderSize+4; n++ { // every length around the header, 17 and 19 too
		refuse("a file cut near its header", good[:n])
	}
	refuse("a cut file", good[:len(good)-1])
	refuse("an added byte", append(bytes.Clone(good), 0))
	refuse("an empty file", nil)
	refuse("the plain header only", good[:2])
	// Another version's header is told as that, and is not "damaged".
	other := bytes.Clone(good)
	other[0] = 2
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwnerWith(d); err == nil || !strings.Contains(err.Error(), "update q-coffer") {
		t.Fatalf("a later format: %v", err)
	}
	// What was written back is still good, and nothing was written to the keychain.
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(d); err != nil {
		t.Fatal(err)
	} else {
		o.Destroy()
	}
	for _, c := range kc.Calls() {
		if !strings.HasPrefix(c, "get ") && !strings.HasPrefix(c, "set ") {
			t.Fatalf("unexpected call %q", c)
		}
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries", len(kc.Entries()))
	}
}

func TestAWrappedFileMadeForAnotherKeyIsNotOpenedByThisOne(t *testing.T) {
	// A server or a thief with write access to the folder cannot make a file this
	// one could be swapped for: they do not know the recipient. This is the best
	// they can do, a file sealed to some other key, and it is refused.
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	path := filepath.Join(d.Path(), OwnerWrappedFile)
	b := readFile(t, path)
	foreign, err := NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Destroy()
	attacker, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Destroy()
	bundle, err := marshalBundle(foreign)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Seal(bundle, []crypto.Recipient{attacker.Recipient()}, wrapLimits)
	if err != nil {
		t.Fatal(err)
	}
	var id keyID
	copy(id[:], b[2:18])
	if err := os.WriteFile(path, marshalWrapped(id, sealed), 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(d); err == nil || o != nil {
		t.Fatalf("a file sealed to another key was opened: %v", err)
	}
}

func TestALinkOrAFolderInThePlaceOfTheWrappedFileIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on this system")
	}
	good, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, good)
	real := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(real, readFile(t, filepath.Join(good.Path(), OwnerWrappedFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	d, kc := newWrapped(t, StorageKeychain)
	link := filepath.Join(d.Path(), OwnerWrappedFile)
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if has, err := d.HasOwner(); err != nil || !has {
		t.Fatalf("HasOwner: %v %v", has, err)
	}
	if o, err := loadOwnerWith(d); err == nil || o != nil {
		t.Fatalf("a link was followed: %v", err)
	}
	if _, err := d.SaveOwner(bg, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("save: %v", err)
	}
	if len(kc.Calls()) != 0 {
		t.Fatalf("the keychain was used: %v", kc.Calls())
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(link, 0o700); err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(d); err == nil || o != nil {
		t.Fatalf("a folder was read: %v", err)
	}
}

func TestAWrappedFileOtherUsersCanReadIsMadePrivate(t *testing.T) {
	noMode(t)
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	path := filepath.Join(d.Path(), OwnerWrappedFile)
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	o, err := loadOwnerWith(d)
	if err != nil {
		t.Fatal(err)
	}
	o.Destroy()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v: %v", fi.Mode().Perm(), err)
	}
}

func TestKeysThatAreKeptTwiceAreNotGuessedAt(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	if err := os.WriteFile(filepath.Join(d.Path(), OwnerSigningFile), make([]byte, crypto.SigningKeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := len(kc.Calls())
	if o, err := loadOwnerWith(d); !errors.Is(err, ErrBothKinds) || o != nil {
		t.Fatalf("%v %v", o, err)
	}
	if p, err := d.Protection(); !errors.Is(err, ErrBothKinds) || p != NotKept {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := d.SaveOwner(bg, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("save: %v", err)
	}
	if len(kc.Calls()) != calls {
		t.Fatal("the keychain was used to open keys that are kept twice")
	}
}

func TestStorageDecidesWhereNewKeysGo(t *testing.T) {
	boom := errors.New("test-keychain-is-locked")
	cases := []struct {
		name    string
		storage Storage
		setup   func(*keychaintest.Fake)
		want    Protection
		wantErr error
		calls   bool // whether the keychain was asked at all
	}{
		{name: "keychain, and there is one", storage: StorageKeychain, want: InKeychain, calls: true},
		{name: "auto, and there is one", storage: StorageAuto, want: InKeychain, calls: true},
		{name: "files, whatever the keychain", storage: StorageFile, want: InFiles},
		{name: "keychain, and there is none", storage: StorageKeychain, setup: (*keychaintest.Fake).Unavailable, wantErr: keychain.ErrUnavailable, calls: true},
		{name: "auto, and there is none: only now a file", storage: StorageAuto, setup: (*keychaintest.Fake).Unavailable, want: InFiles, calls: true},
		{name: "keychain, and it is locked", storage: StorageKeychain, setup: func(f *keychaintest.Fake) { f.Fail(keychaintest.OpSet, boom) }, wantErr: boom, calls: true},
		{name: "auto, and it is locked: no file, an error", storage: StorageAuto, setup: func(f *keychaintest.Fake) { f.Fail(keychaintest.OpSet, boom) }, wantErr: boom, calls: true},
		{name: "auto, and it gives up: no file, an error", storage: StorageAuto, setup: func(f *keychaintest.Fake) { f.Fail(keychaintest.OpSet, keychain.ErrTimeout) }, wantErr: keychain.ErrTimeout, calls: true},
		{name: "auto, and it cannot be read: no file, an error", storage: StorageAuto, setup: func(f *keychaintest.Fake) { f.Fail(keychaintest.OpGet, boom) }, wantErr: boom, calls: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, kc := newWrapped(t, c.storage)
			if c.setup != nil {
				c.setup(kc)
			}
			p, err := d.SaveOwner(bg, newOwner(t), madeAt)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) || p != NotKept {
					t.Fatalf("%v %v", p, err)
				}
				if names := folderEntries(t, d); len(names) != 0 {
					t.Fatalf("a save that failed left %v", names)
				}
				if len(kc.Entries()) != 0 {
					t.Fatalf("a save that failed left %v in the keychain", kc.Accounts())
				}
				if has, _ := d.HasOwner(); has {
					t.Fatal("the folder says it has keys")
				}
				return
			}
			if err != nil || p != c.want {
				t.Fatalf("%v %v", p, err)
			}
			if got, _ := d.Protection(); got != c.want {
				t.Fatalf("the folder is %v", got)
			}
			if c.calls != (len(kc.Calls()) > 0) {
				t.Fatalf("the keychain was asked: %v, want %v (%v)", len(kc.Calls()) > 0, c.calls, kc.Calls())
			}
			if c.want == InFiles && len(kc.Entries()) != 0 {
				t.Fatal("an entry was left in the keychain for keys that are in files")
			}
			o, err := loadOwnerWith(d)
			if err != nil {
				t.Fatal(err)
			}
			o.Destroy()
		})
	}
}

// A save that fails after the key was put in the keychain takes the entry back,
// even when the owner stopped the program, and says so when it cannot.
func TestASaveThatFailsHalfWayLeavesNothingBehind(t *testing.T) {
	boom := errors.New("test-something-failed")
	cases := []struct {
		name  string
		setup func(t *testing.T, d *Dir, kc *keychaintest.Fake) context.Context
		want  error
	}{
		{name: "the keychain cannot read the key back", want: boom, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.Fail(keychaintest.OpGet, boom)
			return bg
		}},
		{name: "the keychain gives back half the key", want: nil, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.After = func(op keychaintest.Op, account string) error {
				if op == keychaintest.OpSet {
					kc.Put(account, kc.Entries()[account][:40])
				}
				return nil
			}
			return bg
		}},
		{name: "the keychain gives back another key", want: nil, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.After = func(op keychaintest.Op, account string) error {
				if op == keychaintest.OpSet {
					other, _ := crypto.NewIdentity()
					text, _ := other.Export()
					kc.Put(account, string(text))
				}
				return nil
			}
			return bg
		}},
		{name: "the call that kept the key ran out of time but took effect", want: keychain.ErrTimeout, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.After = func(op keychaintest.Op, _ string) error {
				if op == keychaintest.OpSet {
					return keychain.ErrTimeout
				}
				return nil
			}
			return bg
		}},
		{name: "the call that kept the key gave up and took no effect", want: keychain.ErrTimeout, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.Fail(keychaintest.OpSet, keychain.ErrTimeout)
			return bg
		}},
		{name: "the call that kept the key was stopped but took effect", want: context.Canceled, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.After = func(op keychaintest.Op, _ string) error {
				if op == keychaintest.OpSet {
					return context.Canceled
				}
				return nil
			}
			return bg
		}},
		{name: "the call that kept the key ran out of its own time but took effect", want: context.DeadlineExceeded, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			kc.After = func(op keychaintest.Op, _ string) error {
				if op == keychaintest.OpSet {
					return context.DeadlineExceeded
				}
				return nil
			}
			return bg
		}},
		{name: "the owner stops the program just after the key was kept", want: context.Canceled, setup: func(_ *testing.T, _ *Dir, kc *keychaintest.Fake) context.Context {
			ctx, cancel := context.WithCancel(bg)
			kc.After = func(op keychaintest.Op, _ string) error {
				if op == keychaintest.OpSet {
					cancel()
				}
				return nil
			}
			return ctx
		}},
		{name: "the file cannot be written", want: boom, setup: func(t *testing.T, _ *Dir, _ *keychaintest.Fake) context.Context {
			old := linkNew
			t.Cleanup(func() { linkNew = old })
			linkNew = func(string, string) error { return boom }
			return bg
		}},
		{name: "another save won the folder a moment ago", want: ErrKeysExist, setup: func(t *testing.T, _ *Dir, _ *keychaintest.Fake) context.Context {
			old := linkNew
			t.Cleanup(func() { linkNew = old })
			linkNew = func(string, string) error { return fs.ErrExist }
			return bg
		}},
		{name: "the folder cannot be flushed", want: boom, setup: func(t *testing.T, _ *Dir, _ *keychaintest.Fake) context.Context {
			old := syncFolder
			t.Cleanup(func() { syncFolder = old })
			syncFolder = func(string) error { return boom }
			return bg
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, kc := newWrapped(t, StorageKeychain)
			ctx := c.setup(t, d, kc)
			p, err := d.SaveOwner(ctx, newOwner(t), madeAt)
			if err == nil || p != NotKept {
				t.Fatalf("%v %v", p, err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("the cause is lost: %v", err)
			}
			if strings.Contains(err.Error(), "by hand") {
				t.Fatalf("an entry is said to be left that is not: %v", err)
			}
			if len(kc.Entries()) != 0 {
				t.Fatalf("the entry that was made was left: %v", kc.Accounts())
			}
			if names := folderEntries(t, d); len(names) != 0 {
				t.Fatalf("the folder holds %v", names)
			}
			// The folder is usable afterwards.
			kc.After = nil
			kc.Fail(keychaintest.OpGet, nil)
			kc.Fail(keychaintest.OpSet, nil)
			old := linkNew
			linkNew = os.Link
			defer func() { linkNew = old }()
			syncFolder = func(string) error { return nil }
			if p, err := d.SaveOwner(bg, newOwner(t), madeAt); err != nil || p != InKeychain {
				t.Fatalf("a save after a failed one: %v %v", p, err)
			}
		})
	}
}

func TestAnEntryThatCannotBeTakenBackIsNamedSoItCanBe(t *testing.T) {
	boom := errors.New("test-keychain-would-not-read")
	d, kc := newWrapped(t, StorageKeychain)
	kc.Fail(keychaintest.OpGet, boom)
	kc.Fail(keychaintest.OpDelete, errors.New("test-keychain-would-not-delete"))
	_, err := d.SaveOwner(bg, newOwner(t), madeAt)
	if !errors.Is(err, boom) {
		t.Fatalf("the first cause is lost: %v", err)
	}
	accounts := kc.Accounts()
	if len(accounts) != 1 || !strings.Contains(err.Error(), accounts[0]) {
		t.Fatalf("the entry %v that is left is not named: %v", accounts, err)
	}
	if strings.Contains(err.Error(), kc.Entries()[accounts[0]]) {
		t.Fatal("the error holds the key")
	}
}

func TestNothingIsKeptOverKeysThatAreThere(t *testing.T) {
	for _, name := range []string{OwnerWrappedFile, OwnerIdentityFile, OwnerSigningFile} {
		d, kc := newWrapped(t, StorageKeychain)
		if err := os.WriteFile(filepath.Join(d.Path(), name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SaveOwner(bg, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
			t.Errorf("%s: %v", name, err)
		}
		if len(kc.Calls()) != 0 {
			t.Errorf("%s: the keychain was used: %v", name, kc.Calls())
		}
	}
}

func TestSavesThatRaceForAFolderHaveOneWinnerAndNoEntryIsLeftForALoser(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	const n = 8
	owners := make([]*Owner, n)
	errs := make([]error, n)
	for i := range owners {
		owners[i] = newOwner(t)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			_, errs[i] = d.SaveOwner(bg, owners[i], madeAt)
		})
	}
	close(start)
	wg.Wait()
	winners := 0
	for i, err := range errs {
		switch {
		case err == nil:
			winners++
		case !errors.Is(err, ErrKeysExist):
			t.Errorf("save %d: %v", i, err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d saves won", winners)
	}
	if len(kc.Entries()) != 1 {
		t.Fatalf("%d entries are left: a loser did not take its own back", len(kc.Entries()))
	}
	got, err := loadOwnerWith(d)
	if err != nil {
		t.Fatalf("the winner's keys cannot be opened: %v", err)
	}
	defer got.Destroy()
	same := 0
	for _, o := range owners {
		if sameKeys(o, got) {
			same++
		}
	}
	if same != 1 {
		t.Fatalf("%d of the owners are the saved one", same)
	}
}

func TestRemovingWrappedKeysTakesTheFileAndTheEntry(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	other := keychaintest.New() // an entry of another vault is never touched
	_ = other
	kc.Put("owner-keys-"+strings.Repeat("0", 32), "test-another-vaults-entry")
	if err := d.RemoveOwner(bg); err != nil {
		t.Fatal(err)
	}
	if names := folderEntries(t, d); len(names) != 0 {
		t.Fatalf("the folder holds %v", names)
	}
	if a := kc.Accounts(); len(a) != 1 || a[0] != "owner-keys-"+strings.Repeat("0", 32) {
		t.Fatalf("the keychain holds %v", a)
	}
	// And again: nothing there is nothing to remove.
	if err := d.RemoveOwner(bg); err != nil {
		t.Fatalf("a second removal: %v", err)
	}
}

func TestRemovingKeysSaysWhatItCouldNotTakeBack(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	account, _ := onlyEntry(t, kc)
	kc.Fail(keychaintest.OpDelete, errors.New("test-keychain-would-not-delete"))
	err := d.RemoveOwner(bg)
	if err == nil || !strings.Contains(err.Error(), account) {
		t.Fatalf("%v", err)
	}
	if names := folderEntries(t, d); len(names) != 0 {
		t.Fatalf("the file was left because the entry could not go: %v", names)
	}
	// An entry that was removed already is not an error.
	kc.Fail(keychaintest.OpDelete, nil)
	kc.Remove(account)
	d2, kc2 := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d2)
	acct2, _ := onlyEntry(t, kc2)
	kc2.Remove(acct2)
	if err := d2.RemoveOwner(bg); err != nil {
		t.Fatalf("an entry that is gone already: %v", err)
	}
}

func TestRemovingAFileThatCannotBeReadNamesNoEntryAndTouchesNone(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	kc.Put("owner-keys-"+strings.Repeat("1", 32), "test-an-entry-that-is-not-ours-to-remove")
	if err := os.WriteFile(filepath.Join(d.Path(), OwnerWrappedFile), []byte("test-not-a-wrapped-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveOwner(bg); err != nil {
		t.Fatal(err)
	}
	if len(kc.Entries()) != 1 {
		t.Fatal("an entry was removed on the word of a file that is not a wrapped file")
	}
	for _, c := range kc.Calls() {
		t.Fatalf("the keychain was used: %v", c)
	}
}

func TestOpeningWithAnEndedContextGivesNoKeys(t *testing.T) {
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if o, err := d.LoadOwner(ctx); !errors.Is(err, context.Canceled) || o != nil {
		t.Fatalf("%v %v", o, err)
	}
	if p, err := d.SaveOwner(ctx, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) || p != NotKept {
		t.Fatalf("%v %v", p, err)
	}
	d2, kc2 := newWrapped(t, StorageKeychain)
	if p, err := d2.SaveOwner(ctx, newOwner(t), madeAt); !errors.Is(err, context.Canceled) || p != NotKept {
		t.Fatalf("%v %v", p, err)
	}
	if len(kc2.Entries()) != 0 || len(folderEntries(t, d2)) != 0 {
		t.Fatal("a save with an ended context left something")
	}
}

func TestAPlanAsksTheKeychainWithAnEntryOfItsOwnAndLeavesNothing(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	plan, err := d.Plan(bg)
	if err != nil || plan.Protection != InKeychain || plan.Fallback != nil {
		t.Fatalf("%+v %v", plan, err)
	}
	if len(kc.Entries()) != 0 || len(folderEntries(t, d)) != 0 {
		t.Fatal("a plan left something")
	}
	calls := kc.Calls()
	if len(calls) != 3 || !strings.HasPrefix(calls[0], "set probe-") || !strings.HasPrefix(calls[1], "get probe-") || !strings.HasPrefix(calls[2], "delete probe-") {
		t.Fatalf("calls %v", calls)
	}
	if strings.Contains(calls[0], "owner-keys") {
		t.Fatal("the plan used a name that owner keys use")
	}
}

func TestAPlanForFilesDoesNotTouchTheKeychain(t *testing.T) {
	d, kc := newWrapped(t, StorageFile)
	plan, err := d.Plan(bg)
	if err != nil || plan.Protection != InFiles || plan.Fallback != nil {
		t.Fatalf("%+v %v", plan, err)
	}
	if len(kc.Calls()) != 0 {
		t.Fatalf("calls %v", kc.Calls())
	}
	bare, err := OpenDir(filepath.Join(t.TempDir(), "owner"))
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := bare.Plan(bg); err != nil || plan.Protection != InFiles {
		t.Fatalf("%+v %v", plan, err)
	}
}

func TestAPlanTellsAMissingKeychainFromOneThatSaysNo(t *testing.T) {
	boom := errors.New("test-keychain-is-locked")
	d, kc := newWrapped(t, StorageAuto)
	kc.Unavailable()
	plan, err := d.Plan(bg)
	if err != nil || plan.Protection != InFiles || !errors.Is(plan.Fallback, keychain.ErrUnavailable) {
		t.Fatalf("auto with none: %+v %v", plan, err)
	}
	d, kc = newWrapped(t, StorageKeychain)
	kc.Unavailable()
	if plan, err := d.Plan(bg); !errors.Is(err, keychain.ErrUnavailable) || plan.Protection != NotKept {
		t.Fatalf("keychain with none: %+v %v", plan, err)
	}
	for _, op := range []keychaintest.Op{keychaintest.OpSet, keychaintest.OpGet} {
		for _, st := range []Storage{StorageAuto, StorageKeychain} {
			d, kc = newWrapped(t, st)
			kc.Fail(op, boom)
			if plan, err := d.Plan(bg); !errors.Is(err, boom) || plan.Protection != NotKept {
				t.Fatalf("%v %v: %+v %v", op, st, plan, err)
			}
			if len(kc.Entries()) != 0 {
				t.Fatalf("%v %v: the probe was left", op, st)
			}
		}
	}
}

func TestAPlanRefusesAKeychainThatChangesWhatItKeepsOrCannotLetGo(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	kc.After = func(op keychaintest.Op, account string) error {
		if op == keychaintest.OpSet {
			kc.Put(account, "test-another-value")
		}
		return nil
	}
	if plan, err := d.Plan(bg); err == nil || plan.Protection != NotKept {
		t.Fatalf("%+v %v", plan, err)
	}
	if len(kc.Entries()) != 0 {
		t.Fatal("the probe was left")
	}
	d, kc = newWrapped(t, StorageKeychain)
	kc.Fail(keychaintest.OpDelete, errors.New("test-keychain-would-not-delete"))
	if plan, err := d.Plan(bg); err == nil || plan.Protection != NotKept {
		t.Fatalf("a keychain that cannot remove an entry: %+v %v", plan, err)
	}
}

func TestAPlanThatIsStoppedStillTakesItsProbeBack(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	ctx, cancel := context.WithCancel(bg)
	kc.After = func(op keychaintest.Op, _ string) error {
		if op == keychaintest.OpSet {
			cancel()
		}
		return nil
	}
	if _, err := d.Plan(ctx); err == nil {
		t.Fatal("a plan with an ended context went through")
	}
	if len(kc.Entries()) != 0 {
		t.Fatalf("the probe was left: %v", kc.Accounts())
	}
}

func TestAFolderThatWrapsNeedsAKeychain(t *testing.T) {
	for _, st := range []Storage{StorageAuto, StorageKeychain} {
		if _, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(nil, st)); err == nil {
			t.Errorf("storage %v with no keychain was taken", st)
		}
	}
	if _, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(nil, StorageFile)); err != nil {
		t.Errorf("files with no keychain: %v", err)
	}
}

func TestProtectionIsSaidInWords(t *testing.T) {
	for p, want := range map[Protection]string{
		NotKept:    "nowhere",
		InFiles:    "in plain files that only you can read",
		InKeychain: "wrapped with a key in this computer's keychain",
	} {
		if p.String() != want {
			t.Errorf("%d: %q", p, p.String())
		}
	}
}

func TestTheWrappedFormatIsPinned(t *testing.T) {
	// Facts about the format that other code and the docs rely on.
	if bundleSize != 111 || identityTextSize != 77 || wrappedHeaderSize != 18 || keyIDSize != 16 {
		t.Fatalf("sizes: %d %d %d %d", bundleSize, identityTextSize, wrappedHeaderSize, keyIDSize)
	}
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Destroy()
	text, _ := id.Export()
	if len(text) != identityTextSize {
		t.Fatalf("an identity is %d bytes of text", len(text))
	}
	if OwnerWrappedFile != "owner-keys.wrapped" {
		t.Fatal("the name of the file changed")
	}
	var k keyID
	for i := range k {
		k[i] = byte(i)
	}
	if k.account(ownerRole) != "owner-keys-000102030405060708090a0b0c0d0e0f" || !keychain.ValidAccount(k.account(ownerRole)) {
		t.Fatalf("account %q", k.account(ownerRole))
	}
}

// The sealed part of the wrapped file is an age file once the two header bytes of
// a sealed message are off, and the age tool opens it with the key that the
// keychain holds, to the two private keys. That is the way to the keys when
// q-coffer is not there, for someone who has the folder and the keychain.
func TestInteropAgeToolOpensTheWrappedKeysWithTheKeychainsKey(t *testing.T) {
	agePath, err := exec.LookPath("age")
	if err != nil {
		if os.Getenv("QCOFFER_TEST_REQUIRE_AGE") != "" {
			t.Fatal("the age tool is not installed, but QCOFFER_TEST_REQUIRE_AGE is set")
		}
		t.Skip("the age tool is not installed")
	}
	d, kc := newWrapped(t, StorageKeychain)
	o := saveWrappedOwner(t, d)
	_, value := onlyEntry(t, kc)
	b := readFile(t, filepath.Join(d.Path(), OwnerWrappedFile))
	file, err := crypto.AgeFile(b[wrappedHeaderSize:])
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "owner.age"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "device.key"), []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), agePath, "-d", "-i", filepath.Join(work, "device.key"), filepath.Join(work, "owner.age")) //nolint:gosec // the age tool on PATH, fixed arguments
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "unknown") || strings.Contains(string(out), "not defined") {
			if os.Getenv("QCOFFER_TEST_REQUIRE_AGE") != "" {
				t.Fatalf("this age tool is too old for post-quantum keys: %s", out)
			}
			t.Skip("this age tool is too old for post-quantum keys")
		}
		t.Fatalf("the age tool could not open the wrapped keys: %v\n%s", err, out)
	}
	seed, _ := o.Signing.Export()
	text, _ := o.Identity.Export()
	if !bytes.Equal(out, append(append([]byte{}, seed...), text...)) {
		t.Fatal("the age tool printed something else than the two keys")
	}
}

func TestAKeychainThatRefusesIsNeverAskedToDeleteAnything(t *testing.T) {
	// An entry that the keychain says is there already is not ours to remove, and
	// one that was never made has nothing to remove.
	for name, cause := range map[string]error{"locked": errors.New("test-keychain-is-locked"), "an entry that is there": keychain.ErrExists} {
		d, kc := newWrapped(t, StorageKeychain)
		kc.Fail(keychaintest.OpSet, cause)
		if _, err := d.SaveOwner(bg, newOwner(t), madeAt); !errors.Is(err, cause) {
			t.Fatalf("%s: %v", name, err)
		}
		calls := kc.Calls()
		if len(calls) != 1 || !strings.HasPrefix(calls[0], "set ") {
			t.Fatalf("%s: calls %v", name, calls)
		}
	}
}

func TestAWrappedFileSealedToMoreThanTheKeyIsRefused(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	account, value := onlyEntry(t, kc)
	device, err := crypto.ParseIdentity([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	defer device.Destroy()
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	owner, err := loadOwnerWith(d)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Destroy()
	bundle, _ := marshalBundle(owner)
	sealed, err := crypto.Seal(bundle, []crypto.Recipient{device.Recipient(), other.Recipient()}, crypto.Limits{MaxPlaintext: bundleSize, MaxRecipients: 2})
	if err != nil {
		t.Fatal(err)
	}
	var id keyID
	copy(id[:], strings.TrimPrefix(account, "owner-keys-"))
	b, _ := hex.DecodeString(strings.TrimPrefix(account, "owner-keys-"))
	copy(id[:], b)
	if err := os.WriteFile(filepath.Join(d.Path(), OwnerWrappedFile), marshalWrapped(id, sealed), 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(d); err == nil || o != nil {
		t.Fatalf("a file that another key opens too was taken: %v", err)
	}
}

func TestAWrappedFileLargerThanAnyCouldBeIsNotReadWhole(t *testing.T) {
	d, _ := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	path := filepath.Join(d.Path(), OwnerWrappedFile)
	big := append(readFile(t, path), make([]byte, maxWrappedFile())...)
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := loadOwnerWith(d); err == nil || o != nil || !strings.Contains(err.Error(), "not the right size") {
		t.Fatalf("%v %v", o, err)
	}
}

// The entry is named by the file, and also by what the folder's own save made, so
// that a file that is damaged a moment after it was written does not keep the
// entry from going when the save is taken back.
func TestTakingASaveBackRemovesItsEntryEvenWhenTheFileCannotBeRead(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, path string){
		"garbage": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("test-not-a-wrapped-file"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"empty": func(t *testing.T, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"gone": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, kc := newWrapped(t, StorageKeychain)
			saveWrappedOwner(t, d)
			damage(t, filepath.Join(d.Path(), OwnerWrappedFile))
			if err := d.RemoveOwner(bg); err != nil {
				t.Fatal(err)
			}
			if len(kc.Entries()) != 0 {
				t.Fatalf("the entry was left: %v", kc.Accounts())
			}
			// It is forgotten once done: a second removal asks the keychain nothing.
			calls := len(kc.Calls())
			if err := d.RemoveOwner(bg); err != nil {
				t.Fatal(err)
			}
			if len(kc.Calls()) != calls {
				t.Fatalf("a second removal used the keychain: %v", kc.Calls()[calls:])
			}
		})
	}
}

func TestAnEntryThatTheFileAndTheMemoryBothNameIsRemovedOnce(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	if err := d.RemoveOwner(bg); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	for _, c := range kc.Calls() {
		if strings.HasPrefix(c, "delete ") {
			deletes++
		}
	}
	if deletes != 1 {
		t.Fatalf("the entry was deleted %d times: %v", deletes, kc.Calls())
	}
}

func TestAFolderThatNeverSavedForgetsNothingAndRemovesNothing(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	if err := d.RemoveOwner(bg); err != nil {
		t.Fatal(err)
	}
	if len(kc.Calls()) != 0 {
		t.Fatalf("the keychain was used: %v", kc.Calls())
	}
}

func TestRemovingWrappedKeysWithNoKeychainSaysWhichEntryIsLeft(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	account, _ := onlyEntry(t, kc)
	bare, err := OpenDir(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	err = bare.RemoveOwner(bg)
	if err == nil || !strings.Contains(err.Error(), account) || !strings.Contains(err.Error(), "no keychain was given") {
		t.Fatalf("%v", err)
	}
	if names := folderEntries(t, d); len(names) != 0 {
		t.Fatalf("the file was left: %v", names)
	}
	if len(kc.Entries()) != 1 {
		t.Fatal("the entry went without a keychain being asked")
	}
}

func TestAnotherHandleOfTheFolderFindsTheEntryByTheFile(t *testing.T) {
	d, kc := newWrapped(t, StorageKeychain)
	saveWrappedOwner(t, d)
	other, err := OpenDir(d.Path(), WithKeychain(kc, StorageKeychain)) // it remembers nothing
	if err != nil {
		t.Fatal(err)
	}
	if err := other.RemoveOwner(bg); err != nil {
		t.Fatal(err)
	}
	if len(kc.Entries()) != 0 {
		t.Fatalf("the entry was left: %v", kc.Accounts())
	}
}
