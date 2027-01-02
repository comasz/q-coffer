package keys

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
)

// newAgentDir returns an agent's folder that wraps new keys with a keychain the
// test holds, in the given way.
func newAgentDir(t *testing.T, storage Storage) (*Dir, *keychaintest.Fake) {
	t.Helper()
	kc := keychaintest.New()
	d, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"), WithKeychain(kc, storage))
	if err != nil {
		t.Fatal(err)
	}
	return d, kc
}

func newAgent(t *testing.T) *Agent {
	t.Helper()
	a, err := NewAgent()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Destroy)
	return a
}

func sameAgent(a, b *Agent) bool {
	return a.Recipient() == b.Recipient() && a.VerifyingKey() == b.VerifyingKey()
}

func TestAnAgentsKeysAreWrappedUnderTheirOwnNames(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	if has, err := d.HasAgent(); err != nil || has {
		t.Fatalf("a new folder holds agent keys: %v %v", has, err)
	}
	a := newAgent(t)
	p, err := d.SaveAgent(bg, a, madeAt)
	if err != nil || p != InKeychain {
		t.Fatalf("SaveAgent: %v %v", p, err)
	}
	if names := folderEntries(t, d); !slices.Equal(names, []string{AgentWrappedFile}) {
		t.Fatalf("the folder holds %v, want only %s", names, AgentWrappedFile)
	}
	account, _ := onlyEntry(t, kc)
	if !strings.HasPrefix(account, "agent-keys-") || !keychain.ValidAccount(account) || len(account) != len("agent-keys-")+32 {
		t.Fatalf("the key that wraps the agent's keys is kept under %q", account)
	}
	if has, err := d.HasAgent(); err != nil || !has {
		t.Fatalf("HasAgent: %v %v", has, err)
	}
	if p, err := d.Protection(); err != nil || p != InKeychain {
		t.Fatalf("Protection: %v %v", p, err)
	}
	got, err := d.LoadAgent(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if !sameAgent(got, a) {
		t.Fatal("the keys that were read are not the keys that were saved")
	}
	// What was read works: it opens what is sealed to the agent and signs for it.
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{a.Recipient()}, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := crypto.Open(sealed, got.Identity, ShareLimits); err != nil || string(plain) != "test-value-not-a-real-secret" {
		t.Fatalf("the loaded identity does not open what is sealed to the original: %v", err)
	}
	sig, err := crypto.Sign(got.Signing, crypto.PurposePairing, []byte("test-message"))
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.Verify(a.VerifyingKey(), crypto.PurposePairing, []byte("test-message"), sig); err != nil {
		t.Fatalf("what the loaded key signs does not check out: %v", err)
	}
}

func TestAnAgentsPlainFilesHaveTheirOwnNamesAndAreAgeAndSeedFiles(t *testing.T) {
	noMode(t)
	d, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"))
	if err != nil {
		t.Fatal(err)
	}
	a := newAgent(t)
	if p, err := d.SaveAgent(bg, a, madeAt); err != nil || p != InFiles {
		t.Fatalf("SaveAgent: %v %v", p, err)
	}
	if names := folderEntries(t, d); !slices.Equal(names, []string{AgentIdentityFile, AgentSigningFile}) {
		t.Fatalf("the folder holds %v", names)
	}
	for _, name := range []string{AgentIdentityFile, AgentSigningFile} {
		info, err := os.Stat(filepath.Join(d.Path(), name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
	// The identity file is an age identity file, as the owner's is: the age tool takes it.
	id, err := crypto.ParseIdentity(readFile(t, filepath.Join(d.Path(), AgentIdentityFile)))
	if err != nil {
		t.Fatalf("the identity file is not an age identity file: %v", err)
	}
	defer id.Destroy()
	if id.Recipient() != a.Recipient() {
		t.Fatal("the identity file holds another identity")
	}
	got, err := d.LoadAgent(bg)
	if err != nil || !sameAgent(got, a) {
		t.Fatalf("LoadAgent: %v", err)
	}
	got.Destroy()
}

func TestTheOwnersCallsAndTheAgentsCallsRefuseTheOtherFolder(t *testing.T) {
	ad, akc := newAgentDir(t, StorageKeychain)
	od, okc := newWrapped(t, StorageKeychain)
	calls := func() int { return len(akc.Calls()) + len(okc.Calls()) }

	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "is for the folder of") {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err := ad.SaveOwner(bg, newOwner(t), madeAt)
	refused("SaveOwner on an agent's folder", err)
	_, err = ad.LoadOwner(bg)
	refused("LoadOwner on an agent's folder", err)
	_, err = ad.HasOwner()
	refused("HasOwner on an agent's folder", err)
	refused("RemoveOwner on an agent's folder", ad.RemoveOwner(bg))
	_, err = ad.Protect(bg)
	refused("Protect on an agent's folder", err)

	_, err = od.SaveAgent(bg, newAgent(t), madeAt)
	refused("SaveAgent on an owner's folder", err)
	_, err = od.LoadAgent(bg)
	refused("LoadAgent on an owner's folder", err)
	_, err = od.HasAgent()
	refused("HasAgent on an owner's folder", err)
	refused("RemoveAgent on an owner's folder", od.RemoveAgent(bg))

	if calls() != 0 {
		t.Fatal("the keychain was used by a call that was refused")
	}
	if len(folderEntries(t, ad)) != 0 || len(folderEntries(t, od)) != 0 {
		t.Fatal("a call that was refused wrote into a folder")
	}
}

func TestAnOwnerAndAnAgentCanShareAFolderAndNeverMeet(t *testing.T) {
	kc := keychaintest.New()
	dir := filepath.Join(t.TempDir(), "both")
	od, err := OpenDir(dir, WithKeychain(kc, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	ad, err := OpenAgentDir(dir, WithKeychain(kc, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	o, a := newOwner(t), newAgent(t)
	if _, err := od.SaveOwner(bg, o, madeAt); err != nil {
		t.Fatal(err)
	}
	// The owner's files are not the agent's keys, and do not stop the agent's being made.
	if has, err := ad.HasAgent(); err != nil || has {
		t.Fatalf("an agent's folder that holds an owner's keys holds an agent's: %v %v", has, err)
	}
	if _, err := ad.SaveAgent(bg, a, madeAt); err != nil {
		t.Fatal(err)
	}
	gotO, err := od.LoadOwner(bg)
	if err != nil || !sameKeys(gotO, o) {
		t.Fatalf("the owner's keys: %v", err)
	}
	gotA, err := ad.LoadAgent(bg)
	if err != nil || !sameAgent(gotA, a) {
		t.Fatalf("the agent's keys: %v", err)
	}
	gotO.Destroy()
	gotA.Destroy()
	if o.Recipient() == a.Recipient() || o.VerifyingKey() == a.VerifyingKey() {
		t.Fatal("two makings gave the same keys")
	}
	accounts := kc.Accounts()
	if len(accounts) != 2 || !strings.HasPrefix(accounts[0], "agent-keys-") || !strings.HasPrefix(accounts[1], "owner-keys-") {
		t.Fatalf("the keychain holds %v", accounts)
	}

	// Taking the agent's keys back takes only the agent's file and entry.
	if err := ad.RemoveAgent(bg); err != nil {
		t.Fatal(err)
	}
	if names := folderEntries(t, od); !slices.Equal(names, []string{OwnerWrappedFile}) {
		t.Fatalf("the folder holds %v", names)
	}
	if a := kc.Accounts(); len(a) != 1 || !strings.HasPrefix(a[0], "owner-keys-") {
		t.Fatalf("the keychain holds %v", a)
	}
}

// The property the separation is for: the owner's wrapped file, copied into an agent's
// folder under the agent's name, does not give the agent's helper the owner's keys,
// because the entry that opens it is looked up under the agent's name and there is none.
func TestTheOwnersWrappedFileInAnAgentsFolderOpensNothing(t *testing.T) {
	kc := keychaintest.New()
	od, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(kc, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	saveWrappedOwner(t, od)
	ad, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"), WithKeychain(kc, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(od.Path(), OwnerWrappedFile), filepath.Join(ad.Path(), AgentWrappedFile))
	before := len(kc.Calls())
	got, err := ad.LoadAgent(bg)
	if !errors.Is(err, ErrAgentDeviceKeyMissing) || got != nil {
		t.Fatalf("the owner's keys were read as an agent's: %v %v", got, err)
	}
	for _, c := range kc.Calls()[before:] {
		if strings.Contains(c, "owner-keys-") {
			t.Fatalf("the agent's folder asked for the owner's entry: %v", kc.Calls()[before:])
		}
	}
	// The other way round: an agent's file as the owner's.
	ad2, kc2 := newAgentDir(t, StorageKeychain)
	if _, err := ad2.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	od2, err := OpenDir(filepath.Join(t.TempDir(), "owner"), WithKeychain(kc2, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(ad2.Path(), AgentWrappedFile), filepath.Join(od2.Path(), OwnerWrappedFile))
	if o, err := od2.LoadOwner(bg); !errors.Is(err, ErrDeviceKeyMissing) || o != nil {
		t.Fatalf("an agent's keys were read as the owner's: %v %v", o, err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	if err := os.WriteFile(to, readFile(t, from), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnAgentsFolderSaysAgentAndNeverOwner(t *testing.T) {
	// The exported errors of the agent's folder are not the owner's, so that a caller
	// that tests for one does not take the other for it, and none says "owner's keys".
	for _, e := range []error{ErrAgentKeysExist, ErrAgentNoKeychain, ErrAgentDeviceKeyMissing, ErrAgentBothKinds} {
		if strings.Contains(e.Error(), "owner's keys") || strings.Contains(e.Error(), "owner keys") {
			t.Errorf("%q talks of the owner's keys", e)
		}
		for _, o := range []error{ErrKeysExist, ErrNoKeychain, ErrDeviceKeyMissing, ErrBothKinds} {
			if errors.Is(e, o) {
				t.Errorf("%q is taken for %q", e, o)
			}
		}
	}

	// Nor does anything that fails while the agent's keys are made or opened.
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s did not fail", what)
		}
		if strings.Contains(err.Error(), "owner's keys") || strings.Contains(err.Error(), "owner identity") || strings.Contains(err.Error(), "owner signing") {
			t.Errorf("%s: %q talks of the owner", what, err)
		}
	}
	d, kc := newAgentDir(t, StorageKeychain)
	kc.Fail(keychaintest.OpSet, errors.New("the keychain said no"))
	_, err := d.SaveAgent(bg, newAgent(t), madeAt)
	check("a keychain that refuses to keep the key", err)
	kc.Fail(keychaintest.OpSet, nil)
	if _, err := d.Plan(bg); err != nil {
		t.Fatal(err)
	}
	kc.Fail(keychaintest.OpSet, keychain.ErrUnavailable)
	_, err = d.Plan(bg)
	check("a plan with a keychain that cannot be used", err)
	kc.Fail(keychaintest.OpSet, nil)

	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	account, _ := onlyEntry(t, kc)
	kc.Fail(keychaintest.OpGet, errors.New("the keychain is locked"))
	_, err = d.LoadAgent(bg)
	check("opening with a keychain that is locked", err)
	kc.Fail(keychaintest.OpGet, nil)
	kc.Put(account, "test-not-a-key")
	_, err = d.LoadAgent(bg)
	check("an entry that is not a key", err)
	other, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	text, err := other.Export()
	if err != nil {
		t.Fatal(err)
	}
	kc.Put(account, string(text))
	_, err = d.LoadAgent(bg)
	check("an entry that holds another key", err)

	// Plain files that are damaged.
	p, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Path(), AgentIdentityFile), []byte("test-not-an-identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = p.LoadAgent(bg)
	check("an identity file that is not one", err)
	if !strings.Contains(err.Error(), AgentIdentityFile) || !strings.Contains(err.Error(), "an agent identity") {
		t.Errorf("the message does not name the file and say whose: %q", err)
	}
	if err := os.WriteFile(filepath.Join(p.Path(), AgentSigningFile), []byte("test-not-a-seed-test-not-a-seed-12"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreIdentity(t, p)
	_, err = p.LoadAgent(bg)
	check("a signing file that is not one", err)
	if !strings.Contains(err.Error(), AgentSigningFile) || !strings.Contains(err.Error(), "an agent signing key") {
		t.Errorf("the message does not name the file and say whose: %q", err)
	}
}

// restoreIdentity writes a good identity file again, so that the next file is the
// one that is looked at.
func restoreIdentity(t *testing.T, d *Dir) {
	t.Helper()
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Destroy()
	b, err := id.ExportFile(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.Path(), AgentIdentityFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnAgentsKeysAreNeverKeptOverKeysThatAreThere(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	first := newAgent(t)
	if _, err := d.SaveAgent(bg, first, madeAt); err != nil {
		t.Fatal(err)
	}
	account, value := onlyEntry(t, kc)
	file := readFile(t, filepath.Join(d.Path(), AgentWrappedFile))
	calls := len(kc.Calls())
	if p, err := d.SaveAgent(bg, newAgent(t), madeAt); !errors.Is(err, ErrAgentKeysExist) || errors.Is(err, ErrKeysExist) || p != NotKept {
		t.Fatalf("a second save: %v %v", p, err)
	}
	if len(kc.Calls()) != calls {
		t.Fatal("the keychain was used by a save that was refused")
	}
	if a, v := onlyEntry(t, kc); a != account || v != value {
		t.Fatal("the entry changed")
	}
	if string(readFile(t, filepath.Join(d.Path(), AgentWrappedFile))) != string(file) {
		t.Fatal("the file changed")
	}
	got, err := d.LoadAgent(bg)
	if err != nil || !sameAgent(got, first) {
		t.Fatalf("the first keys are not there any more: %v", err)
	}
	got.Destroy()

	// Plain files are never written over either, and one of them alone counts.
	pd, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pd.Path(), AgentSigningFile), []byte("test-left-over"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pd.SaveAgent(bg, newAgent(t), madeAt); !errors.Is(err, ErrAgentKeysExist) {
		t.Fatalf("save beside a file that is there: %v", err)
	}
	if string(readFile(t, filepath.Join(pd.Path(), AgentSigningFile))) != "test-left-over" {
		t.Fatal("a file that was there was written over")
	}
	if names := folderEntries(t, pd); !slices.Equal(names, []string{AgentSigningFile}) {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestAnAgentsKeysThatAreKeptTwiceAreNotGuessedAt(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.Path(), AgentSigningFile), make([]byte, crypto.SigningKeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := len(kc.Calls())
	if a, err := d.LoadAgent(bg); !errors.Is(err, ErrAgentBothKinds) || a != nil {
		t.Fatalf("%v %v", a, err)
	}
	if p, err := d.Protection(); !errors.Is(err, ErrAgentBothKinds) || p != NotKept {
		t.Fatalf("%v %v", p, err)
	}
	if len(kc.Calls()) != calls {
		t.Fatal("the keychain was used to open keys that are kept twice")
	}
}

func TestAnAgentsWrappedKeysNeedAKeychainAndTheStorageSettingDecidesNewOnes(t *testing.T) {
	d, _ := newAgentDir(t, StorageAuto)
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	// Opened by a folder that has no keychain: it says so and opens nothing.
	plain, err := OpenAgentDir(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	if a, err := plain.LoadAgent(bg); !errors.Is(err, ErrAgentNoKeychain) || a != nil {
		t.Fatalf("%v %v", a, err)
	}
	// A folder that was told to wrap, with no keychain to do it with, is not opened.
	if _, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"), WithKeychain(nil, StorageKeychain)); err == nil || !strings.Contains(err.Error(), "the agent's keys") {
		t.Fatalf("a folder that was to wrap with no keychain: %v", err)
	}

	// auto falls back to plain files only for a computer with no keychain at all.
	un, kc := newAgentDir(t, StorageAuto)
	kc.Unavailable()
	if p, err := un.SaveAgent(bg, newAgent(t), madeAt); err != nil || p != InFiles {
		t.Fatalf("no keychain at all: %v %v", p, err)
	}
	locked, kc2 := newAgentDir(t, StorageAuto)
	kc2.Fail(keychaintest.OpSet, keychain.ErrTimeout)
	if p, err := locked.SaveAgent(bg, newAgent(t), madeAt); err == nil || p != NotKept {
		t.Fatalf("a keychain that did not answer was a reason to keep the keys in files: %v %v", p, err)
	}
	if names := folderEntries(t, locked); len(names) != 0 {
		t.Fatalf("a save that failed left %v", names)
	}
}

func TestAnAgentsSaveThatFailsHalfWayLeavesNothingBehind(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	linkNew = func(string, string) error { return errors.New("no room left") }
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err == nil {
		t.Fatal("a save that could not write the file did not fail")
	}
	if len(kc.Entries()) != 0 {
		t.Fatalf("the entry of a save that failed was left in the keychain: %v", kc.Accounts())
	}
	if names := folderEntries(t, d); len(names) != 0 {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestAnAgentsPlainKeysThatFailOnAFileLeaveNothingOfTheSave(t *testing.T) {
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	for _, at := range []int{1, 2} {
		for name, failure := range map[string]error{
			"the disk is full":                        errors.New("no room left"),
			"another save made the file a moment ago": fs.ErrExist,
		} {
			t.Run(fmt.Sprintf("file %d, %s", at, name), func(t *testing.T) {
				d, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"))
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				linkNew = func(from, to string) error {
					n++
					if n == at {
						return failure
					}
					return os.Link(from, to)
				}
				_, err = d.SaveAgent(bg, newAgent(t), madeAt)
				if err == nil {
					t.Fatal("a save that could not write a file did not fail")
				}
				if errors.Is(failure, fs.ErrExist) && (!errors.Is(err, ErrAgentKeysExist) || errors.Is(err, ErrKeysExist)) {
					t.Fatalf("a file that was there is said in the agent's words: %v", err)
				}
				if names := folderEntries(t, d); len(names) != 0 {
					t.Fatalf("the folder holds %v", names)
				}
			})
		}
	}
}

func TestAnAgentsWrappedSaveThatMeetsAFileLeavesNoEntry(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	linkNew = func(string, string) error { return fs.ErrExist }
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); !errors.Is(err, ErrAgentKeysExist) || errors.Is(err, ErrKeysExist) {
		t.Fatalf("%v", err)
	}
	if len(kc.Entries()) != 0 || len(folderEntries(t, d)) != 0 {
		t.Fatalf("a save that failed left %v and %v", kc.Accounts(), folderEntries(t, d))
	}
}

func TestTakingAnAgentsKeysBackFindsTheirEntryFromAnotherHandleAndTheirPlainFiles(t *testing.T) {
	// A second handle of the folder did not make the keys, so only the file can tell
	// it which entry to remove.
	d, kc := newAgentDir(t, StorageKeychain)
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	other, err := OpenAgentDir(d.Path(), WithKeychain(kc, StorageKeychain))
	if err != nil {
		t.Fatal(err)
	}
	if err := other.RemoveAgent(bg); err != nil {
		t.Fatal(err)
	}
	if len(kc.Entries()) != 0 || len(folderEntries(t, d)) != 0 {
		t.Fatalf("what was left: %v and %v", kc.Accounts(), folderEntries(t, d))
	}

	// Plain files go with it, and so do no other files of the folder.
	p, err := OpenAgentDir(filepath.Join(t.TempDir(), "agent"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Path(), "notes.txt"), []byte("test-not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveAgent(bg); err != nil {
		t.Fatal(err)
	}
	if names := folderEntries(t, p); !slices.Equal(names, []string{"notes.txt"}) {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestAgentsKeysAreTakenBackWithTheirEntry(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	if _, err := d.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	kc.Put("agent-keys-"+strings.Repeat("0", 32), "test-another-agents-entry")
	if err := d.RemoveAgent(bg); err != nil {
		t.Fatal(err)
	}
	if names := folderEntries(t, d); len(names) != 0 {
		t.Fatalf("the folder holds %v", names)
	}
	if a := kc.Accounts(); len(a) != 1 || a[0] != "agent-keys-"+strings.Repeat("0", 32) {
		t.Fatalf("the keychain holds %v", a)
	}
	if err := d.RemoveAgent(bg); err != nil {
		t.Fatalf("a second removal: %v", err)
	}

	// An entry that cannot be removed is named, with the agent's words.
	d2, kc2 := newAgentDir(t, StorageKeychain)
	if _, err := d2.SaveAgent(bg, newAgent(t), madeAt); err != nil {
		t.Fatal(err)
	}
	kc2.Fail(keychaintest.OpDelete, errors.New("the keychain said no"))
	err := d2.RemoveAgent(bg)
	if err == nil || !strings.Contains(err.Error(), "the agent's keys") || strings.Contains(err.Error(), "owner") {
		t.Fatalf("%v", err)
	}
}

func TestAnAgentNeedsSomethingToSave(t *testing.T) {
	d, kc := newAgentDir(t, StorageKeychain)
	for _, a := range []*Agent{nil, {}, {Identity: newAgent(t).Identity}, {Signing: newAgent(t).Signing}} {
		if p, err := d.SaveAgent(bg, a, madeAt); err == nil || p != NotKept || strings.Contains(err.Error(), "owner") {
			t.Fatalf("%v %v", p, err)
		}
	}
	if len(kc.Calls()) != 0 || len(folderEntries(t, d)) != 0 {
		t.Fatal("a save with nothing to save touched something")
	}
}
