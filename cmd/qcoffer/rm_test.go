package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/secrets"
	"github.com/comasz/q-coffer/internal/seen"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// rm runs "qcoffer rm NAME".
func (f initFiles) rm(t *testing.T, name string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	args := append([]string{"rm", name}, f.vaultArgs()...)
	return runWithInput(t, strings.NewReader(""), append(args, extra...)...)
}

// addDuplicate puts a second secret under a name that is used already, as another
// device of the owner would have done at the same moment: add refuses a used
// name, and the vault does not.
func (f initFiles) addDuplicate(t *testing.T, name, value string) store.ID {
	t.Helper()
	ctx := context.Background()
	cfg, err := settings.Load(f.config)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := openExistingKeysDir(f.keys, cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := dir.LoadOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Destroy()
	st := openVault(t, f)
	rec, err := st.TrustedRecipient(ctx, owner.VerifyingKey(), crypto.RoleRecovery)
	if err != nil {
		t.Fatal(err)
	}
	to := []crypto.Recipient{owner.Recipient(), rec.Recipient}
	lim := itemLimits(cfg)
	sealedValue, err := crypto.Seal([]byte(value), to, lim.Value)
	if err != nil {
		t.Fatal(err)
	}
	sealedMeta, err := crypto.Seal([]byte(`{"v":1,"name":"`+name+`"}`), to, lim.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	sig, err := crypto.SignItemRecord(owner.Signing, crypto.ItemRecord{
		ItemID: [crypto.ItemIDSize]byte(id), Number: 1, CreatedAt: at.Unix(), Value: sealedValue, Metadata: sealedMeta,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(ctx, owner.VerifyingKey(), store.Version{ItemID: id, Number: 1, Value: sealedValue, Metadata: sealedMeta, CreatedAt: at, Signature: sig}, lim); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRmRemovesASecretFromTheListAndKeepsItsVersions(t *testing.T) {
	f := readyVault(t, "")
	if code, _, errOut := f.add(t, cliName, cliValue, "--note", cliNote); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := f.add(t, "OTHER_NAME", "test-value-other"); code != 0 {
		t.Fatal(errOut)
	}
	id := f.open(t, cliName).ID

	code, out, errOut := f.rm(t, cliName)
	if code != 0 || errOut != "" {
		t.Fatalf("rm: exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"Removed " + cliName, "Item:       " + id.String(), "version 2", "still in the vault", "does not erase", "replace it where it is used"} {
		if !strings.Contains(out, want) {
			t.Errorf("rm does not say %q:\n%s", want, out)
		}
	}
	// What it says holds no value and no note.
	for _, text := range []string{"test-value", "test-note"} {
		if strings.Contains(out+errOut, text) {
			t.Errorf("the output holds %q", text)
		}
	}
	// The list no longer shows it, and is not troubled by it.
	code, out, errOut = f.ls(t)
	if code != 0 || strings.Contains(out, cliName) || !strings.Contains(out, "OTHER_NAME") || errOut != "" {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	// Nothing was erased: the item and all of its versions are in the vault.
	if f.itemCount(t) != 2 {
		t.Errorf("%d items", f.itemCount(t))
	}
	requireNoPlaintext(t, f, "after rm")
	// The removal is written down as seen.
	if got := f.seenFiles(t); len(got) != 2 || !containsPrefix(got, strings.ToLower(id.String())+"-2") {
		t.Errorf("seen: %v", got)
	}
	// The name can be used again, for a new secret.
	if code, _, errOut := f.add(t, cliName, "test-value-new"); code != 0 {
		t.Fatalf("add after rm: %s", errOut)
	}
	code, out, _ = f.ls(t)
	if code != 0 || strings.Count(out, cliName) != 1 {
		t.Errorf("ls after add: exit %d:\n%s", code, out)
	}
	if got := f.open(t, cliName); got.ID == id || string(got.Value) != "test-value-new" {
		t.Errorf("the name is not the new secret's: %v", got.ID)
	}
}

func containsPrefix(names []string, prefix string) bool {
	for _, n := range names {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func TestRmRefusesWhatItMust(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, "Token", "test-value-one")
	f.addDuplicate(t, "Twice", "test-value-two")
	f.addDuplicate(t, "Twice", "test-value-three")

	for name, c := range map[string]struct {
		name string
		want string
	}{
		"another case":      {"token", "no secret with this name"},
		"a prefix":          {"Tok", "no secret with this name"},
		"a name not in use": {"Nothing", "no secret with this name"},
		"two with one name": {"Twice", "more than one secret has this name"},
	} {
		code, out, errOut := f.rm(t, c.name)
		if code != 1 || out != "" || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	// For the two, it says which they are, and why nothing was done.
	_, _, errOut := f.rm(t, "Twice")
	if !strings.Contains(errOut, "none of them was touched") || strings.Count(errOut, "items ") != 1 {
		t.Errorf("the advice for two with one name:\n%s", errOut)
	}
	// None of them was touched.
	code, out, _ := f.ls(t)
	if code != 0 || strings.Count(out, "Twice") != 2 || !strings.Contains(out, "Token") {
		t.Errorf("ls: exit %d:\n%s", code, out)
	}
}

func TestRmChecksTheNameBeforeAnyKeyIsAsked(t *testing.T) {
	f := readyVault(t, "")
	elsewhere := filepath.Join(t.TempDir(), "no-keys")
	for _, name := range []string{"bad\nname", strings.Repeat("x", 129), "trailing "} {
		code, out, errOut := runWithInput(t, strings.NewReader(""), "rm", name, "--vault", f.vault, "--keys-dir", elsewhere, "--config", f.config)
		if code != 1 || out != "" || !strings.Contains(errOut, "a name must be 1 to 128 bytes") || strings.Contains(errOut, "there is no folder") {
			t.Errorf("%q: exit %d: %q %q", name, code, out, errOut)
		}
	}
	if exists(elsewhere) {
		t.Error("a keys folder was made")
	}
}

func TestRmNeedsAVaultAndTheOwnersKeys(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)

	missing := filepath.Join(t.TempDir(), "no-vault.db")
	code, out, errOut := runWithInput(t, strings.NewReader(""), "rm", cliName, "--vault", missing, "--keys-dir", f.keys, "--config", f.config)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") || exists(missing) {
		t.Errorf("no vault: exit %d: %q %q", code, out, errOut)
	}
	elsewhere := filepath.Join(t.TempDir(), "no-keys")
	code, out, errOut = runWithInput(t, strings.NewReader(""), "rm", cliName, "--vault", f.vault, "--keys-dir", elsewhere, "--config", f.config)
	if code != 1 || !strings.Contains(errOut, "there is no folder") || exists(elsewhere) {
		t.Errorf("no keys: exit %d: %q %q", code, out, errOut)
	}
	// The keys of another vault.
	other := readyVault(t, "")
	code, out, errOut = runWithInput(t, strings.NewReader(""), "rm", cliName, "--vault", f.vault, "--keys-dir", other.keys, "--config", f.config)
	if code != 1 || !strings.Contains(errOut, "not the vault these keys belong to") || !strings.Contains(errOut, "keys check --vault") {
		t.Errorf("keys of another vault: exit %d: %q %q", code, out, errOut)
	}
	// Nothing was removed by any of them.
	if code, out, _ := f.ls(t); code != 0 || !strings.Contains(out, cliName) {
		t.Errorf("the secret is gone: %q", out)
	}
}

func TestRmRefusesAVaultWhoseRecoveryKeyWasReplaced(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	thief, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer thief.Destroy()
	onVault(t, f.vault, `UPDATE public_keys SET recipient = ? WHERE kind = ?`, []byte(thief.Recipient().String()), int(store.KeyRecovery))
	code, out, errOut := f.rm(t, cliName)
	if code != 1 || out != "" || !strings.Contains(errOut, "recovery key in this vault is not one that you signed") || !strings.Contains(errOut, "keys check --vault") {
		t.Errorf("rm: exit %d: %q %q", code, out, errOut)
	}
	st := openVault(t, f)
	items, err := st.Items(context.Background())
	if err != nil || len(items) != 1 || items[0].Latest != 1 {
		t.Errorf("the vault was written to: %v, %v", items, err)
	}
}

// What the memory is for, from the command line: a vault that hides the removal
// shows the secret as it was, and ls does not list it as fine.
func TestAVaultThatHidesTheRemovalIsNoticedByLs(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	id := f.open(t, cliName).ID
	if code, _, errOut := f.rm(t, cliName); code != 0 {
		t.Fatal(errOut)
	}
	for _, q := range []string{`DELETE FROM item_records WHERE item_id = ? AND version = 2`, `DELETE FROM item_versions WHERE item_id = ? AND version = 2`} {
		onVault(t, f.vault, q, id[:])
	}

	code, out, errOut := f.ls(t)
	if code != 1 {
		t.Errorf("exit %d for a vault that hides a removal", code)
	}
	for _, want := range []string{"item " + id.String(), "older version", "qcoffer seen forget --vault " + f.vault, "Do not use these secrets"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
	if strings.Contains(out, cliName) || !strings.Contains(out, "OTHER_NAME") {
		t.Errorf("stdout:\n%s", out)
	}
	// The secret that was meant may be the one that is not shown right: that is
	// said, and not that there is no such secret. Nothing is written.
	if code, out, errOut := f.rm(t, cliName); code != 1 || out != "" || !strings.Contains(errOut, "do not match what this computer has seen") ||
		!strings.Contains(errOut, "so nothing was changed") || strings.Contains(errOut, "nothing was added") ||
		strings.Contains(errOut, "no secret with this name") || !strings.Contains(errOut, `qcoffer ls --vault `+f.vault) {
		t.Errorf("rm of the one that is not shown right: exit %d: %q %q", code, out, errOut)
	}
	// A vault in that state takes no new secret, but a secret that reads can still
	// be removed: whatever else the vault shows must not stand in the way of
	// removing one that may have leaked.
	if code, _, _ := f.add(t, "NEW_NAME", "test-value-new"); code != 1 {
		t.Errorf("add: exit %d", code)
	}
	if code, out, errOut := f.rm(t, "OTHER_NAME"); code != 0 || !strings.Contains(out, "Removed OTHER_NAME") {
		t.Errorf("rm of another: exit %d: %q %q", code, out, errOut)
	}
}

func TestARemovalThatCannotBeWrittenDownIsReportedAsRemovedAndAsAnError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "FIRST_NAME", "test-value-first")
	if code, _, errOut := f.ls(t); code != 0 {
		t.Fatalf("setup: %s", errOut)
	}
	if err := os.Chmod(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed

	code, out, errOut := f.rm(t, "FIRST_NAME")
	if code != 1 || !strings.Contains(out, "Removed FIRST_NAME") || !strings.Contains(errOut, "was removed in the vault, but") ||
		!strings.Contains(errOut, "could not write down what the vault shows") || !strings.Contains(errOut, `"seen" folder`) {
		t.Errorf("rm: exit %d: %q %q", code, out, errOut)
	}
	// The advice does not tell the owner to run the removal again, which would find
	// no such secret: it says what writes the removal down.
	if !strings.Contains(errOut, `qcoffer ls --vault `+f.vault) || strings.Contains(errOut, "run the command again") {
		t.Errorf("the advice: %q", errOut)
	}
	// It is in the vault all the same, so the next look, which cannot write down
	// the newer version either, says so instead of listing the secret.
	code, out, errOut = f.ls(t)
	if code != 1 || strings.Contains(out, "FIRST_NAME") || !strings.Contains(errOut, "could not write down what the vault shows") {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
}

// A removal that fails before anything was removed does not say it removed.
func TestARemovalThatFailsBeforeTheSecretIsTouchedDoesNotSayItRemoved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "FIRST_NAME", "test-value-first")
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	// An empty memory that cannot be written: the list that a removal starts with
	// has a secret to write down, and cannot.
	if err := os.Mkdir(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed
	code, out, errOut := f.rm(t, "FIRST_NAME")
	if code != 1 || strings.Contains(out, "Removed") || !strings.Contains(errOut, "could not write down what the vault shows") || strings.Contains(errOut, "was removed in the vault") {
		t.Errorf("rm: exit %d: %q %q", code, out, errOut)
	}
	items, err := openVault(t, f).Items(context.Background())
	if err != nil || len(items) != 1 || items[0].Latest != 1 {
		t.Errorf("the vault was written to: %v, %v", items, err)
	}
}

// What the vault kept is said to be kept whatever the error after it was. The
// second kind of error needs a second command on this computer to write to the
// memory at the same moment, which a test of the command cannot arrange, so the
// decision is tried on its own.
func TestARemovalThatTheVaultKeptIsReportedAsKeptWhateverTheError(t *testing.T) {
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	kept := secrets.Removal{ID: id, Name: "X", Version: 2}
	for name, c := range map[string]struct {
		removal secrets.Removal
		err     error
		want    bool
	}{
		"removed and written down":        {kept, nil, false},
		"removed, not written down":       {kept, secrets.ErrNotRemembered, true},
		"removed, another version seen":   {kept, seen.ErrForked, true},
		"removed, an older one seen":      {kept, seen.ErrRolledBack, true},
		"not removed, nothing went wrong": {secrets.Removal{}, nil, false},
		"not removed, the vault refused":  {secrets.Removal{}, secrets.ErrVaultUnreadable, false},
		"not removed, not written down":   {secrets.Removal{}, secrets.ErrNotRemembered, false},
	} {
		if got := removalKept(c.removal, c.err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestRmOnAComputerThatHasSeenNothingSaysSo(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := f.rm(t, cliName)
	if code != 0 || !strings.Contains(out, "had not seen this vault's secrets before") {
		t.Errorf("rm: exit %d: %q %q", code, out, errOut)
	}
}

func TestHelpAndMistakesOfRm(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"rm", "--help"}, 0},
		{[]string{"rm"}, 2},
		{[]string{"rm", "--vault", "x"}, 2},
		{[]string{"rm", "NAME"}, 2},
		{[]string{"rm", "A", "B", "--vault", "x"}, 2},
		{[]string{"rm", "A", "--nonsense"}, 2},
		{[]string{"rm", "A", "--value", "x", "--vault", "y"}, 2},
	} {
		code, out, errOut := runWithInput(t, strings.NewReader(""), c.args...)
		if code != c.code || out != "" {
			t.Errorf("%v: exit %d: %q %q", c.args, code, out, errOut)
		}
	}
	if code, _, errOut := runWithInput(t, strings.NewReader(""), "rm", "--help"); code != 0 || !strings.Contains(errOut, "does not erase anything") {
		t.Errorf("the usage of rm: %q", errOut)
	}
	code, out, _ := runWithInput(t, strings.NewReader(""), "help")
	if code != 0 || !strings.Contains(out, "rm ") || !strings.Contains(out, "older versions stay in the vault") {
		t.Errorf("the help does not list rm:\n%s", out)
	}
	// Flags come before or after the name, and after -- every word is a word.
	f := readyVault(t, "")
	addArgs := append(append([]string{"add"}, f.vaultArgs()...), "--", "-dash-name")
	if code, out, errOut := runWithInput(t, strings.NewReader("test-value-dash"), addArgs...); code != 0 {
		t.Fatalf("add -- NAME: exit %d: %q %q", code, out, errOut)
	}
	args := append([]string{"rm"}, f.vaultArgs()...)
	if code, out, errOut := runWithInput(t, strings.NewReader(""), append(args, "--", "-dash-name")...); code != 0 || !strings.Contains(out, "Removed -dash-name") {
		t.Errorf("rm -- NAME: exit %d: %q %q", code, out, errOut)
	}
	// Without the --, a name that starts with a dash is a flag that is not there.
	if code, _, _ := runWithInput(t, strings.NewReader(""), append(args, "-dash-name")...); code != 2 {
		t.Errorf("rm -dash-name: exit %d", code)
	}
}

func TestRmKeepsNoKeyOpenAndPrintsNoValue(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue, "--note", cliNote)
	code, out, errOut := f.rm(t, cliName)
	if code != 0 {
		t.Fatal(errOut)
	}
	for _, text := range []string{cliValue, cliNote, "test-value", "test-note"} {
		if strings.Contains(out+errOut, text) {
			t.Errorf("rm printed %q", text)
		}
	}
	requireNoPlaintext(t, f, "after rm")
}
