package keys

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

var madeAt = time.Date(2026, 12, 25, 9, 30, 0, 0, time.UTC)

// newDir returns a key folder inside a temporary folder, not yet made.
func newDir(t *testing.T) *Dir {
	t.Helper()
	d, err := OpenDir(filepath.Join(t.TempDir(), "owner"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// saveOwner, loadOwner and removeOwner are the calls of a folder with the context
// every test has, so that tests that do not care about the context read as before.
func saveOwner(d *Dir, o *Owner, created time.Time) error {
	_, err := d.SaveOwner(context.Background(), o, created)
	return err
}

func loadOwner(d *Dir) (*Owner, error) { return d.LoadOwner(context.Background()) }

func removeOwner(d *Dir) error { return d.RemoveOwner(context.Background()) }

func newOwner(t *testing.T) *Owner {
	t.Helper()
	o, err := NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Destroy)
	return o
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test's own temporary folder
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func noMode(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("this system has no file modes to check")
	}
}

func TestTheOwnersKeysRoundTripThroughTheirFolder(t *testing.T) {
	d := newDir(t)
	o := newOwner(t)
	if has, err := d.HasOwner(); err != nil || has {
		t.Fatalf("a new folder has owner keys: %v %v", has, err)
	}
	if err := saveOwner(d, o, madeAt); err != nil {
		t.Fatal(err)
	}
	if has, err := d.HasOwner(); err != nil || !has {
		t.Fatalf("a folder with owner keys says it has none: %v %v", has, err)
	}
	got, err := loadOwner(d)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if !sameKeys(got, o) {
		t.Fatal("the keys that were read are not the keys that were saved")
	}
	// The loaded keys work: what is sealed to the saved recipient opens, and what
	// the loaded key signs checks out against the original's public half.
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
}

func TestTheFilesAreSizedAndMadePrivate(t *testing.T) {
	noMode(t)
	d := newDir(t)
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(d.Path())
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v: %v", info.Mode().Perm(), err)
	}
	for name, size := range map[string]int64{OwnerSigningFile: crypto.SigningKeySize} {
		fi, err := os.Stat(filepath.Join(d.Path(), name))
		if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != size {
			t.Errorf("%s: mode %v, size %d: %v", name, fi.Mode().Perm(), fi.Size(), err)
		}
	}
	fi, err := os.Stat(filepath.Join(d.Path(), OwnerIdentityFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v: %v", OwnerIdentityFile, fi.Mode().Perm(), err)
	}
	entries, _ := os.ReadDir(d.Path())
	if len(entries) != 2 {
		t.Errorf("the folder holds %d entries, want the two key files and nothing left over", len(entries))
	}
}

func TestTheIdentityFileIsAnAgeIdentityFile(t *testing.T) {
	d := newDir(t)
	o := newOwner(t)
	if err := saveOwner(d, o, madeAt); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(readFile(t, filepath.Join(d.Path(), OwnerIdentityFile)))), "\n")
	if len(lines) != 3 || lines[0] != "# created: 2026-12-25T09:30:00Z" ||
		lines[1] != "# public key: "+o.Recipient().String() || !strings.HasPrefix(lines[2], "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("the identity file is not the layout age-keygen writes:\n%d lines", len(lines))
	}
}

func TestInteropAgeToolOpensWhatIsSealedToTheOwner(t *testing.T) {
	agePath, err := exec.LookPath("age")
	if err != nil {
		if os.Getenv("QCOFFER_TEST_REQUIRE_AGE") != "" {
			t.Fatal("the age tool is not installed, but QCOFFER_TEST_REQUIRE_AGE is set")
		}
		t.Skip("the age tool is not installed")
	}
	d := newDir(t)
	o := newOwner(t)
	if err := saveOwner(d, o, madeAt); err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{o.Recipient()}, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	file, err := crypto.AgeFile(sealed)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "secret.age"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), agePath, "-d", "-i", filepath.Join(d.Path(), OwnerIdentityFile), filepath.Join(work, "secret.age")) //nolint:gosec // the age tool on PATH, fixed arguments
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "unknown") || strings.Contains(string(out), "not defined") {
			if os.Getenv("QCOFFER_TEST_REQUIRE_AGE") != "" {
				t.Fatalf("this age tool is too old for post-quantum keys: %s", out)
			}
			t.Skip("this age tool is too old for post-quantum keys")
		}
		t.Fatalf("the age tool could not open it with the owner's file: %v\n%s", err, out)
	}
	if string(out) != "test-value-not-a-real-secret" {
		t.Fatalf("the age tool printed %q", out)
	}
}

func TestSavingNeverReplacesKeys(t *testing.T) {
	d := newDir(t)
	first := newOwner(t)
	if err := saveOwner(d, first, madeAt); err != nil {
		t.Fatal(err)
	}
	idBefore := readFile(t, filepath.Join(d.Path(), OwnerIdentityFile))
	sigBefore := readFile(t, filepath.Join(d.Path(), OwnerSigningFile))
	if err := saveOwner(d, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("saving over keys gave %v", err)
	}
	if !bytes.Equal(idBefore, readFile(t, filepath.Join(d.Path(), OwnerIdentityFile))) ||
		!bytes.Equal(sigBefore, readFile(t, filepath.Join(d.Path(), OwnerSigningFile))) {
		t.Fatal("a refused save changed a key file")
	}
	got, err := loadOwner(d)
	if err != nil || !sameKeys(got, first) {
		t.Fatalf("the first owner's keys are not what is loaded: %v", err)
	}
	got.Destroy()
}

func TestHalfAPairBlocksASaveAndGetsNothingAdded(t *testing.T) {
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		d := newDir(t)
		if err := os.WriteFile(filepath.Join(d.Path(), name), []byte("not-a-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if has, err := d.HasOwner(); err != nil || !has {
			t.Errorf("%s alone: HasOwner is %v %v", name, has, err)
		}
		if err := saveOwner(d, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
			t.Errorf("%s alone: save gave %v", name, err)
		}
		entries, _ := os.ReadDir(d.Path())
		if len(entries) != 1 {
			t.Errorf("%s alone: the folder holds %d entries after a refused save", name, len(entries))
		}
	}
}

func TestALinkInThePlaceOfAKeyBlocksASaveAndIsNotWrittenThrough(t *testing.T) {
	noLinks := func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("links need rights on this system")
		}
	}
	noLinks(t)
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		d := newDir(t)
		target := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.Symlink(target, filepath.Join(d.Path(), name)); err != nil {
			t.Fatal(err)
		}
		if has, err := d.HasOwner(); err != nil || !has {
			t.Errorf("%s: a link in its place is not counted as a key: %v %v", name, has, err)
		}
		if err := saveOwner(d, newOwner(t), madeAt); !errors.Is(err, ErrKeysExist) {
			t.Errorf("%s: save gave %v", name, err)
		}
		if _, err := os.Lstat(target); err == nil {
			t.Errorf("%s: a key was written through the link", name)
		}
	}
}

func TestASecondFileThatFailsTakesTheFirstBack(t *testing.T) {
	d := newDir(t)
	calls := 0
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	linkNew = func(from, to string) error {
		calls++
		if calls == 2 {
			return errors.New("no room left")
		}
		return old(from, to)
	}
	err := saveOwner(d, newOwner(t), madeAt)
	if err == nil || strings.Contains(err.Error(), "AGE-SECRET-KEY") {
		t.Fatalf("a save with a failing second file gave %v", err)
	}
	entries, _ := os.ReadDir(d.Path())
	if len(entries) != 0 {
		t.Fatalf("%d files are left after a save that failed", len(entries))
	}
	if has, _ := d.HasOwner(); has {
		t.Fatal("the folder says it has owner keys after a save that failed")
	}
	// And the folder is usable afterwards.
	linkNew = old
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatalf("a save after a failed one: %v", err)
	}
}

func TestAFirstFileThatFailsLeavesNothing(t *testing.T) {
	d := newDir(t)
	old := linkNew
	t.Cleanup(func() { linkNew = old })
	linkNew = func(string, string) error { return errors.New("no room left") }
	if err := saveOwner(d, newOwner(t), madeAt); err == nil {
		t.Fatal("a save went through although no file could be put in place")
	}
	if entries, _ := os.ReadDir(d.Path()); len(entries) != 0 {
		t.Fatalf("%d files are left", len(entries))
	}
}

func TestLoadingRefusesWhatIsNotExactlyWhatWasSaved(t *testing.T) {
	good := newOwner(t)
	idFile, err := good.Identity.ExportFile(madeAt)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := good.Signing.Export()
	if err != nil {
		t.Fatal(err)
	}
	other := newOwner(t)
	otherID, _ := other.Identity.Export()
	// A classic (X25519) identity line, built here so that no key-shaped text is in
	// the source: the reader refuses it by its prefix, whatever follows.
	classic := []byte("AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 58))
	twoKeys := append(bytes.Clone(idFile), append(otherID, '\n')...)
	zeroSeed := make([]byte, crypto.SigningKeySize)
	zeroSeed[0], zeroSeed[1] = seed[0], seed[1]

	cases := map[string]struct{ identity, signing []byte }{
		"no identity file":             {nil, seed},
		"no signing file":              {idFile, nil},
		"empty identity file":          {[]byte{}, seed},
		"identity file of one line":    {[]byte("not a key\n"), seed},
		"a classic identity":           {classic, seed},
		"two identities":               {twoKeys, seed},
		"a huge identity file":         {append(bytes.Clone(idFile), bytes.Repeat([]byte("# x\n"), maxIdentityFile)...), seed},
		"signing seed too short":       {idFile, seed[:len(seed)-1]},
		"signing seed too long":        {idFile, append(bytes.Clone(seed), 0)},
		"signing seed of zeros":        {idFile, zeroSeed},
		"signing file of another kind": {idFile, bytes.Repeat([]byte{9}, crypto.SigningKeySize)},
	}
	for name, c := range cases {
		d := newDir(t)
		if c.identity != nil {
			if err := os.WriteFile(filepath.Join(d.Path(), OwnerIdentityFile), c.identity, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if c.signing != nil {
			if err := os.WriteFile(filepath.Join(d.Path(), OwnerSigningFile), c.signing, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := loadOwner(d)
		if err == nil {
			got.Destroy()
			t.Errorf("%s: the keys were loaded", name)
			continue
		}
		// An error says which file, and never repeats a key.
		for _, secret := range [][]byte{idFile, otherID, classic, seed} {
			if len(secret) > 20 && strings.Contains(err.Error(), string(secret[len(secret)/2:])) {
				t.Errorf("%s: the error repeats a key: %v", name, err)
			}
		}
		if !strings.Contains(err.Error(), d.Path()) {
			t.Errorf("%s: the error does not say where: %v", name, err)
		}
	}
}

func TestLoadingRefusesALinkAndAFolderInPlaceOfAKey(t *testing.T) {
	good := newOwner(t)
	d := newDir(t)
	if err := saveOwner(d, good, madeAt); err != nil {
		t.Fatal(err)
	}
	id := filepath.Join(d.Path(), OwnerIdentityFile)
	real := id + ".real"
	if err := os.Rename(id, real); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(real, id); err != nil {
			t.Fatal(err)
		}
		if got, err := loadOwner(d); err == nil {
			got.Destroy()
			t.Error("a link in place of the identity file was followed")
		}
		if err := os.Remove(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(id, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := loadOwner(d); err == nil {
		got.Destroy()
		t.Error("a folder in place of the identity file was read")
	}
}

func TestLoadingTightensAFileOtherUsersCanRead(t *testing.T) {
	noMode(t)
	d := newDir(t)
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		if err := os.Chmod(filepath.Join(d.Path(), name), 0o644); err != nil { //nolint:gosec // the point of the test
			t.Fatal(err)
		}
	}
	got, err := loadOwner(d)
	if err != nil {
		t.Fatal(err)
	}
	got.Destroy()
	for _, name := range []string{OwnerIdentityFile, OwnerSigningFile} {
		fi, err := os.Stat(filepath.Join(d.Path(), name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s was left with mode %v: %v", name, fi.Mode().Perm(), err)
		}
	}
}

func TestAFolderOtherUsersCanOpenIsRefused(t *testing.T) {
	noMode(t)
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := OpenDir(dir); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("an open folder gave %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(file); err == nil {
		t.Fatal("a file was taken for a folder")
	}
	if _, err := OpenDir(""); err == nil {
		t.Fatal("no path was taken")
	}
}

func TestANewFolderIsMadePrivateWhateverTheUmaskSays(t *testing.T) {
	noMode(t)
	dir := filepath.Join(t.TempDir(), "a", "b", "owner")
	if _, err := OpenDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v: %v", fi.Mode().Perm(), err)
	}
	// Opening a folder again, with keys in it, changes nothing.
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(dir); err != nil {
		t.Fatal(err)
	}
}

func TestRemovingTheKeysTakesBothAndForgivesMissingOnes(t *testing.T) {
	d := newDir(t)
	if err := removeOwner(d); err != nil {
		t.Fatalf("removing from an empty folder: %v", err)
	}
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if err := removeOwner(d); err != nil {
		t.Fatal(err)
	}
	if has, _ := d.HasOwner(); has {
		t.Fatal("the keys are still there")
	}
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatalf("saving after a removal: %v", err)
	}
	// A key that is a folder cannot be removed, and the error says so.
	d2 := newDir(t)
	if err := os.MkdirAll(filepath.Join(d2.Path(), OwnerIdentityFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeOwner(d2); err == nil {
		t.Fatal("a folder was removed as a key")
	}
}

func TestSavingNothingIsAnError(t *testing.T) {
	d := newDir(t)
	for name, o := range map[string]*Owner{"nil": nil, "no identity": {Signing: newOwner(t).Signing}, "no signing key": {Identity: newOwner(t).Identity}} {
		if err := saveOwner(d, o, madeAt); err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	// Destroyed keys cannot be saved either.
	gone := newOwner(t)
	gone.Destroy()
	if err := saveOwner(d, gone, madeAt); err == nil {
		t.Error("destroyed keys were saved")
	}
	if entries, _ := os.ReadDir(d.Path()); len(entries) != 0 {
		t.Errorf("%d files were left by saves that failed", len(entries))
	}
}

func TestKeysThatRaceForAFolderHaveOneWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner")
	const racers = 6
	owners := make([]*Owner, racers)
	dirs := make([]*Dir, racers)
	for i := range owners {
		owners[i] = newOwner(t)
		d, err := OpenDir(path)
		if err != nil {
			t.Fatal(err)
		}
		dirs[i] = d
	}
	errs := make([]error, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range dirs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = saveOwner(dirs[i], owners[i], madeAt)
		}()
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner == -1:
			winner = i
		case err == nil:
			t.Fatalf("two saves won: %d and %d", winner, i)
		case !errors.Is(err, ErrKeysExist):
			t.Errorf("save %d lost with %v, not ErrKeysExist", i, err)
		}
	}
	if winner == -1 {
		t.Fatal("no save won")
	}
	got, err := loadOwner(dirs[0])
	if err != nil {
		t.Fatalf("the folder does not hold a whole pair after the race: %v", err)
	}
	defer got.Destroy()
	if !sameKeys(got, owners[winner]) {
		t.Fatal("the folder holds a mix of keys, or the loser's, not the winner's")
	}
	if entries, _ := os.ReadDir(path); len(entries) != 2 {
		t.Fatalf("%d files in the folder after the race", len(entries))
	}
}

func TestAPrintedOwnerShowsNoKey(t *testing.T) {
	o := newOwner(t)
	text, err := o.Identity.Export()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := o.Signing.Export()
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		got := fmt.Sprintf(verb, o)
		if strings.Contains(got, string(text[19:])) || strings.Contains(got, string(seed[2:])) || strings.Contains(got, hex.EncodeToString(seed[2:])) {
			t.Errorf("%s of an owner prints key material", verb)
		}
	}
}

func TestTwoOwnersAreTheSameOnlyWhenBothHalvesAre(t *testing.T) {
	a, b := newOwner(t), newOwner(t)
	for name, c := range map[string]struct {
		x, y *Owner
		want bool
	}{
		"the same owner":            {a, a, true},
		"two owners":                {a, b, false},
		"a's identity, b's signing": {a, &Owner{Identity: a.Identity, Signing: b.Signing}, false},
		"b's identity, a's signing": {a, &Owner{Identity: b.Identity, Signing: a.Signing}, false},
		"the halves of two owners":  {&Owner{Identity: a.Identity, Signing: b.Signing}, &Owner{Identity: b.Identity, Signing: a.Signing}, false},
		"the same halves joined":    {a, &Owner{Identity: a.Identity, Signing: a.Signing}, true},
	} {
		if got := sameKeys(c.x, c.y); got != c.want {
			t.Errorf("%s: sameKeys = %v, want %v", name, got, c.want)
		}
	}
}

func TestTheCreatedTimeIsWrittenInUTC(t *testing.T) {
	d := newDir(t)
	// Half past midnight in a zone 14 hours ahead is the afternoon before in UTC.
	ahead := time.FixedZone("ahead", 14*3600)
	if err := saveOwner(d, newOwner(t), time.Date(2026, 12, 26, 0, 30, 15, 999, ahead)); err != nil {
		t.Fatal(err)
	}
	first := strings.SplitN(string(readFile(t, filepath.Join(d.Path(), OwnerIdentityFile))), "\n", 2)[0]
	if first != "# created: 2026-12-25T10:30:15Z" {
		t.Fatalf("the identity file says %q", first)
	}
}

func TestAFolderThatCannotBeLookedInIsAnErrorAndNotNoKeys(t *testing.T) {
	noMode(t)
	if os.Geteuid() == 0 {
		t.Skip("the superuser can look in any folder")
	}
	d := newDir(t)
	if err := os.Chmod(d.Path(), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d.Path(), 0o700) }) //nolint:gosec // a folder needs its search bit back so that the test can clean up
	if has, err := d.HasOwner(); err == nil {
		t.Fatalf("a folder that cannot be looked in said it holds no keys: %v", has)
	}
	if err := saveOwner(d, newOwner(t), madeAt); err == nil {
		t.Fatal("keys were saved in a folder that cannot be looked in")
	}
}

func TestTheFolderIsFlushedAfterEachKeyIsLinkedIn(t *testing.T) {
	d := newDir(t)
	old := syncFolder
	t.Cleanup(func() { syncFolder = old })
	var calls []string
	syncFolder = func(dir string) error {
		// Each call comes after its file is in the folder.
		id, sig := exists(filepath.Join(dir, OwnerIdentityFile)), exists(filepath.Join(dir, OwnerSigningFile))
		calls = append(calls, fmt.Sprintf("%s:%v/%v", dir, id, sig))
		return nil
	}
	if err := saveOwner(d, newOwner(t), madeAt); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != d.Path()+":true/false" || calls[1] != d.Path()+":true/true" {
		t.Fatalf("the folder was flushed %v, want once after each of the two files", calls)
	}
}

func TestAKeyThatCannotBeMadeDurableIsNotLeftBehind(t *testing.T) {
	for n := 1; n <= 2; n++ {
		d := newDir(t)
		old := syncFolder
		calls := 0
		syncFolder = func(string) error {
			calls++
			if calls == n {
				return errors.New("the disk went away")
			}
			return nil
		}
		err := saveOwner(d, newOwner(t), madeAt)
		syncFolder = old
		if err == nil || !strings.Contains(err.Error(), "could not be made durable") {
			t.Errorf("flush %d failing: %v", n, err)
		}
		if entries, _ := os.ReadDir(d.Path()); len(entries) != 0 {
			t.Errorf("flush %d failing: %d files were left", n, len(entries))
		}
	}
}

func TestTheFolderOfAKeyCanReallyBeFlushed(t *testing.T) {
	dir := t.TempDir()
	if err := syncFolder(dir); err != nil {
		t.Fatalf("a folder could not be flushed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := syncFolder(filepath.Join(dir, "not-there")); err == nil {
			t.Fatal("a folder that is not there was flushed")
		}
	}
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }
