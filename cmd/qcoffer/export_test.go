package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/settings"
)

// export runs "qcoffer export DIR".
func (f initFiles) export(t *testing.T, dir string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	args := append([]string{"export", dir}, f.vaultArgs()...)
	return runWithInput(t, strings.NewReader(""), append(args, extra...)...)
}

// recoveryKey is the recovery key as a person reads it off the kit.
func (f initFiles) recoveryKey(t *testing.T) []byte {
	t.Helper()
	key := recoveryKeyIn.FindString(fileText(t, f.kit))
	if key == "" {
		t.Fatal("there is no recovery key on the kit")
	}
	return []byte(key)
}

func namesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func TestExportWritesEncryptedFilesThatTheRecoveryKeyOpens(t *testing.T) {
	f := readyVault(t, "")
	if code, _, errOut := f.add(t, cliName, cliValue, "--note", cliNote); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := f.add(t, "OTHER_NAME", "test-value-other"); code != 0 {
		t.Fatal(errOut)
	}
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"Exported 2 secrets to " + dir, "Sealed to:", "recovery ", "age -d -i recovery.key " + dir, "README.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	// No name, note or value is printed or written anywhere that is readable.
	for _, secret := range []string{cliName, "OTHER_NAME", cliNote, cliValue, "test-value-other"} {
		if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
			t.Errorf("the output holds %q", secret)
		}
		for _, name := range namesIn(t, dir) {
			if strings.Contains(name, secret) {
				t.Errorf("a file name holds %q", name)
			}
		}
	}
	if len(namesIn(t, dir)) != 5 {
		t.Fatalf("files: %v", namesIn(t, dir))
	}
	if readme := fileText(t, filepath.Join(dir, "README.txt")); !strings.Contains(readme, time.Now().UTC().Format("2006-01-02")+" (UTC)") {
		t.Errorf("the README does not give today's date:\n%s", readme)
	}

	// Opened the way a person with only the kit does it, with no help from the
	// vault or the owner's keys: the age file, the header put back, the key read
	// off the kit.
	recovery, err := crypto.ParseIdentity(f.recoveryKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer recovery.Destroy()
	cfg := itemLimits(settings.Default())
	found := map[string]string{}
	for _, name := range namesIn(t, dir) {
		id, ok := strings.CutSuffix(name, ".age")
		if !ok || strings.HasSuffix(id, ".meta") {
			continue
		}
		value := openExported(t, recovery, filepath.Join(dir, name), cfg.Value)
		meta := openExported(t, recovery, filepath.Join(dir, id+".meta.age"), cfg.Metadata)
		m := regexp.MustCompile(`"name":"([^"]*)"`).FindSubmatch(meta)
		if m == nil {
			t.Fatalf("no name in %q", meta)
		}
		found[string(m[1])] = string(value)
	}
	if len(found) != 2 || found[cliName] != cliValue || found["OTHER_NAME"] != "test-value-other" {
		t.Errorf("the files hold: %v", found)
	}
	// And the owner's own key opens them too.
	owner := f.open(t, cliName)
	defer owner.Wipe()
	if string(owner.Value) != cliValue {
		t.Error("setup")
	}
}

// openExported opens an exported age file with an identity, putting the two header
// bytes of a sealed message back, which is all that "age" does not need.
func openExported(t *testing.T, id *crypto.Identity, path string, lim crypto.Limits) []byte {
	t.Helper()
	file, err := os.ReadFile(path) //nolint:gosec // the test's own export
	if err != nil {
		t.Fatal(err)
	}
	// A sealed message's header is the format and the algorithm, both 1.
	got, err := crypto.Open(append([]byte{1, 1}, file...), id, lim)
	if err != nil {
		t.Fatalf("%s does not open: %v", filepath.Base(path), err)
	}
	return got
}

func TestExportTwiceGivesTheSameFilesBecauseNothingIsSealedAgain(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	root := t.TempDir()
	one, two := filepath.Join(root, "one"), filepath.Join(root, "two")
	for _, dir := range []string{one, two} {
		if code, _, errOut := f.export(t, dir); code != 0 {
			t.Fatal(errOut)
		}
	}
	for _, name := range namesIn(t, one) {
		a, _ := os.ReadFile(filepath.Join(one, name)) //nolint:gosec // the test's own export
		b, _ := os.ReadFile(filepath.Join(two, name)) //nolint:gosec // the test's own export
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between two exports of one vault", name)
		}
	}
}

func TestExportLeavesOutARemovedSecret(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	gone := f.open(t, cliName).ID
	if code, _, errOut := f.rm(t, cliName); code != 0 {
		t.Fatal(errOut)
	}
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 0 || !strings.Contains(out, "Exported 1 secret to") || strings.Contains(out, "1 secrets") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, name := range namesIn(t, dir) {
		if strings.HasPrefix(name, gone.String()) {
			t.Errorf("a removed secret is in the export: %s", name)
		}
	}
}

func TestExportRefusesAFolderThatHoldsSomething(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("test-note-not-a-real-note"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := f.export(t, dir)
	if code != 1 || out != "" || !strings.Contains(errOut, "is not empty") || !strings.Contains(errOut, "Nothing was exported") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if got := namesIn(t, dir); len(got) != 1 || got[0] != "notes.txt" {
		t.Errorf("the folder changed: %v", got)
	}
	// The same export into a new folder works, and the folder it made is then not
	// open to a second export.
	fresh := filepath.Join(t.TempDir(), "fresh")
	if code, _, errOut := f.export(t, fresh); code != 0 {
		t.Fatal(errOut)
	}
	if code, out, _ := f.export(t, fresh); code != 1 || out != "" {
		t.Errorf("a second export into the same folder: exit %d: %q", code, out)
	}
}

func TestExportOfAVaultWithNoSecretsWritesNothing(t *testing.T) {
	f := readyVault(t, "")
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 1 || out != "" || !strings.Contains(errOut, "no secrets in this vault to export") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made")
	}
}

func TestExportOfAVaultWithADamagedSecretWritesNothingAtAll(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	bad := f.open(t, "OTHER_NAME").ID
	onVault(t, f.vault, `UPDATE item_versions SET value = CAST(value || x'00' AS BLOB) WHERE item_id = ?`, bad[:])
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 1 || out != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"nothing was exported", "item " + bad.String(), `qcoffer ls --vault ` + f.vault} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made for an export that was refused")
	}
	for _, secret := range []string{cliName, "OTHER_NAME", cliValue, "test-value-other"} {
		if strings.Contains(errOut, secret) {
			t.Errorf("stderr holds %q", secret)
		}
	}
}

func TestExportOfAVaultThatShowsLessThanBeforeSaysWhatToDo(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	f.add(t, "OTHER_NAME", "test-value-other")
	lost := f.open(t, "OTHER_NAME").ID
	// It is the vault that is shown with a secret gone, as a restored older copy or
	// somebody who can write the file would show it.
	f.removeItem(t, lost)
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 1 || out != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"item " + lost.String(), "qcoffer seen forget --vault " + f.vault, "Do not use these secrets", "nothing was exported"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made")
	}
}

func TestExportOnAComputerThatHasSeenNothingSaysSo(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := f.export(t, filepath.Join(t.TempDir(), "export"))
	if code != 0 || !strings.Contains(out, "had not seen this vault's secrets before") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	code, out, _ = f.export(t, filepath.Join(t.TempDir(), "again"))
	if code != 0 || strings.Contains(out, "had not seen") {
		t.Errorf("the second look: exit %d: %q", code, out)
	}
}

func TestExportNeedsTheOwnersKeys(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	dir := filepath.Join(t.TempDir(), "export")
	args := []string{"export", dir, "--vault", f.vault, "--keys-dir", filepath.Join(t.TempDir(), "no-keys"), "--config", f.config}
	if code, out, _ := runWithInput(t, strings.NewReader(""), args...); code != 1 || out != "" {
		t.Errorf("exit %d: %q", code, out)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made")
	}
	missing := []string{"export", dir, "--vault", filepath.Join(t.TempDir(), "none.db"), "--keys-dir", f.keys, "--config", f.config}
	if code, _, errOut := runWithInput(t, strings.NewReader(""), missing...); code != 1 || !strings.Contains(errOut, "there is no vault at") {
		t.Errorf("a vault that is not there: exit %d: %q", code, errOut)
	}
}

func TestExportUsageMistakesAreExitTwoAndWriteNothing(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	dir := filepath.Join(t.TempDir(), "export")
	cases := map[string][]string{
		"no folder":       append([]string{"export"}, f.vaultArgs()...),
		"two folders":     append([]string{"export", dir, dir + "2"}, f.vaultArgs()...),
		"an empty path":   append([]string{"export", ""}, f.vaultArgs()...),
		"no vault":        {"export", dir},
		"an unknown flag": append([]string{"export", dir, "--all"}, f.vaultArgs()...),
	}
	for name, args := range cases {
		if code, out, _ := runWithInput(t, strings.NewReader(""), args...); code != 2 || out != "" {
			t.Errorf("%s: exit %d: %q", name, code, out)
		}
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made")
	}
	if code, _, errOut := runWithInput(t, strings.NewReader(""), "export", "--help"); code != 0 || !strings.Contains(errOut, "Usage:") {
		t.Errorf("help: exit %d: %q", code, errOut)
	}
}

func TestExportIsInTheHelpAndTheUsageSaysWhatItDoesNotDo(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "export") {
		t.Errorf("help: %d %q", code, out.String())
	}
	for _, want := range []string{"all or none", "never by its name", "age tool", "newest version", "removed", "recovery kit"} {
		if !strings.Contains(exportUsage, want) {
			t.Errorf("the usage does not say %q", want)
		}
	}
}

// The recovery key that the owner signed is how the output names whom the files
// are sealed to. A vault where it cannot be checked is an alarm, said as such, and
// the files, which are what the owner signed, are still written.
func TestExportSaysWhenTheRecoveryKeyCannotBeChecked(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	onVault(t, f.vault, `DELETE FROM recipient_records`)
	dir := filepath.Join(t.TempDir(), "export")
	code, out, errOut := f.export(t, dir)
	if code != 1 || strings.Contains(out, "Sealed to:") || !strings.Contains(out, "Exported 1 secret to") {
		t.Errorf("exit %d: %q", code, out)
	}
	if !strings.Contains(errOut, "recovery key of this vault could not be checked") || !strings.Contains(errOut, "qcoffer keys check --vault "+f.vault) {
		t.Errorf("stderr: %q", errOut)
	}
	if len(namesIn(t, dir)) != 3 {
		t.Errorf("files: %v", namesIn(t, dir))
	}
}

func TestExportWithABadSettingsFileWritesNothing(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, cliName, cliValue)
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("not_a_setting = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "export")
	args := []string{"export", dir, "--vault", f.vault, "--keys-dir", f.keys, "--config", bad}
	if code, out, _ := runWithInput(t, strings.NewReader(""), args...); code != 1 || out != "" {
		t.Errorf("exit %d: %q", code, out)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("a folder was made")
	}
}
