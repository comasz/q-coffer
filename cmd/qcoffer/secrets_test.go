package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/secrets"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

const (
	cliValue = "test-value-not-a-real-secret"
	cliName  = "TEST_NAME_NOT_REAL"
	cliNote  = "test-note-not-a-real-note"
)

// readyVault sets a vault up and returns its files.
func readyVault(t *testing.T, config string) initFiles {
	t.Helper()
	f := newInitFiles(t, config)
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("setup: exit %d: %q %q", code, out, errOut)
	}
	return f
}

// runWithInput runs a command with this standard input.
func runWithInput(t *testing.T, stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code = runWith(ctx, args, stdin, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (f initFiles) vaultArgs() []string {
	return []string{"--vault", f.vault, "--keys-dir", f.keys, "--config", f.config}
}

// add runs "qcoffer add NAME" with the value on the standard input.
func (f initFiles) add(t *testing.T, name, value string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	args := append([]string{"add", name}, f.vaultArgs()...)
	return runWithInput(t, strings.NewReader(value), append(args, extra...)...)
}

func (f initFiles) ls(t *testing.T, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runWithInput(t, strings.NewReader(""), append(append([]string{"ls"}, f.vaultArgs()...), extra...)...)
}

// open reads a secret back the way a later command would: through the owner's
// keys in the folder.
func (f initFiles) open(t *testing.T, name string) secrets.Secret {
	t.Helper()
	cfg, err := settings.Load(f.config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sess, closeAll, err := ownerSession(ctx, f.vault, f.keys, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeAll)
	list, err := sess.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list.Entries {
		if e.Name == name {
			s, err := sess.Open(ctx, e.ID)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
	}
	t.Fatalf("no secret called %q", name)
	return secrets.Secret{}
}

func (f initFiles) itemCount(t *testing.T) int {
	t.Helper()
	items, err := openVault(t, f).Items(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// requireNoPlaintext fails if a vault file holds the value, the name or the note.
func requireNoPlaintext(t *testing.T, f initFiles, what string) {
	t.Helper()
	files, _ := filepath.Glob(f.vault + "*")
	for _, name := range files {
		b, err := os.ReadFile(name) //nolint:gosec // the test's own vault
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "test-value") || strings.Contains(string(b), "TEST_NAME") || strings.Contains(string(b), "test-note") {
			t.Errorf("%s: %s holds a value, a name or a note in the clear", what, filepath.Base(name))
		}
	}
}

func TestAddKeepsASecretAndLsListsIt(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := f.add(t, cliName, cliValue+"\n", "--note", cliNote)
	if code != 0 {
		t.Fatalf("add: exit %d: %q %q", code, out, errOut)
	}
	// What it says: the name, where it is kept and who can open it, with the
	// fingerprint that is on the kit.
	kit := fileText(t, f.kit)
	fingerprint := regexp.MustCompile(`recovery ([0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}) \(the recovery key on your kit\)`).FindStringSubmatch(out)
	if fingerprint == nil {
		t.Fatalf("add does not say what it sealed to:\n%s", out)
	}
	if !strings.Contains(kit, fingerprint[1]) {
		t.Errorf("the fingerprint %q that add prints is not on the kit", fingerprint[1])
	}
	for _, want := range []string{"Added " + cliName, "Item:", "Sealed to:  owner, recovery", "never saw the value"} {
		if !strings.Contains(out, want) {
			t.Errorf("add does not say %q:\n%s", want, out)
		}
	}
	for what, text := range map[string]string{"stdout": out, "stderr": errOut} {
		if strings.Contains(text, cliValue) || strings.Contains(text, cliNote) {
			t.Errorf("add printed the value or the note on %s:\n%s", what, text)
		}
	}

	code, out, errOut = f.ls(t)
	if code != 0 || errOut != "" {
		t.Fatalf("ls: exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"New secrets are sealed to: owner, recovery " + fingerprint[1], "NAME", cliName, "VERSION", "CHANGED"} {
		if !strings.Contains(out, want) {
			t.Errorf("ls does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, cliValue) || strings.Contains(out, cliNote) {
		t.Errorf("ls printed the value or the note:\n%s", out)
	}
	s := f.open(t, cliName)
	if string(s.Value) != cliValue || s.Note != cliNote || s.Version != 1 {
		t.Errorf("the secret is %q, note %q, version %d", s.Value, s.Note, s.Version)
	}
	requireNoPlaintext(t, f, "after add")
}

func TestOneLineEndIsTakenOffTheValueUnlessExact(t *testing.T) {
	f := readyVault(t, "")
	for _, c := range []struct{ name, in, exact, want string }{
		{"A_PLAIN", "v", "", "v"},
		{"B_LF", "v\n", "", "v"},
		{"C_CRLF", "v\r\n", "", "v"},
		{"D_TWO_LF", "v\n\n", "", "v\n"},
		{"E_CR_ONLY", "v\r", "", "v\r"},
		{"F_INNER", "a\nb\n", "", "a\nb"},
		{"G_EXACT_LF", "v\n", "--exact", "v\n"},
		{"H_EXACT_CRLF", "v\r\n", "--exact", "v\r\n"},
		{"I_BINARY", "\x00\x01\xff\xfe", "", "\x00\x01\xff\xfe"},
		{"J_SPACES", "  v  ", "", "  v  "},
	} {
		extra := []string{}
		if c.exact != "" {
			extra = append(extra, c.exact)
		}
		if code, out, errOut := f.add(t, c.name, c.in, extra...); code != 0 {
			t.Fatalf("%s: exit %d: %q %q", c.name, code, out, errOut)
		}
		if got := f.open(t, c.name).Value; string(got) != c.want {
			t.Errorf("%s: kept %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAnEmptyValueIsRefusedAndNothingIsKept(t *testing.T) {
	f := readyVault(t, "")
	for name, in := range map[string]string{"nothing": "", "a line end": "\n", "a CRLF": "\r\n"} {
		code, out, errOut := f.add(t, "EMPTY", in)
		if code != 1 || !strings.Contains(errOut, "needs a value") {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	// With --exact a line end is a value.
	if code, out, errOut := f.add(t, "EMPTY", "\n", "--exact"); code != 0 {
		t.Errorf("--exact with a line end: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 1 {
		t.Errorf("%d items", f.itemCount(t))
	}
}

func TestTheValueIsHeldToTheSettingsLimit(t *testing.T) {
	f := readyVault(t, "[limits]\nmax_secret_bytes = 32\n")
	if code, out, errOut := f.add(t, "AT_LIMIT", strings.Repeat("v", 32)); code != 0 {
		t.Fatalf("a value of exactly the limit: exit %d: %q %q", code, out, errOut)
	}
	// The line end after a value at the limit is not part of the value, but it is
	// read: the limit is on what is read.
	for name, in := range map[string]string{"one over": strings.Repeat("v", 33), "far over": strings.Repeat("v", 100000)} {
		code, out, errOut := f.add(t, "OVER", in)
		if code != 1 || !strings.Contains(errOut, "larger than limits.max_secret_bytes (32 bytes)") {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	if f.itemCount(t) != 1 {
		t.Errorf("%d items", f.itemCount(t))
	}
}

// neverEndingInput is a standard input that never ends: a program that reads it all would
// run out of memory.
type neverEndingInput struct{ read int }

func (e *neverEndingInput) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'v'
	}
	e.read += len(p)
	return len(p), nil
}

func TestAnEndlessInputIsStoppedAtTheLimit(t *testing.T) {
	f := readyVault(t, "")
	in := &neverEndingInput{}
	args := append([]string{"add", "ENDLESS"}, f.vaultArgs()...)
	code, _, errOut := runWithInput(t, in, args...)
	if code != 1 || !strings.Contains(errOut, "larger than limits.max_secret_bytes") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if in.read > 1<<20 {
		t.Errorf("%d bytes were read from an input that never ends", in.read)
	}
}

// brokenInput fails after some bytes.
type brokenInput struct{ sent bool }

func (b *brokenInput) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, "test-value-half"), nil
	}
	return 0, errors.New("test-input-broke")
}

func TestAnInputThatBreaksStoresNothing(t *testing.T) {
	f := readyVault(t, "")
	args := append([]string{"add", "BROKEN"}, f.vaultArgs()...)
	code, _, errOut := runWithInput(t, &brokenInput{}, args...)
	if code != 1 || !strings.Contains(errOut, "could not be read") || strings.Contains(errOut, "test-value") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

func TestTheValueCannotBeGivenOnTheCommandLine(t *testing.T) {
	f := readyVault(t, "")
	for name, args := range map[string][]string{
		"as a second word": append([]string{"add", cliName, cliValue}, f.vaultArgs()...),
		"as a flag":        append([]string{"add", cliName, "--value", cliValue}, f.vaultArgs()...),
		"as a flag with =": append([]string{"add", cliName, "--value=" + cliValue}, f.vaultArgs()...),
		"no name":          append([]string{"add"}, f.vaultArgs()...),
		"no vault":         {"add", cliName},
	} {
		code, out, errOut := runWithInput(t, strings.NewReader("test-value-from-input"), args...)
		if code != 2 {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
		if strings.Contains(errOut+out, "test-value") {
			t.Errorf("%s: the value was printed back:\n%s%s", name, out, errOut)
		}
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

func TestFlagsMayComeBeforeOrAfterTheName(t *testing.T) {
	f := readyVault(t, "")
	in := func() io.Reader { return strings.NewReader(cliValue) }
	args := f.vaultArgs()
	if code, out, errOut := runWithInput(t, in(), append([]string{"add", "--note", "n1", "AFTER_FLAGS"}, args...)...); code != 0 {
		t.Errorf("flags first: exit %d: %q %q", code, out, errOut)
	}
	if code, out, errOut := runWithInput(t, in(), append([]string{"add", "BEFORE_FLAGS", "--note", "n2"}, args...)...); code != 0 {
		t.Errorf("name first: exit %d: %q %q", code, out, errOut)
	}
	// "--" ends the flags, so that a name that looks like one can be given.
	if code, out, errOut := runWithInput(t, in(), append(append([]string{"add"}, args...), "--", "-dashed")...); code != 0 {
		t.Errorf("after --: exit %d: %q %q", code, out, errOut)
	}
	if got := f.open(t, "-dashed"); string(got.Value) != cliValue {
		t.Errorf("the dashed name: %q", got.Value)
	}
	if got := f.open(t, "BEFORE_FLAGS").Note; got != "n2" {
		t.Errorf("the note: %q", got)
	}
	if code, out, errOut := runWithInput(t, in(), append([]string{"add", "-dashed2"}, args...)...); code != 2 {
		t.Errorf("a name that looks like a flag, without --: exit %d: %q %q", code, out, errOut)
	}
}

func TestANameOrNoteThatCannotBeKeptIsRefusedBeforeTheValueIsRead(t *testing.T) {
	f := readyVault(t, "")
	for name, a := range map[string][]string{
		"a name with an escape": {"add", "na\x1bme"},
		"an empty name":         {"add", ""},
		"a name with a space":   {"add", " x"},
		"a long name":           {"add", strings.Repeat("n", 129)},
		"a note with an escape": {"add", "OK", "--note", "x\x1b[2J"},
	} {
		code, out, errOut := runWithInput(t, failingInput{t}, append(a, f.vaultArgs()...)...)
		if code != 1 {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

// failingInput fails the test if anything reads it.
type failingInput struct{ t *testing.T }

func (f failingInput) Read([]byte) (int, error) {
	f.t.Helper()
	f.t.Error("the standard input was read before the name and the note were checked")
	return 0, io.EOF
}

func TestAUsedNameIsRefusedAndTheFirstSecretStays(t *testing.T) {
	f := readyVault(t, "")
	if code, _, _ := f.add(t, cliName, "test-value-first"); code != 0 {
		t.Fatal("the first add failed")
	}
	code, out, errOut := f.add(t, cliName, "test-value-second")
	if code != 1 || !strings.Contains(errOut, "exists already") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if got := f.open(t, cliName).Value; string(got) != "test-value-first" {
		t.Errorf("the secret is %q", got)
	}
	if f.itemCount(t) != 1 {
		t.Errorf("%d items", f.itemCount(t))
	}
}

func TestAddNeedsAVaultThatIsThere(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "none.db")
	code, out, errOut := runWithInput(t, strings.NewReader(cliValue), "add", cliName, "--vault", vault)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") || !strings.Contains(errOut, "qcoffer init") {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	code, out, errOut = runWithInput(t, strings.NewReader(""), "ls", "--vault", vault)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("a command made %d files for a vault that is not there", len(entries))
	}
}

func TestAddAndLsNeedTheOwnersKeys(t *testing.T) {
	f := readyVault(t, "")
	elsewhere := filepath.Join(t.TempDir(), "no-keys")
	args := []string{"--vault", f.vault, "--keys-dir", elsewhere, "--config", f.config}
	code, out, errOut := runWithInput(t, strings.NewReader(cliValue), append([]string{"add", cliName}, args...)...)
	if code != 1 || !strings.Contains(errOut, "there is no folder") {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if exists(elsewhere) {
		t.Error("a keys folder was made")
	}
	code, out, errOut = runWithInput(t, strings.NewReader(""), append([]string{"ls"}, args...)...)
	if code != 1 || !strings.Contains(errOut, "there is no folder") {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	// A folder with the keys of another vault.
	other := readyVault(t, "")
	args = []string{"--vault", f.vault, "--keys-dir", other.keys, "--config", f.config}
	code, out, errOut = runWithInput(t, strings.NewReader(cliValue), append([]string{"add", cliName}, args...)...)
	if code != 1 || !strings.Contains(errOut, "not the vault these keys belong to") || !strings.Contains(errOut, "keys check --vault") {
		t.Errorf("add with the keys of another vault: exit %d: %q %q", code, out, errOut)
	}
	code, out, errOut = runWithInput(t, strings.NewReader(""), append([]string{"ls"}, args...)...)
	if code != 1 || !strings.Contains(errOut, "not the vault these keys belong to") {
		t.Errorf("ls with the keys of another vault: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

func TestAddRefusesAVaultWhoseRecoveryKeyWasReplaced(t *testing.T) {
	f := readyVault(t, "")
	if code, _, _ := f.add(t, "BEFORE", "test-value-before"); code != 0 {
		t.Fatal("add failed")
	}
	thief, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer thief.Destroy()
	onVault(t, f.vault, `UPDATE public_keys SET recipient = ? WHERE kind = ?`, []byte(thief.Recipient().String()), int(store.KeyRecovery))
	code, out, errOut := f.add(t, "AFTER", "test-value-after")
	if code != 1 || !strings.Contains(errOut, "recovery key in this vault is not one that you signed") || !strings.Contains(errOut, "keys check --vault") {
		t.Errorf("add: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 1 {
		t.Error("a secret was stored for a key that is not the owner's recovery key")
	}
	// ls still shows what is there, and says that new secrets cannot be sealed.
	code, out, errOut = f.ls(t)
	if code != 1 || !strings.Contains(out, "BEFORE") || !strings.Contains(errOut, "could not be sealed to this vault's recovery key") {
		t.Errorf("ls: exit %d: %q %q", code, out, errOut)
	}
	if strings.Contains(out, "New secrets are sealed to") {
		t.Error("ls named a recovery key it could not vouch for")
	}
}

func TestLsOfAnEmptyVaultSaysSo(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := f.ls(t)
	if code != 0 || errOut != "" || !strings.Contains(out, "no secrets in this vault yet") || strings.Contains(out, "VERSION") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
}

func TestLsListsByNameAndReportsWhatDoesNotCheckOut(t *testing.T) {
	f := readyVault(t, "")
	for _, n := range []string{"b_second", "a_first", "c_third"} {
		if code, out, errOut := f.add(t, n, "test-value-"+n); code != 0 {
			t.Fatalf("%s: exit %d: %q %q", n, code, out, errOut)
		}
	}
	code, out, errOut := f.ls(t)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	a, b, c := strings.Index(out, "a_first"), strings.Index(out, "b_second"), strings.Index(out, "c_third")
	if a < 0 || a > b || b > c {
		t.Errorf("not in the order of the names:\n%s", out)
	}
	if !strings.Contains(out, "\n") || !regexp.MustCompile(`a_first\s+1\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}\s+[0-9a-f]{8}\n`).MatchString(out) {
		t.Errorf("a row is not name, version, date and item:\n%s", out)
	}

	// Somebody changes one secret in the file.
	onVault(t, f.vault, `UPDATE item_versions SET value = CAST(value || x'00' AS BLOB) WHERE item_id = (SELECT MIN(item_id) FROM item_versions)`)
	code, out, errOut = f.ls(t)
	if code != 1 {
		t.Errorf("exit %d for a vault that holds a changed secret", code)
	}
	if !strings.Contains(errOut, "1 secret(s) in this vault could not be read as yours") || !strings.Contains(errOut, "item ") || strings.Contains(errOut, "test-value") {
		t.Errorf("the problem is not reported well:\n%s", errOut)
	}
	listed := 0
	for _, n := range []string{"a_first", "b_second", "c_third"} {
		if strings.Contains(out, n) {
			listed++
		}
	}
	if listed != 2 {
		t.Errorf("%d of the 3 secrets are still listed, want the 2 that are whole:\n%s", listed, out)
	}
	// And a vault with a damaged secret takes no new one.
	if code, _, errOut := f.add(t, "NEW", "test-value-new"); code != 1 || !strings.Contains(errOut, "could not be read") {
		t.Errorf("add to a vault with a damaged secret: exit %d: %q", code, errOut)
	}
}

func TestAStandardInputThatIsATerminalIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no terminal device to open here")
	}
	// A character device is what a terminal is; /dev/null is one too, which is
	// enough to take the same road without a terminal.
	dev, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer dev.Close() //nolint:errcheck // read only
	f := readyVault(t, "")
	code, out, errOut := runWithInput(t, dev, append([]string{"add", cliName}, f.vaultArgs()...)...)
	if code != 1 || !strings.Contains(errOut, "which is a terminal") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	// A pipe or a file is not.
	file := filepath.Join(t.TempDir(), "value.txt")
	if err := os.WriteFile(file, []byte(cliValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(file) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close() //nolint:errcheck // read only
	if code, out, errOut := runWithInput(t, in, append([]string{"add", cliName}, f.vaultArgs()...)...); code != 0 {
		t.Errorf("a file as input: exit %d: %q %q", code, out, errOut)
	}
}

func TestHelpAndMistakesOfAddAndLs(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"add", "--help"}, 0, ""},
		{[]string{"ls", "--help"}, 0, ""},
		{[]string{"ls", "extra", "--vault", "x"}, 2, ""},
		{[]string{"ls"}, 2, ""},
		{[]string{"add", "--nonsense"}, 2, ""},
	} {
		code, _, errOut := runWithInput(t, strings.NewReader(""), c.args...)
		if code != c.code {
			t.Errorf("%v: exit %d: %q", c.args, code, errOut)
		}
	}
	code, out, _ := runWithInput(t, strings.NewReader(""), "help")
	if code != 0 || !strings.Contains(out, "add ") || !strings.Contains(out, "ls ") {
		t.Errorf("the help does not list add and ls:\n%s", out)
	}
	if code, _, errOut := runWithInput(t, strings.NewReader(""), "add", "--help"); code != 0 || !strings.Contains(errOut, "standard input") {
		t.Errorf("the usage of add: %q", errOut)
	}
}

func TestKeysCheckStillSaysWhenTheVaultIsAnotherOwners(t *testing.T) {
	f := readyVault(t, "")
	other := readyVault(t, "")
	code, _, errOut := runKeysCmd(t, "check", "--keys-dir", other.keys, "--vault", f.vault)
	if code != 1 || !strings.Contains(errOut, "not the one in your keys folder") {
		t.Errorf("exit %d: %q", code, errOut)
	}
}

func TestTheKeysAreNotLeftOpenAfterACommand(t *testing.T) {
	// Every command opens the keys and the vault and closes them again, so a
	// second command right after the first works on the same files.
	f := readyVault(t, "")
	for i := range 3 {
		name := cliName + string(rune('A'+i))
		if code, out, errOut := f.add(t, name, cliValue); code != 0 {
			t.Fatalf("%s: exit %d: %q %q", name, code, out, errOut)
		}
		if code, out, errOut := f.ls(t); code != 0 || !strings.Contains(out, name) {
			t.Fatalf("ls after %s: exit %d: %q %q", name, code, out, errOut)
		}
	}
}

func TestAnEmptyValueIsRefusedBeforeTheKeysAreAsked(t *testing.T) {
	f := readyVault(t, "")
	// With no keys folder at all, an empty value is what is reported: it is known
	// before the keychain or the keys have to be looked at.
	args := []string{"add", cliName, "--vault", f.vault, "--keys-dir", filepath.Join(t.TempDir(), "none"), "--config", f.config}
	code, _, errOut := runWithInput(t, strings.NewReader(""), args...)
	if code != 1 || !strings.Contains(errOut, "needs a value") {
		t.Errorf("exit %d: %q", code, errOut)
	}
}

func TestAfterDashDashEveryWordIsAWord(t *testing.T) {
	f := readyVault(t, "")
	args := append(append([]string{"add"}, f.vaultArgs()...), "--", cliName, "--exact")
	if code, out, errOut := runWithInput(t, strings.NewReader(cliValue), args...); code != 2 {
		t.Errorf("a second word after --: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

func TestTheSettingsLimitsAreThoseOfTheValueAndOfTheNameAndNote(t *testing.T) {
	f := readyVault(t, "[limits]\nmax_secret_bytes = 200\nmax_metadata_bytes = 64\n")
	// A value larger than the room for names and notes is fine.
	if code, out, errOut := f.add(t, "BIG_VALUE", strings.Repeat("v", 150)); code != 0 {
		t.Errorf("a value of 150 bytes: exit %d: %q %q", code, out, errOut)
	}
	// A note that does not fit next to the name is not, though a value that long would.
	code, out, errOut := f.add(t, "BIG_NOTE", cliValue, "--note", strings.Repeat("n", 100))
	if code != 1 || !strings.Contains(errOut, "larger than the limit") {
		t.Errorf("a note of 100 bytes: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 1 {
		t.Errorf("%d items", f.itemCount(t))
	}
}

func TestLsWithOnlyDamagedSecretsDoesNotSayThereAreNone(t *testing.T) {
	f := readyVault(t, "")
	if code, out, errOut := f.add(t, "ONLY_ONE", cliValue); code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	onVault(t, f.vault, `UPDATE item_versions SET value = CAST(value || x'00' AS BLOB)`)
	code, out, errOut := f.ls(t)
	if code != 1 || strings.Contains(out, "no secrets in this vault yet") || !strings.Contains(errOut, "1 secret(s) in this vault could not be read") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
}
