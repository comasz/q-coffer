package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/secrets"
)

// writeEnv writes a .env file for a test and returns its path.
func writeEnv(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// importFile runs "qcoffer import FILE".
func (f initFiles) importFile(t *testing.T, file string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	args := append([]string{"import", file}, f.vaultArgs()...)
	return runWithInput(t, strings.NewReader(""), append(args, extra...)...)
}

// fakeEnv is a file of fake secrets in the forms real ones come in.
func fakeEnv() string {
	// The lines of a key file are built here, so that no text that looks like a
	// private key is in the source.
	pem := "-----BEGIN " + "TEST KEY-----\\ntest-value-not-a-real-key\\n-----END " + "TEST KEY-----"
	return "# fake secrets for a test\r\n" +
		"export TEST_NAME_ONE=test-value-one # the first\n" +
		"\n" +
		"TEST_NAME_TWO=\"test value two\"\n" +
		"TEST_NAME_KEY=\"" + pem + "\"\n" +
		"TEST_NAME_LITERAL='test-value\\nfour $NOT_EXPANDED'\n"
}

func TestImportKeepsEverySecretOfAFile(t *testing.T) {
	f := readyVault(t, "")
	file := writeEnv(t, fakeEnv())
	code, out, errOut := f.importFile(t, file)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{
		"Imported 4 secrets from " + file, "TEST_NAME_ONE", "TEST_NAME_TWO", "TEST_NAME_KEY", "TEST_NAME_LITERAL",
		"(line 2)", "(line 4)", "Sealed to:  owner, recovery ", "No value was printed", "still holds the values in plain text",
		"qcoffer ls --vault " + f.vault,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "had not seen") {
		t.Errorf("a first look was said for a vault with no secrets:\n%s", out)
	}
	// No value is printed anywhere.
	for _, text := range []string{"test-value", "test value", "BEGIN", "NOT_EXPANDED"} {
		if strings.Contains(out+errOut, text) {
			t.Errorf("the output holds %q", text)
		}
	}
	// Everything came out as the file says.
	want := map[string]string{
		"TEST_NAME_ONE":     "test-value-one",
		"TEST_NAME_TWO":     "test value two",
		"TEST_NAME_KEY":     "-----BEGIN TEST KEY-----\ntest-value-not-a-real-key\n-----END TEST KEY-----",
		"TEST_NAME_LITERAL": "test-value\\nfour $NOT_EXPANDED",
	}
	for name, value := range want {
		if got := f.open(t, name); string(got.Value) != value {
			t.Errorf("%s came back as %q", name, got.Value)
		}
	}
	code, lsOut, lsErr := f.ls(t)
	if code != 0 || lsErr != "" || strings.Count(lsOut, "TEST_NAME_") != 4 {
		t.Errorf("ls: exit %d: %q %q", code, lsOut, lsErr)
	}
	if f.itemCount(t) != 4 || len(f.seenFiles(t)) != 4 {
		t.Errorf("%d items, %d remembered", f.itemCount(t), len(f.seenFiles(t)))
	}
	requireNoPlaintext(t, f, "after import")
	// The file was not changed or removed.
	if b, err := os.ReadFile(file); err != nil || string(b) != fakeEnv() { //nolint:gosec // the test's own file
		t.Errorf("the file was changed: %v", err)
	}
}

func TestImportReadsTheStandardInput(t *testing.T) {
	f := readyVault(t, "")
	args := append([]string{"import", "-"}, f.vaultArgs()...)
	code, out, errOut := runWithInput(t, strings.NewReader("TEST_NAME_ONE=test-value-one\n"), args...)
	if code != 0 || errOut != "" || !strings.Contains(out, "Imported 1 secret from the standard input") || strings.Contains(out, "plain text") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if got := f.open(t, "TEST_NAME_ONE"); string(got.Value) != "test-value-one" {
		t.Errorf("came back as %q", got.Value)
	}
}

func TestImportRefusesATerminalAsTheStandardInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no terminal device to open here")
	}
	dev, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer dev.Close() //nolint:errcheck // read only
	f := readyVault(t, "")
	code, out, errOut := runWithInput(t, dev, append([]string{"import", "-"}, f.vaultArgs()...)...)
	if code != 1 || !strings.Contains(errOut, "is a terminal") || out != "" {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
}

// Whatever is wrong, nothing is added and what this computer remembers does not
// change, and the message says the line and holds nothing from the file.
func TestImportRefusesAWholeFileAndSaysTheLine(t *testing.T) {
	cases := map[string]struct {
		file string
		want string
	}{
		"a name twice":           {"TEST_NAME_A=test-value-a\nTEST_NAME_B=test-value-b\nTEST_NAME_A=test-value-c\n", "line 3: the name was given already on line 1"},
		"an open quote":          {"TEST_NAME_A=test-value-a\nTEST_NAME_B=\"test-value-b\nTEST_NAME_C=test-value-c\n", "line 2: a quote is opened here and never closed"},
		"an escape":              {"TEST_NAME_A=\"test-value-a\\q\"\n", "line 1: a backslash in double quotes"},
		"text after a quote":     {"TEST_NAME_A='test-value-a' test-value-b\n", "line 1: there is something after the closing quote"},
		"no equals sign":         {"TEST_NAME_A=test-value-a\ntest-value-b\n", "line 2: there is no equals sign"},
		"not text":               {"TEST_NAME_A=test-value-a\x00\n", "line 1: the file holds a zero byte"},
		"not UTF-8":              {"TEST_NAME_A=test-value-a\n\xff\n", "line 2: the file is not valid UTF-8 text"},
		"a bare carriage return": {"TEST_NAME_A=test-value-a\rTEST_NAME_B=b\n", "line 1: a carriage return that is not part of a line end"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := readyVault(t, "")
			f.add(t, "TEST_NAME_EXISTING", "test-value-existing")
			before, seenBefore := f.itemCount(t), len(f.seenFiles(t))
			file := writeEnv(t, c.file)
			code, out, errOut := f.importFile(t, file)
			if code != 1 || out != "" || !strings.Contains(errOut, file+": "+c.want[:strings.Index(c.want, ":")+1]) ||
				!strings.Contains(errOut, c.want) || !strings.Contains(errOut, "Nothing was imported.") {
				t.Fatalf("exit %d: %q %q", code, out, errOut)
			}
			for _, text := range []string{"test-value", "TEST_NAME_A", "TEST_NAME_B"} {
				if strings.Contains(errOut, text) {
					t.Errorf("the message repeats the file: %q", errOut)
				}
			}
			if f.itemCount(t) != before || len(f.seenFiles(t)) != seenBefore {
				t.Error("the vault or the memory changed")
			}
		})
	}
}

func TestImportRefusesNamesTheVaultUsesAndAddsNone(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_B", "test-value-old-b")
	f.add(t, "TEST_NAME_D", "test-value-old-d")
	before := f.itemCount(t)
	file := writeEnv(t, "TEST_NAME_A=test-value-a\nTEST_NAME_B=test-value-b\n\nTEST_NAME_C=test-value-c\nTEST_NAME_D=test-value-d\n")
	code, out, errOut := f.importFile(t, file)
	if code != 1 || out != "" || !strings.Contains(errOut, "these names are in the vault already: TEST_NAME_B (line 2), TEST_NAME_D (line 5)") ||
		!strings.Contains(errOut, "Nothing was imported.") || !strings.Contains(errOut, "qcoffer rm") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before {
		t.Error("something was added")
	}
	if got := f.open(t, "TEST_NAME_B"); string(got.Value) != "test-value-old-b" {
		t.Errorf("the old secret changed: %q", got.Value)
	}
	// After the old ones are removed the same file goes in.
	for _, n := range []string{"TEST_NAME_B", "TEST_NAME_D"} {
		if code, _, errOut := f.rm(t, n); code != 0 {
			t.Fatal(errOut)
		}
	}
	if code, out, errOut := f.importFile(t, file); code != 0 {
		t.Fatalf("after the removals: exit %d: %q %q", code, out, errOut)
	}
}

func TestImportSkipsNamesWithNoValueAndSaysSo(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=test-value-a\nTEST_NAME_EMPTY=\nTEST_NAME_QUOTED=''\nTEST_NAME_B=test-value-b\n"))
	if code != 0 || errOut != "" || !strings.Contains(out, "Imported 2 secrets") ||
		!strings.Contains(out, "Skipped, with no value: TEST_NAME_EMPTY (line 2), TEST_NAME_QUOTED (line 3)") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 2 {
		t.Errorf("%d items", f.itemCount(t))
	}
	// A file with nothing but those has nothing to import.
	before := f.itemCount(t)
	code, out, errOut = f.importFile(t, writeEnv(t, "# nothing\nTEST_NAME_X=\n"))
	if code != 1 || out != "" || !strings.Contains(errOut, "holds no value to import") || !strings.Contains(errOut, "TEST_NAME_X (line 2)") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if code, _, errOut := f.importFile(t, writeEnv(t, "")); code != 1 || !strings.Contains(errOut, "holds no value to import") {
		t.Errorf("an empty file: exit %d: %q", code, errOut)
	}
	if f.itemCount(t) != before {
		t.Error("something was added")
	}
}

func TestImportIsHeldToTheSettingsLimits(t *testing.T) {
	t.Run("the size of the file", func(t *testing.T) {
		f := readyVault(t, "[limits]\nmax_import_bytes = 1024\n")
		line := "TEST_NAME_A=" + strings.Repeat("v", 1024-len("TEST_NAME_A=")-1) + "\n"
		if len(line) != 1024 {
			t.Fatal(len(line))
		}
		if code, out, errOut := f.importFile(t, writeEnv(t, line)); code != 0 {
			t.Fatalf("a file of exactly the limit: exit %d: %q %q", code, out, errOut)
		}
		code, out, errOut := f.importFile(t, writeEnv(t, "#"+line))
		if code != 1 || out != "" || !strings.Contains(errOut, "larger than limits.max_import_bytes (1024 bytes)") {
			t.Errorf("one byte more: exit %d: %q %q", code, out, errOut)
		}
		if f.itemCount(t) != 1 {
			t.Errorf("%d items", f.itemCount(t))
		}
	})
	t.Run("the number of names", func(t *testing.T) {
		f := readyVault(t, "[limits]\nmax_import_secrets = 2\n")
		code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\nTEST_NAME_B=b\nTEST_NAME_C=c\n"))
		if code != 1 || out != "" || !strings.Contains(errOut, "line 3: the file gives more names than limits.max_import_secrets") {
			t.Errorf("three names: exit %d: %q %q", code, out, errOut)
		}
		if f.itemCount(t) != 0 {
			t.Error("something was added")
		}
		if code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\nTEST_NAME_B=b\n")); code != 0 {
			t.Errorf("two names: exit %d: %q %q", code, out, errOut)
		}
	})
	t.Run("the size of a value", func(t *testing.T) {
		f := readyVault(t, "[limits]\nmax_secret_bytes = 32\n")
		code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\nTEST_NAME_B="+strings.Repeat("v", 33)+"\n"))
		if code != 1 || out != "" || !strings.Contains(errOut, "line 2: the value is longer than limits.max_secret_bytes") {
			t.Errorf("a value over the limit: exit %d: %q %q", code, out, errOut)
		}
		if code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_B="+strings.Repeat("v", 32)+"\n")); code != 0 {
			t.Errorf("a value of exactly the limit: exit %d: %q %q", code, out, errOut)
		}
	})
}

func TestAnEndlessInputToImportIsStopped(t *testing.T) {
	f := readyVault(t, "")
	in := &neverEndingInput{}
	code, out, errOut := runWithInput(t, in, append([]string{"import", "-"}, f.vaultArgs()...)...)
	if code != 1 || out != "" || !strings.Contains(errOut, "larger than limits.max_import_bytes") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if in.read > 2<<20 {
		t.Errorf("%d bytes were read from an input that never ends", in.read)
	}
}

func TestAnInputThatBreaksImportsNothing(t *testing.T) {
	f := readyVault(t, "")
	code, out, errOut := runWithInput(t, &brokenInput{}, append([]string{"import", "-"}, f.vaultArgs()...)...)
	if code != 1 || out != "" || !strings.Contains(errOut, "could not be read") || strings.Contains(errOut, "test-value") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 0 {
		t.Error("an item was stored")
	}
}

// The file is looked at before any key is asked for, so a mistake in it is
// found even where the keys cannot be opened.
func TestImportChecksTheFileBeforeTheKeys(t *testing.T) {
	f := readyVault(t, "")
	gone := filepath.Join(t.TempDir(), "no-owner-keys-here")
	args := []string{"--vault", f.vault, "--keys-dir", gone, "--config", f.config}
	for name, c := range map[string]struct{ file, want string }{
		"a file that is not there": {filepath.Join(t.TempDir(), "missing.env"), "could not be opened"},
		"a folder":                 {t.TempDir(), "is not a file that can be imported"},
		"a bad file":               {writeEnv(t, "TEST_NAME_A=\"never closed"), "a quote is opened here"},
		"nothing in it":            {writeEnv(t, "# nothing\n"), "holds no value to import"},
	} {
		code, out, errOut := runWithInput(t, strings.NewReader(""), append([]string{"import", c.file}, args...)...)
		if code != 1 || out != "" || !strings.Contains(errOut, c.want) || strings.Contains(errOut, "owner keys") {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	// A good file reaches the keys, and the keys folder that is not there is said.
	code, _, errOut := runWithInput(t, strings.NewReader(""), append([]string{"import", writeEnv(t, "TEST_NAME_A=a\n")}, args...)...)
	if code != 1 || !strings.Contains(errOut, gone) {
		t.Errorf("exit %d: %q", code, errOut)
	}
}

func TestImportNeedsTheOwnersVault(t *testing.T) {
	f := readyVault(t, "")
	missing := filepath.Join(t.TempDir(), "no-vault.db")
	code, _, errOut := runWithInput(t, strings.NewReader(""), "import", writeEnv(t, "TEST_NAME_A=a\n"), "--vault", missing, "--keys-dir", f.keys, "--config", f.config)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") {
		t.Errorf("exit %d: %q", code, errOut)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("a vault was made")
	}
}

// A vault that holds a secret that cannot be read takes nothing new.
func TestImportIntoAVaultThatShowsAProblemAddsNothing(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_OLD", "test-value-old")
	id := f.open(t, "TEST_NAME_OLD").ID
	f.removeItem(t, id) // the vault no longer shows what this computer has seen
	code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\n"))
	if code != 1 || out != "" || !strings.Contains(errOut, "Nothing was imported.") || !strings.Contains(errOut, "qcoffer ls --vault "+f.vault) {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 0 {
		t.Error("something was added")
	}
}

// A computer that cannot write down what the vault shows takes nothing new into
// it, and does not say it imported anything.
func TestImportThatFailsBeforeTheSecretsAreMadeDoesNotSayItImported(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_FIRST", "test-value-first")
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	// An empty memory that cannot be written: the list that an import starts with
	// has a secret to write down, and cannot.
	if err := os.Mkdir(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed
	before := f.itemCount(t)
	code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\n"))
	if code != 1 || out != "" || !strings.Contains(errOut, "could not write down what the vault shows") ||
		strings.Contains(errOut, "were kept in the vault") || !strings.Contains(errOut, "Nothing was imported.") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before {
		t.Error("something was added")
	}
}

// The wording of the errors of a session, with the line of the file.
func TestImportWordsTheErrorsOfASessionWithTheLine(t *testing.T) {
	parsed, err := secrets.ParseDotenv([]byte("# c\nTEST_NAME_A=a\n\nTEST_NAME_B=b\nTEST_NAME_C=c\n"), secrets.DotenvLimits{MaxValue: 10, MaxEntries: 10})
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("test-cause")
	got := importProblem(&secrets.ItemError{Index: 1, Err: cause}, parsed, ".env", "vault.db")
	if got != ".env: line 4: test-cause\nNothing was imported." {
		t.Errorf("an error about one secret: %q", got)
	}
	got = importProblem(&secrets.ItemError{Index: 0, Err: cause}, parsed, "-", "vault.db")
	if got != "the standard input: line 2: test-cause\nNothing was imported." {
		t.Errorf("from the standard input: %q", got)
	}
	// An index that is not in the list is not trusted: the error is said without a line.
	for _, i := range []int{-1, 3, 100} {
		got = importProblem(&secrets.ItemError{Index: i, Err: cause}, parsed, ".env", "vault.db")
		if strings.Contains(got, "line") || !strings.Contains(got, "test-cause") || !strings.HasSuffix(got, "Nothing was imported.") {
			t.Errorf("index %d: %q", i, got)
		}
	}
	got = importProblem(&secrets.NamesUsedError{Indexes: []int{0, 2}}, parsed, ".env", "vault.db")
	if !strings.Contains(got, "TEST_NAME_A (line 2), TEST_NAME_C (line 5)") {
		t.Errorf("names that are used: %q", got)
	}
	got = importProblem(secrets.ErrVaultUnreadable, parsed, ".env", "vault.db")
	if !strings.Contains(got, `Run "qcoffer ls --vault vault.db"`) || !strings.HasSuffix(got, "Nothing was imported.") {
		t.Errorf("a vault that cannot be read: %q", got)
	}
}

func TestImportThatCannotBeWrittenDownIsStillReportedAsKept(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that its owner cannot write to")
	}
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_FIRST", "test-value-first")
	if code, _, errOut := f.ls(t); code != 0 {
		t.Fatal(errOut)
	}
	if err := os.Chmod(f.seenDir(), 0o500); err != nil { //nolint:gosec // a folder that cannot be written to, for the test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.seenDir(), 0o700) }) //nolint:gosec // so that the folder can be removed
	before := f.itemCount(t)
	code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=test-value-a\nTEST_NAME_B=test-value-b\n"))
	if code != 1 || !strings.Contains(out, "Imported 2 secrets") || !strings.Contains(errOut, "were kept in the vault, but") ||
		!strings.Contains(errOut, "could not write down what the vault shows") || !strings.Contains(errOut, `"seen" folder`) {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != before+2 {
		t.Error("the secrets were not kept")
	}
}

func TestImportSaysAFirstLookLikeTheOtherCommands(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_FIRST", "test-value-first")
	if code, _, errOut := f.seenCmd(t, "forget", "--vault", f.vault); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := f.importFile(t, writeEnv(t, "TEST_NAME_A=a\n"))
	if code != 0 || errOut != "" || !strings.Contains(out, "This computer had not seen this vault's secrets before") {
		t.Errorf("exit %d: %q %q", code, out, errOut)
	}
}

func TestHelpAndMistakesOfImport(t *testing.T) {
	f := readyVault(t, "")
	file := writeEnv(t, "TEST_NAME_A=a\n")
	for name, args := range map[string][]string{
		"no file":             {"import", "--vault", f.vault},
		"no vault":            {"import", file},
		"two files":           {"import", file, file, "--vault", f.vault},
		"a flag that is none": {"import", file, "--vault", f.vault, "--value", "x"},
	} {
		code, out, errOut := runWithInput(t, strings.NewReader(""), args...)
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("%s: exit %d: %q %q", name, code, out, errOut)
		}
	}
	code, out, errOut := runWithInput(t, strings.NewReader(""), "import", "-h")
	if code != 0 || out != "" || !strings.Contains(errOut, "all or none") || !strings.Contains(errOut, "limits.max_import_bytes") {
		t.Errorf("-h: exit %d: %q %q", code, out, errOut)
	}
	code, out, _ = runWithInput(t, strings.NewReader(""), "help")
	if code != 0 || !strings.Contains(out, "import ") {
		t.Errorf("help does not list import: %q", out)
	}
	if f.itemCount(t) != 0 {
		t.Error("a mistake in the command line stored something")
	}
}

func TestImportFlagsMayComeBeforeOrAfterTheFile(t *testing.T) {
	f := readyVault(t, "")
	file := writeEnv(t, "TEST_NAME_A=a\nTEST_NAME_B=b\n")
	// The flags after the file, then before it.
	if code, out, errOut := runWithInput(t, strings.NewReader(""), append([]string{"import", file}, f.vaultArgs()...)...); code != 0 {
		t.Fatalf("flags after: exit %d: %q %q", code, out, errOut)
	}
	other := writeEnv(t, "TEST_NAME_C=c\n")
	if code, out, errOut := runWithInput(t, strings.NewReader(""), append(append([]string{"import"}, f.vaultArgs()...), other)...); code != 0 {
		t.Fatalf("flags before: exit %d: %q %q", code, out, errOut)
	}
	if f.itemCount(t) != 3 {
		t.Errorf("%d items", f.itemCount(t))
	}
}

// A secret never reaches the output, whatever goes wrong.
func TestNoImportMessageHoldsAValue(t *testing.T) {
	f := readyVault(t, "")
	f.add(t, "TEST_NAME_USED", "test-value-used")
	var all bytes.Buffer
	for _, content := range []string{
		"TEST_NAME_USED=test-value-x\n",
		"TEST_NAME_A=test-value-a\nTEST_NAME_A=test-value-b\n",
		"TEST_NAME_A=\"test-value-a",
		"TEST_NAME_A=test-value-a\x00",
		"TEST_NAME_A=" + strings.Repeat("test-value-", 10000) + "\n",
	} {
		code, out, errOut := f.importFile(t, writeEnv(t, content))
		if code != 1 {
			t.Errorf("exit %d for %q", code, content[:min(len(content), 30)])
		}
		all.WriteString(out + errOut)
	}
	if strings.Contains(all.String(), "test-value") {
		t.Errorf("a message holds a value:\n%s", all.String())
	}
}
