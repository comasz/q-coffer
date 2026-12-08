package crypto

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run the standard age tool, so that q-coffer keys are known to work
// outside q-coffer: "decrypt without q-coffer" is a promise to the owner. They
// skip when the tool is not installed or is too old to know post-quantum keys,
// unless QCOFFER_TEST_REQUIRE_AGE is set, as it is in CI, where a missing tool
// must fail the run instead of letting the tests pass without running.
// `task test-interop` runs them.

const (
	interopMessage = "test-value-not-a-real-secret"
	requireAgeEnv  = "QCOFFER_TEST_REQUIRE_AGE"
)

type ageTools struct {
	age, keygen string
}

// skipUnlessRequired skips the test, or fails it when the age tool is required.
func skipUnlessRequired(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(requireAgeEnv) != "" {
		t.Fatalf("%s, but %s is set", reason, requireAgeEnv)
	}
	t.Skip(reason)
}

func requireAgeTools(t *testing.T) ageTools {
	t.Helper()
	age, err := exec.LookPath("age")
	if err != nil {
		skipUnlessRequired(t, "the age tool is not installed")
	}
	keygen, err := exec.LookPath("age-keygen")
	if err != nil {
		skipUnlessRequired(t, "age-keygen is not installed")
	}
	tools := ageTools{age: age, keygen: keygen}

	out, err := tools.run(t, t.TempDir(), nil, keygen, "-pq", "-o", "probe.txt")
	if err != nil {
		if strings.Contains(out, "not defined") {
			skipUnlessRequired(t, "this age tool is too old for post-quantum keys (version 1.3 or newer is needed)")
		}
		t.Fatalf("age-keygen -pq failed: %v\n%s", err, out)
	}
	return tools
}

// run starts a tool in dir with a minimal environment and returns its combined
// output. The tool is never given a network address and needs no network.
func (ageTools) run(t *testing.T, dir string, stdin []byte, tool string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...) //nolint:gosec // the age tool found on PATH, with fixed arguments chosen by this test
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (a ageTools) mustRun(t *testing.T, dir string, tool string, args ...string) string {
	t.Helper()
	out, err := a.run(t, dir, nil, tool, args...)
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", filepath.Base(tool), args[0], err, out)
	}
	return out
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a file this test wrote in its own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The age tool must accept q-coffer's public key as a recipient, and the
// identity file q-coffer writes as an identity, so that a message encrypted to
// the recipient is opened with plain "age -d".
func TestInteropAgeToolUsesQCofferKeys(t *testing.T) {
	tools := requireAgeTools(t)
	id := newTestIdentity(t)
	recipient := id.Recipient().String()

	file, err := id.ExportFile(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bare, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}

	for name, identityFile := range map[string][]byte{
		"identity file":          file,
		"bare key line":          append(bare, '\n'),
		"bare key without break": bare,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "key.txt"), identityFile)
			writeFile(t, filepath.Join(dir, "plain.txt"), []byte(interopMessage))

			tools.mustRun(t, dir, tools.age, "-r", recipient, "-o", "message.age", "plain.txt")
			tools.mustRun(t, dir, tools.age, "-d", "-i", "key.txt", "-o", "opened.txt", "message.age")

			if got := string(readFile(t, filepath.Join(dir, "opened.txt"))); got != interopMessage {
				t.Fatalf("the age tool opened %q", got)
			}
			if bytes.Contains(readFile(t, filepath.Join(dir, "message.age")), []byte(interopMessage)) {
				t.Fatal("the plaintext appears in the encrypted file")
			}
		})
	}

	t.Run("age-keygen -y gives back the same recipient", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "key.txt"), file)
		got := strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", "key.txt"))
		parsed, err := ParseRecipient(got)
		if err != nil || parsed != id.Recipient() {
			t.Fatalf("age-keygen -y printed a different recipient (parse error: %v)", err)
		}
	})
}

// q-coffer must read what age-keygen writes and derive the right public key from
// it, the same one the age tool derives.
func TestInteropQCofferReadsAgeKeygenKeys(t *testing.T) {
	tools := requireAgeTools(t)
	dir := t.TempDir()
	tools.mustRun(t, dir, tools.keygen, "-pq", "-o", "key.txt")
	keyFile := readFile(t, filepath.Join(dir, "key.txt"))

	id, err := ParseIdentity(keyFile)
	if err != nil {
		t.Fatalf("q-coffer cannot read an age-keygen -pq file: %v", err)
	}

	// The recipient we derive is the one age-keygen announced...
	var hint string
	for line := range strings.SplitSeq(string(keyFile), "\n") {
		if rest, ok := strings.CutPrefix(line, "# public key: "); ok {
			hint = rest
		}
	}
	if hint == "" {
		t.Fatal("age-keygen wrote no public key line")
	}
	if id.Recipient().String() != hint {
		t.Fatal("the recipient derived from the private key differs from the one age-keygen wrote")
	}

	// ...the one age-keygen -y derives...
	if got := strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", "key.txt")); got != id.Recipient().String() {
		t.Fatal("age-keygen -y derives a different recipient")
	}

	// ...and a message encrypted to it really opens with the original key file.
	writeFile(t, filepath.Join(dir, "plain.txt"), []byte(interopMessage))
	tools.mustRun(t, dir, tools.age, "-r", id.Recipient().String(), "-o", "message.age", "plain.txt")
	tools.mustRun(t, dir, tools.age, "-d", "-i", "key.txt", "-o", "opened.txt", "message.age")
	if got := string(readFile(t, filepath.Join(dir, "opened.txt"))); got != interopMessage {
		t.Fatalf("the age tool opened %q", got)
	}

	// q-coffer writes the same key back out as an identity the tool accepts.
	again, err := id.ExportFile(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "again.txt"), again)
	tools.mustRun(t, dir, tools.age, "-d", "-i", "again.txt", "-o", "opened-again.txt", "message.age")
	if got := string(readFile(t, filepath.Join(dir, "opened-again.txt"))); got != interopMessage {
		t.Fatalf("the age tool opened %q with the re-exported key", got)
	}
}

// A classic key that the age tool is happy with is one that q-coffer refuses.
func TestInteropQCofferRefusesClassicAgeKeygenKeys(t *testing.T) {
	tools := requireAgeTools(t)
	dir := t.TempDir()
	tools.mustRun(t, dir, tools.keygen, "-o", "classic.txt")
	keyFile := readFile(t, filepath.Join(dir, "classic.txt"))

	if _, err := ParseIdentity(keyFile); err != ErrClassicKey { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a classic age-keygen file: got %v, want ErrClassicKey", err)
	}
	recipient := strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", "classic.txt"))
	if _, err := ParseRecipient(recipient); err != ErrClassicKey { //nolint:errorlint // sentinel returned as is
		t.Fatalf("a classic age recipient: got %v, want ErrClassicKey", err)
	}
}
