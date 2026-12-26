package main

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/store"
)

// auditVault is a vault with a log of n entries and the server that wrote it.
type auditVault struct {
	path    string
	keyText string
	keyFile string
	key     *crypto.SigningKey
}

func newAuditVault(t *testing.T, n int) auditVault {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	ctx := context.Background()
	st, err := store.Open(ctx, path, store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	log, err := audit.New(st, key, func() time.Time { return time.Unix(1_700_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		var actor store.ID
		actor[0] = byte(i + 1) //nolint:gosec // small test numbers
		if _, err := log.Append(ctx, audit.Event{
			ActorKind: crypto.ActorAgent, Actor: actor, Action: audit.SecretUsedHTTP, Result: audit.OK, Host: "api.example.com",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	text := key.VerifyingKey().String()
	keyFile := filepath.Join(dir, "server.pub")
	if err := os.WriteFile(keyFile, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return auditVault{path: path, keyText: text, keyFile: keyFile, key: key}
}

func (v auditVault) tamper(t *testing.T, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+v.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // nothing is left to lose
	if _, err := db.ExecContext(context.Background(), query); err != nil {
		t.Fatal(err)
	}
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

var newestLine = regexp.MustCompile(`(?m)^Newest entry: (\S+)$`)

func TestAuditVerifyAcceptsAGoodLogAndPrintsTheHeadToKeep(t *testing.T) {
	v := newAuditVault(t, 3)
	code, out, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "checks out: 3 entries") || !strings.Contains(out, "could not tell whether newer entries were cut off") {
		t.Fatalf("output: %s", out)
	}
	m := newestLine.FindStringSubmatch(out)
	if m == nil || !strings.HasPrefix(m[1], "3:") {
		t.Fatalf("no head to keep in: %s", out)
	}
	if strings.Contains(out, v.keyText) {
		t.Fatal("the output repeats the key")
	}
	// It says which key it used, by the short fingerprint that goes on the
	// recovery kit, and not by the key.
	fp := keys.ShortFingerprint(v.key.VerifyingKey().Fingerprint())
	if !strings.Contains(out, "Server key checked with: "+fp+"\n") || !strings.Contains(out, "audit-log key on your recovery kit") {
		t.Fatalf("the check does not say which key it used: %s", out)
	}

	// With the head kept, the next check says it found the entry again.
	code, out, errOut = runCLI("audit", "verify", "--vault", v.path, "--server-key", v.keyText, "--head", m[1])
	if code != 0 || errOut != "" || !strings.Contains(out, "still contains the entry you kept") || strings.Contains(out, "could not tell") {
		t.Fatalf("exit %d: %s / %s", code, out, errOut)
	}
}

func TestAuditVerifyOnAnEmptyLogAndOneEntry(t *testing.T) {
	v := newAuditVault(t, 0)
	code, out, _ := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
	if code != 0 || !strings.Contains(out, "empty") || strings.Contains(out, "checked with") {
		t.Fatalf("exit %d: %s", code, out)
	}
	v = newAuditVault(t, 1)
	code, out, _ = runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
	if code != 0 || !strings.Contains(out, "1 entry,") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestAuditVerifyRefusesALogThatWasChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		damage string
		want   string
	}{
		"an entry changed":  {`UPDATE audit_entries SET result = 3 WHERE seq = 2`, "audit entry 2"},
		"an entry removed":  {`DELETE FROM audit_entries WHERE seq = 2`, "entry 2 is missing"},
		"the first removed": {`DELETE FROM audit_entries WHERE seq = 1`, "entry 1 is missing"},
	} {
		v := newAuditVault(t, 4)
		v.tamper(t, tc.damage)
		code, out, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
		if code != 1 || out != "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
		if !strings.Contains(errOut, "does not check out") || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Do not trust") {
			t.Errorf("%s: stderr: %s", name, errOut)
		}
	}
}

func TestAuditVerifyWithAnotherServersKeyRefusesTheLog(t *testing.T) {
	v := newAuditVault(t, 2)
	other := newAuditVault(t, 0)
	code, _, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key", other.keyText)
	if code != 1 || !strings.Contains(errOut, "does not check out") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if strings.Contains(errOut, other.keyText) || strings.Contains(errOut, v.keyText) {
		t.Fatal("the error repeats a key")
	}
}

func TestAuditVerifyWithAKeptHeadFindsACutLog(t *testing.T) {
	v := newAuditVault(t, 6)
	_, out, _ := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
	kept := newestLine.FindStringSubmatch(out)[1]
	v.tamper(t, `DELETE FROM audit_entries WHERE seq > 4`)

	// The log that is left is a good chain: without the head nothing is wrong.
	code, _, _ := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile)
	if code != 0 {
		t.Fatalf("a log cut at its end is a good chain, exit %d", code)
	}
	code, _, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile, "--head", kept)
	if code != 1 || !strings.Contains(errOut, "ends at entry 4") || !strings.Contains(errOut, "kept entry 6") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestAuditVerifyDoesNotMakeAVaultThatIsNotThere(t *testing.T) {
	dir := t.TempDir()
	v := newAuditVault(t, 0)
	missing := filepath.Join(dir, "none", "vault.db")
	code, _, errOut := runCLI("audit", "verify", "--vault", missing, "--server-key-file", v.keyFile)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Dir(missing)); err == nil {
		t.Fatal("a folder was made for a vault that was not there")
	}
	// A folder is no vault either.
	code, _, errOut = runCLI("audit", "verify", "--vault", dir, "--server-key-file", v.keyFile)
	if code != 1 || !strings.Contains(errOut, "there is no vault at") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// And a file that is not a vault is left alone.
	other := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(other, []byte("test-value-not-a-real-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("audit", "verify", "--vault", other, "--server-key-file", v.keyFile)
	if code != 1 || errOut == "" {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	b, _ := os.ReadFile(other) //nolint:gosec // a path the test made
	if string(b) != "test-value-not-a-real-secret\n" {
		t.Fatal("a file that is not a vault was changed")
	}
}

func TestAuditVerifyKeyInput(t *testing.T) {
	v := newAuditVault(t, 1)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// What is accepted: the key with a line break, with spaces, in a file or not.
	for name, args := range map[string][]string{
		"a file with a line break": {"--server-key-file", write("a", v.keyText+"\r\n")},
		"text with spaces":         {"--server-key", "  " + v.keyText + " "},
	} {
		if code, _, errOut := runCLI(append([]string{"audit", "verify", "--vault", v.path}, args...)...); code != 0 {
			t.Errorf("%s: exit %d: %s", name, code, errOut)
		}
	}
	// What is refused, without repeating it.
	secret := "test-value-not-a-real-secret"
	for name, args := range map[string][]string{
		"not a key":                {"--server-key", secret},
		"a cut key":                {"--server-key", v.keyText[:100]},
		"a key and more":           {"--server-key", v.keyText + secret},
		"a file that is not":       {"--server-key-file", write("b", secret)},
		"an empty file":            {"--server-key-file", write("c", "")},
		"a file too large":         {"--server-key-file", write("d", strings.Repeat("a", 9000))},
		"a file that is not there": {"--server-key-file", filepath.Join(dir, "nothing")},
	} {
		code, out, errOut := runCLI(append([]string{"audit", "verify", "--vault", v.path}, args...)...)
		if code != 1 || out != "" || errOut == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		if strings.Contains(errOut, secret) || strings.Contains(errOut, v.keyText[:60]) {
			t.Errorf("%s: the error repeats what it was given: %s", name, errOut)
		}
	}
}

func TestAuditVerifyUsageMistakes(t *testing.T) {
	v := newAuditVault(t, 1)
	base := []string{"audit", "verify", "--vault", v.path}
	for name, args := range map[string][]string{
		"no subcommand":    {"audit"},
		"unknown":          {"audit", "check"},
		"no vault":         {"audit", "verify", "--server-key", v.keyText},
		"no key":           base,
		"two keys":         append(base, "--server-key", v.keyText, "--server-key-file", v.keyFile),
		"a stray argument": append(base, "--server-key", v.keyText, "extra"),
		"an unknown flag":  append(base, "--server-key", v.keyText, "--fast"),
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "Usage") && !strings.Contains(errOut, "usage") && !strings.Contains(errOut, "flag provided") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	for name, head := range map[string]string{
		"not a head":        "latest",
		"a head of nothing": "0",
		"capital letters":   "3:" + strings.Repeat("A", 128),
	} {
		code, _, errOut := runCLI(append(base, "--server-key", v.keyText, "--head", head)...)
		if code != 1 || !strings.Contains(errOut, "--head") {
			t.Errorf("%s: exit %d: %s", name, code, errOut)
		}
	}
	if code, out, _ := runCLI("audit", "verify", "-h"); code != 0 && !strings.Contains(out, "Usage") {
		t.Errorf("help: exit %d", code)
	}
}

func TestAuditVerifyReadsTheSettingsFile(t *testing.T) {
	v := newAuditVault(t, 5)
	dir := t.TempDir()
	good := filepath.Join(dir, "good.toml")
	if err := os.WriteFile(good, []byte("[audit]\npage_size = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile, "--config", good); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	bad := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(bad, []byte("[audit]\npage_size = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("audit", "verify", "--vault", v.path, "--server-key-file", v.keyFile, "--config", bad)
	if code != 1 || !strings.Contains(errOut, "audit.page_size") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestAuditIsListedInTheHelp(t *testing.T) {
	_, out, _ := runCLI("help")
	if !strings.Contains(out, "audit") {
		t.Fatalf("help does not mention audit: %s", out)
	}
}
