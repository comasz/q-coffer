package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The point of an export: the age tool, with the recovery key off the kit and
// nothing of q-coffer, opens every file, exactly as the README says to. It skips
// when the age tool is missing or too old for post-quantum keys, unless
// QCOFFER_TEST_REQUIRE_AGE is set, as it is in CI.
func TestInteropAgeToolOpensAnExportWithTheRecoveryKey(t *testing.T) {
	skip := func(why string) {
		if os.Getenv("QCOFFER_TEST_REQUIRE_AGE") != "" {
			t.Fatalf("%s, but QCOFFER_TEST_REQUIRE_AGE is set", why)
		}
		t.Skip(why)
	}
	agePath, err := exec.LookPath("age")
	if err != nil {
		skip("the age tool is not installed")
	}
	f := readyVault(t, "")
	const multiline = "test-value-line-one\ntest-value-line-two\n"
	for name, value := range map[string]string{cliName: cliValue, "OTHER_NAME": multiline} {
		if code, _, errOut := f.add(t, name, value, "--exact"); code != 0 {
			t.Fatal(errOut)
		}
	}
	dir := filepath.Join(t.TempDir(), "export")
	if code, _, errOut := f.export(t, dir); code != 0 {
		t.Fatal(errOut)
	}
	// The key goes in a file, as the README says: the one line, and nothing else.
	work := t.TempDir()
	keyFile := filepath.Join(work, "recovery.key")
	if err := os.WriteFile(keyFile, append(f.recoveryKey(t), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	decrypt := func(file string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), agePath, "-d", "-i", keyFile, file) //nolint:gosec // the age tool on PATH, fixed arguments
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "unknown") || strings.Contains(string(out), "not defined") {
				skip("this age tool is too old for post-quantum keys")
			}
			t.Fatalf("the age tool could not open %s: %v\n%s", filepath.Base(file), err, out)
		}
		return string(out)
	}
	got := map[string]string{}
	for _, name := range namesIn(t, dir) {
		id, ok := strings.CutSuffix(name, ".age")
		if !ok || strings.HasSuffix(id, ".meta") {
			continue
		}
		value := decrypt(filepath.Join(dir, name))
		meta := decrypt(filepath.Join(dir, id+".meta.age"))
		for _, want := range []string{cliName, "OTHER_NAME"} {
			if strings.Contains(meta, `"name":"`+want+`"`) {
				got[want] = value
			}
		}
	}
	if len(got) != 2 || got[cliName] != cliValue || got["OTHER_NAME"] != multiline {
		t.Errorf("the age tool read: %q", got)
	}
	// The owner's own key, as the identity file that the age tool reads, opens them
	// as well. In a test the keys are plain files.
	ownerKey := filepath.Join(f.keys, "owner-identity.key")
	if _, err := os.Stat(ownerKey); err != nil {
		t.Fatalf("the owner's identity file is not there: %v", err)
	}
	var first string
	for _, name := range namesIn(t, dir) {
		if strings.HasSuffix(name, ".age") && !strings.HasSuffix(name, ".meta.age") {
			first = name
			break
		}
	}
	cmd := exec.CommandContext(t.Context(), agePath, "-d", "-i", ownerKey, filepath.Join(dir, first)) //nolint:gosec // the age tool on PATH, fixed arguments
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if out, err := cmd.CombinedOutput(); err != nil || len(out) == 0 {
		t.Errorf("the owner's key does not open an exported file: %v\n%s", err, out)
	}
}
