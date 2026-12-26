package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/keychain"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"version", []string{"version"}, 0, "qcoffer " + version, ""},
		{"version flag", []string{"--version"}, 0, "qcoffer " + version, ""},
		{"help", []string{"help"}, 0, "Usage:", ""},
		{"no arguments", nil, 2, "", "Usage:"},
		{"unknown command", []string{"frobnicate"}, 2, "", `unknown command "frobnicate"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(tt.args, &out, &errOut); got != tt.wantCode {
				t.Fatalf("exit code = %d, want %d", got, tt.wantCode)
			}
			if !strings.Contains(out.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", out.String(), tt.wantStdout)
			}
			if !strings.Contains(errOut.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", errOut.String(), tt.wantStderr)
			}
		})
	}
}

// TestMain gives every test a computer with no keychain, so that none of them
// can reach a real one (the real adapter refuses inside a test binary anyway). A
// test that wants a keychain installs its own with useKeychain.
func TestMain(m *testing.M) {
	newKeychain = func(time.Duration) keychain.Keychain {
		none := keychaintest.New()
		none.Unavailable()
		return none
	}
	os.Exit(m.Run())
}
