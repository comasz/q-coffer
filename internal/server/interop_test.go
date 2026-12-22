package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This test connects to the server with the OpenSSL tool, a TLS implementation
// that shares no code with Go: the server's ML-DSA-65 certificate must verify
// there, the hybrid key exchange must be the one agreed, and a client that
// cannot do it must be refused. It needs OpenSSL 3.5 or newer and skips without
// it, unless QCOFFER_TEST_REQUIRE_OPENSSL_TLS is set, which turns the skip into
// a failure. `task test-interop` runs it.

const requireOpenSSLTLSEnv = "QCOFFER_TEST_REQUIRE_OPENSSL_TLS"

func skipOrFailOpenSSL(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(requireOpenSSLTLSEnv) != "" {
		t.Fatalf("%s, but %s is set", reason, requireOpenSSLTLSEnv)
	}
	t.Skip(reason)
}

func opensslOutput(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	path, err := exec.LookPath("openssl")
	if err != nil {
		skipOrFailOpenSSL(t, "the openssl tool is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // the openssl tool found on PATH, with arguments chosen by this test
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInteropOpenSSLClient(t *testing.T) {
	sigs, _ := opensslOutput(t, "", "list", "-tls-signature-algorithms")
	groups, _ := opensslOutput(t, "", "list", "-tls1_3", "-tls-groups")
	if !strings.Contains(sigs, "mldsa65") || !strings.Contains(groups, "X25519MLKEM768") {
		skipOrFailOpenSSL(t, "this openssl cannot do ML-DSA-65 in TLS and X25519MLKEM768 (version 3.5 or newer is needed)")
	}

	r := start(t, nil, nil)
	caFile := filepath.Join(t.TempDir(), "server.crt")
	if err := os.WriteFile(caFile, pemOf(r.cert.Certificate[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	connect := func(extra ...string) string {
		args := append([]string{"s_client", "-connect", r.addr, "-servername", "localhost", "-verify_hostname", "localhost", "-CAfile", caFile, "-verify_return_error"}, extra...)
		out, _ := opensslOutput(t, "", args...)
		return out
	}

	out := connect("-tls1_3", "-groups", "X25519MLKEM768")
	if !strings.Contains(out, "Negotiated TLS1.3 group: X25519MLKEM768") || !strings.Contains(out, "Verification: OK") || !strings.Contains(out, "mldsa65") {
		t.Fatalf("the hybrid client did not get what it should:\n%s", out)
	}

	for name, extra := range map[string][]string{
		"X25519 only":         {"-tls1_3", "-groups", "X25519"},
		"P-256 only":          {"-tls1_3", "-groups", "P-256"},
		"the other hybrid":    {"-tls1_3", "-groups", "SecP256r1MLKEM768"},
		"TLS 1.2":             {"-tls1_2"},
		"classical, any list": {"-tls1_3", "-groups", "X25519:P-256:P-384"},
	} {
		out := connect(extra...)
		// A refused connection ends in an alert and has no cipher; some versions
		// of the tool print "<NULL>" for the group, others print nothing.
		if strings.Contains(out, "Cipher is TLS_") || !strings.Contains(out, "alert") {
			t.Errorf("%s: the connection was not refused:\n%s", name, out)
		}
	}

	// The name check works on the other side too: a name the certificate does
	// not hold is refused by the client.
	args := []string{"s_client", "-connect", r.addr, "-servername", "localhost", "-verify_hostname", "evil.example.com", "-CAfile", caFile, "-verify_return_error", "-tls1_3", "-groups", "X25519MLKEM768"}
	if out, _ := opensslOutput(t, "", args...); strings.Contains(out, "Verification: OK") {
		t.Errorf("openssl accepted a name that is not in the certificate:\n%s", out)
	}
}
