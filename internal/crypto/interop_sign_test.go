package crypto

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run the OpenSSL tool, a second implementation of ML-DSA that shares
// no code with Go, so that q-coffer's keys and signatures are known to be the
// standard ones: a signature made here is accepted there, and the other way
// round, with fresh randomness as well as deterministically. ML-DSA came to
// OpenSSL in version 3.5, so the tests skip when the tool is missing or older,
// unless QCOFFER_TEST_REQUIRE_OPENSSL_MLDSA is set, which turns a skip into a
// failure. CI does not set it: its OpenSSL is older. The pinned vectors in
// sign_vectors_test.go carry the same comparison in every run.
// `task test-interop` runs these tests.

const requireOpenSSLEnv = "QCOFFER_TEST_REQUIRE_OPENSSL_MLDSA"

type opensslTool struct{ path string }

func skipUnlessOpenSSLRequired(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(requireOpenSSLEnv) != "" {
		t.Fatalf("%s, but %s is set", reason, requireOpenSSLEnv)
	}
	t.Skip(reason)
}

// requireOpenSSLMLDSA finds an OpenSSL that can make ML-DSA-65 keys from a seed
// and sign and check with a context string, and skips the test otherwise.
func requireOpenSSLMLDSA(t *testing.T) opensslTool {
	t.Helper()
	path, err := exec.LookPath("openssl")
	if err != nil {
		skipUnlessOpenSSLRequired(t, "the openssl tool is not installed")
	}
	tool := opensslTool{path: path}
	out, err := tool.run(t, t.TempDir(), "list", "-signature-algorithms")
	if err != nil || !strings.Contains(out, "ML-DSA-65") {
		skipUnlessOpenSSLRequired(t, "this openssl does not know ML-DSA (version 3.5 or newer is needed)")
	}
	// A trial run of every command the tests use, on a key made from the fixed
	// counting seed, so that a build that knows ML-DSA but lacks one of the options
	// skips instead of failing.
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "probe.bin"), []byte("test-probe-message"))
	for _, step := range []struct {
		what string
		args []string
	}{
		{"make an ML-DSA-65 key from a seed", []string{"genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + hex.EncodeToString(countingSeed()), "-out", "probe.pem"}},
		{"write the public key as PEM", []string{"pkey", "-in", "probe.pem", "-pubout", "-out", "probe-pub.pem"}},
		{"write the public key as DER", []string{"pkey", "-in", "probe.pem", "-pubout", "-outform", "DER", "-out", "probe-pub.der"}},
		{"sign with a context string and fresh randomness", []string{"pkeyutl", "-sign", "-inkey", "probe.pem", "-rawin", "-in", "probe.bin", "-pkeyopt", "context-string:probe", "-pkeyopt", "deterministic:0", "-out", "probe.sig"}},
		{"sign with a context string, deterministically", []string{"pkeyutl", "-sign", "-inkey", "probe.pem", "-rawin", "-in", "probe.bin", "-pkeyopt", "context-string:probe", "-pkeyopt", "deterministic:1", "-out", "probe.sig"}},
		{"check a signature with a context string", []string{"pkeyutl", "-verify", "-pubin", "-inkey", "probe-pub.pem", "-rawin", "-in", "probe.bin", "-sigfile", "probe.sig", "-pkeyopt", "context-string:probe"}},
	} {
		if _, err := tool.run(t, dir, step.args...); err != nil {
			skipUnlessOpenSSLRequired(t, "this openssl cannot "+step.what)
		}
	}
	return tool
}

// run starts the tool in dir with a minimal environment and returns its combined
// output. It is never given a network address and needs no network.
func (o opensslTool) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.path, args...) //nolint:gosec // the openssl tool found on PATH, with arguments chosen by this test
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (o opensslTool) mustRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := o.run(t, dir, args...); err != nil {
		t.Fatalf("openssl %s failed: %v\n%s", args[0], err, out)
	}
}

func TestInteropOpenSSLAgreesAboutKeysAndSignatures(t *testing.T) {
	openssl := requireOpenSSLMLDSA(t)
	dir := t.TempDir()

	// The same seed is the same key in both programs. The seed of a throwaway key
	// is handed over in a temporary directory that the test removes.
	key := newTestSigningKey(t)
	exported := mustExport(t, key)
	openssl.mustRun(t, dir, "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:"+hex.EncodeToString(exported[headerLen:]), "-out", "key.pem")
	openssl.mustRun(t, dir, "pkey", "-in", "key.pem", "-pubout", "-out", "pub.pem")
	openssl.mustRun(t, dir, "pkey", "-in", "key.pem", "-pubout", "-outform", "DER", "-out", "pub.der")
	// A public key in DER is a short fixed header and then the raw key.
	if der := readFile(t, filepath.Join(dir, "pub.der")); !bytes.HasSuffix(der, key.VerifyingKey().Bytes()[headerLen:]) {
		t.Fatal("openssl made another public key from the same seed")
	}

	messages := map[string][]byte{
		"a record": signedRecord,
		"100 KB":   patterned(100_000),
	}
	for name, message := range messages {
		writeFile(t, filepath.Join(dir, "msg.bin"), message)
		for _, purpose := range allPurposes {
			context := purposeContexts[purpose]

			// Ours, checked by OpenSSL: good for the purpose's context and for no
			// other purpose's.
			ours := mustSign(t, key, purpose, message)
			writeFile(t, filepath.Join(dir, "ours.sig"), ours[headerLen:])
			verify := func(with string) error {
				_, err := openssl.run(t, dir, "pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "msg.bin",
					"-sigfile", "ours.sig", "-pkeyopt", "context-string:"+with)
				return err
			}
			if err := verify(context); err != nil {
				t.Fatalf("%s, %s: openssl refused a signature of ours: %v", name, purpose, err)
			}
			for _, other := range allPurposes {
				if other != purpose && verify(purposeContexts[other]) == nil {
					t.Fatalf("%s: openssl accepted a signature for %s with the context of %s", name, purpose, other)
				}
			}
			if verify("") == nil {
				t.Fatalf("%s, %s: openssl accepted our signature with no context", name, purpose)
			}

			// OpenSSL's, checked by us, made with fresh randomness and made
			// deterministically.
			for _, mode := range []string{"deterministic:0", "deterministic:1"} {
				openssl.mustRun(t, dir, "pkeyutl", "-sign", "-inkey", "key.pem", "-rawin", "-in", "msg.bin",
					"-pkeyopt", "context-string:"+context, "-pkeyopt", mode, "-out", "theirs.sig")
				theirs := append([]byte{formatV1, algMLDSA65}, readFile(t, filepath.Join(dir, "theirs.sig"))...)
				for _, other := range allPurposes {
					err := Verify(key.VerifyingKey(), other, message, theirs)
					switch {
					case other == purpose && err != nil:
						t.Fatalf("%s, %s (%s): a signature from openssl was refused: %v", name, purpose, mode, err)
					case other != purpose:
						wantError(t, name+": openssl's signature for "+purpose.String()+" checked for "+other.String(), err, ErrBadSignature)
					}
				}
			}
		}
	}
}
