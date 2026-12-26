package server

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/settings"
)

var stateNow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func unixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not mean anything on Windows")
	}
}

func newState(t *testing.T) (dir string, st *State) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "server")
	st, err := LoadState(dir, settings.Default(), stateNow)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	t.Cleanup(st.Close)
	return dir, st
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a path the test made
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheFirstStartMakesKeysAndTheNextOnesKeepThem(t *testing.T) {
	dir, st := newState(t)
	if !st.New {
		t.Fatal("the first start did not say it made the keys")
	}
	if unixOnlyOK() {
		for name, want := range map[string]os.FileMode{SigningKeyFile: 0o600, TLSKeyFile: 0o600, SigningPublicFile: 0o644, TLSCertFile: 0o644} {
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want mode %o", name, info, err, want)
			}
		}
		if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
			t.Errorf("the folder has mode %o, want 700", info.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 4 {
		t.Fatalf("%d files in the folder, want the four of the server", len(entries))
	}

	pubBefore := readFile(t, filepath.Join(dir, SigningPublicFile))
	certBefore := readFile(t, filepath.Join(dir, TLSCertFile))
	keyBefore := readFile(t, filepath.Join(dir, SigningKeyFile))
	again, err := LoadState(dir, settings.Default(), stateNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.New {
		t.Fatal("the second start said it made new keys")
	}
	if again.Signing.VerifyingKey() != st.Signing.VerifyingKey() || again.TLSKey.VerifyingKey() != st.TLSKey.VerifyingKey() {
		t.Fatal("a later start has other keys")
	}
	if !bytes.Equal(again.Certificate.Certificate[0], st.Certificate.Certificate[0]) {
		t.Fatal("a later start made another certificate")
	}
	for name, before := range map[string][]byte{SigningPublicFile: pubBefore, TLSCertFile: certBefore, SigningKeyFile: keyBefore} {
		if !bytes.Equal(readFile(t, filepath.Join(dir, name)), before) {
			t.Errorf("%s changed on the second start", name)
		}
	}
}

func unixOnlyOK() bool { return runtime.GOOS != "windows" }

func TestTheTwoKeysAreDifferentAndOnlyThePublicHalvesAreWrittenAsText(t *testing.T) {
	dir, st := newState(t)
	if st.Signing.VerifyingKey() == st.TLSKey.VerifyingKey() {
		t.Fatal("the signing key and the TLS key are the same key")
	}
	pubText := string(readFile(t, filepath.Join(dir, SigningPublicFile)))
	parsed, err := crypto.ParseVerifyingKeyText(strings.TrimSpace(pubText))
	if err != nil || parsed != st.Signing.VerifyingKey() {
		t.Fatalf("the public file does not hold the signing key's public half: %v", err)
	}
	// What `qcoffer audit verify` reads.
	if !strings.HasSuffix(pubText, "\n") || strings.Count(pubText, "\n") != 1 {
		t.Fatalf("the public file is not one line: %q", pubText)
	}
	for _, name := range []string{SigningKeyFile, TLSKeyFile} {
		seed := readFile(t, filepath.Join(dir, name))
		if len(seed) != crypto.SigningKeySize {
			t.Fatalf("%s is %d bytes", name, len(seed))
		}
		for _, public := range []string{SigningPublicFile, TLSCertFile} {
			if bytes.Contains(readFile(t, filepath.Join(dir, public)), seed[2:]) {
				t.Errorf("%s holds the private key of %s", public, name)
			}
		}
	}
	block, rest := pem.Decode(readFile(t, filepath.Join(dir, TLSCertFile)))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("the certificate file is not one PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotBefore.Equal(stateNow.Add(-time.Minute)) || !leaf.NotAfter.Equal(stateNow.Add(-time.Minute).Add(365*24*time.Hour)) {
		t.Fatalf("valid %v to %v", leaf.NotBefore, leaf.NotAfter)
	}
	if got := strings.Join(leaf.DNSNames, ","); got != "localhost" || len(leaf.IPAddresses) != 2 {
		t.Fatalf("names %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
}

func TestAFileOthersCanReadIsMadePrivate(t *testing.T) {
	unixOnly(t)
	dir, st := newState(t)
	st.Close()
	for _, name := range []string{SigningKeyFile, TLSKeyFile} {
		if err := os.Chmod(filepath.Join(dir, name), 0o644); err != nil { //nolint:gosec // loosened on purpose
			t.Fatal(err)
		}
	}
	again, err := LoadState(dir, settings.Default(), stateNow)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	for _, name := range []string{SigningKeyFile, TLSKeyFile} {
		if info, _ := os.Stat(filepath.Join(dir, name)); info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is still open to others: %o", name, info.Mode().Perm())
		}
	}
}

func TestAFolderOthersCanOpenIsRefused(t *testing.T) {
	unixOnly(t)
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // the test makes an open folder on purpose
		t.Fatal(err)
	}
	if _, err := LoadState(dir, settings.Default(), stateNow); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("keys were written into a folder others can open")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(file, settings.Default(), stateNow); err == nil {
		t.Fatal("a file was used as the folder")
	}
	if _, err := LoadState("", settings.Default(), stateNow); err == nil {
		t.Fatal("no folder was accepted")
	}
}

func TestADamagedKeyIsNeverReplaced(t *testing.T) {
	good := func(t *testing.T) (string, []byte) {
		dir, st := newState(t)
		st.Close()
		return dir, readFile(t, filepath.Join(dir, SigningKeyFile))
	}
	cases := map[string]func([]byte) []byte{
		"too short":       func(b []byte) []byte { return b[:len(b)-1] },
		"too long":        func(b []byte) []byte { return append(append([]byte(nil), b...), 0) },
		"empty":           func([]byte) []byte { return nil },
		"all zero":        func(b []byte) []byte { return append(append([]byte(nil), b[:2]...), make([]byte, len(b)-2)...) },
		"wrong format":    func(b []byte) []byte { c := append([]byte(nil), b...); c[0] = 9; return c },
		"wrong algorithm": func(b []byte) []byte { c := append([]byte(nil), b...); c[1] = 9; return c },
		"text":            func([]byte) []byte { return []byte("test-value-not-a-real-secret") },
	}
	for _, name := range []string{SigningKeyFile, TLSKeyFile} {
		for what, damage := range cases {
			t.Run(name+" "+what, func(t *testing.T) {
				dir, _ := good(t)
				path := filepath.Join(dir, name)
				bad := damage(readFile(t, path))
				if err := os.WriteFile(path, bad, 0o600); err != nil {
					t.Fatal(err)
				}
				_, err := LoadState(dir, settings.Default(), stateNow)
				if err == nil || !strings.Contains(err.Error(), name) {
					t.Fatalf("got %v", err)
				}
				if strings.Contains(err.Error(), "test-value") {
					t.Fatal("the error repeats the file")
				}
				if !bytes.Equal(readFile(t, path), bad) {
					t.Fatal("the damaged key was replaced")
				}
			})
		}
	}
}

func TestAKeyThatIsMissingIsNotMadeAgainWhileWhatWasMadeForItIsHere(t *testing.T) {
	for name, tc := range map[string]struct{ remove, keep string }{
		"signing key": {SigningKeyFile, SigningPublicFile},
		"TLS key":     {TLSKeyFile, TLSCertFile},
	} {
		t.Run(name, func(t *testing.T) {
			dir, st := newState(t)
			st.Close()
			if err := os.Remove(filepath.Join(dir, tc.remove)); err != nil {
				t.Fatal(err)
			}
			_, err := LoadState(dir, settings.Default(), stateNow)
			if err == nil || !strings.Contains(err.Error(), tc.remove) || !strings.Contains(err.Error(), "restore") {
				t.Fatalf("got %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, tc.remove)); err == nil {
				t.Fatal("a new key was made in place of the lost one")
			}
		})
	}
}

func TestAMissingCertificateIsMadeAgainForTheSameKey(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	if err := os.Remove(filepath.Join(dir, TLSCertFile)); err != nil {
		t.Fatal(err)
	}
	again, err := LoadState(dir, settings.Default(), stateNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.New || again.TLSKey.VerifyingKey() != st.TLSKey.VerifyingKey() {
		t.Fatal("the key changed")
	}
	if bytes.Equal(again.Certificate.Certificate[0], st.Certificate.Certificate[0]) {
		t.Fatal("the same bytes cannot be a new certificate")
	}
}

func TestACertificateThatIsNotForTheKeyIsRefusedAndKept(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	other := filepath.Join(t.TempDir(), "other")
	st2, err := LoadState(other, settings.Default(), stateNow)
	if err != nil {
		t.Fatal(err)
	}
	st2.Close()
	foreign := readFile(t, filepath.Join(other, TLSCertFile))
	cert := filepath.Join(dir, TLSCertFile)
	if err := os.WriteFile(cert, foreign, 0o644); err != nil { //nolint:gosec // public
		t.Fatal(err)
	}
	_, err = LoadState(dir, settings.Default(), stateNow)
	if err == nil || !strings.Contains(err.Error(), "not one this server made") {
		t.Fatalf("got %v", err)
	}
	if !bytes.Equal(readFile(t, cert), foreign) {
		t.Fatal("the certificate was replaced")
	}
}

func TestACertificateFileThatIsNotExactlyOneCertificateIsRefused(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	cert := filepath.Join(dir, TLSCertFile)
	good := readFile(t, cert)
	for name, content := range map[string][]byte{
		"empty":         nil,
		"text":          []byte("test-value-not-a-real-secret\n"),
		"two":           append(append([]byte(nil), good...), good...),
		"trailing text": append(append([]byte(nil), good...), "extra\n"...),
		"wrong block":   bytes.ReplaceAll(good, []byte("CERTIFICATE"), []byte("PRIVATE KEY")),
		"too large":     bytes.Repeat([]byte("a"), maxStateFile+1),
	} {
		if err := os.WriteFile(cert, content, 0o644); err != nil { //nolint:gosec // public
			t.Fatal(err)
		}
		if _, err := LoadState(dir, settings.Default(), stateNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if !bytes.Equal(readFile(t, cert), content) {
			t.Errorf("%s: the file was replaced", name)
		}
	}
}

func TestAnExpiredCertificateAndAWrongClockAreRefusedAndNothingIsReplaced(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	cert := readFile(t, filepath.Join(dir, TLSCertFile))
	for name, at := range map[string]time.Time{
		"after the end":    stateNow.Add(366 * 24 * time.Hour),
		"before the start": stateNow.Add(-2 * time.Minute),
		"far before":       stateNow.Add(-5 * 365 * 24 * time.Hour),
	} {
		_, err := LoadState(dir, settings.Default(), at)
		if err == nil || !strings.Contains(err.Error(), "expired or is not valid yet") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if !bytes.Equal(readFile(t, filepath.Join(dir, TLSCertFile)), cert) {
		t.Fatal("the certificate was replaced")
	}
}

func TestEveryNameInTheSettingsMustBeInTheCertificate(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	set := settings.Default()
	set.Server.Names = []string{"localhost", "vault.example.com", "192.0.2.10", "::ffff:127.0.0.1", "LOCALHOST"}
	_, err := LoadState(dir, set, stateNow)
	if err == nil || !strings.Contains(err.Error(), "vault.example.com, 192.0.2.10") || strings.Contains(err.Error(), "localhost,") {
		t.Fatalf("got %v", err)
	}
	// Fewer names than the certificate holds are fine; the spellings of one
	// address are one name.
	set.Server.Names = []string{"LOCALHOST", "::ffff:127.0.0.1", "::1"}
	again, err := LoadState(dir, set, stateNow)
	if err != nil {
		t.Fatalf("%v", err)
	}
	again.Close()
}

func TestANewServerOnOtherNamesAndALongerLifetime(t *testing.T) {
	set := settings.Default()
	set.Server.Names = []string{"vault.example.com", "192.0.2.10", "2001:db8::10"}
	set.Server.CertificateValidFor = settings.Duration(48 * time.Hour)
	st, err := LoadState(filepath.Join(t.TempDir(), "s"), set, stateNow)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	leaf := st.Certificate.Leaf
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "vault.example.com" || len(leaf.IPAddresses) != 2 {
		t.Fatalf("names %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if !leaf.NotAfter.Equal(stateNow.Add(-time.Minute).Add(48 * time.Hour)) {
		t.Fatalf("ends %v", leaf.NotAfter)
	}
	if got := hostsOf(st.Certificate); !got["vault.example.com"] || !got["192.0.2.10"] || !got["2001:db8::10"] || got["localhost"] {
		t.Fatalf("hosts %v", got)
	}
}

func TestThePublicKeyFileMustBeTheKeysOwn(t *testing.T) {
	dir, st := newState(t)
	st.Close()
	pub := filepath.Join(dir, SigningPublicFile)
	other, _ := crypto.NewSigningKey()
	foreign := []byte(other.VerifyingKey().String() + "\n")
	if err := os.WriteFile(pub, foreign, 0o644); err != nil { //nolint:gosec // public
		t.Fatal(err)
	}
	if _, err := LoadState(dir, settings.Default(), stateNow); err == nil || !strings.Contains(err.Error(), "nothing was overwritten") {
		t.Fatalf("got %v", err)
	}
	if !bytes.Equal(readFile(t, pub), foreign) {
		t.Fatal("the file was overwritten")
	}
}

func TestALinkOrAFolderInPlaceOfAKeyIsRefused(t *testing.T) {
	unixOnly(t)
	dir, st := newState(t)
	st.Close()
	key := filepath.Join(dir, SigningKeyFile)
	real := filepath.Join(t.TempDir(), "elsewhere.key")
	if err := os.Rename(key, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, key); err != nil {
		t.Skip("no links here")
	}
	if _, err := LoadState(dir, settings.Default(), stateNow); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("link: got %v", err)
	}
	_ = os.Remove(key)
	if err := os.Mkdir(key, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(dir, settings.Default(), stateNow); err == nil {
		t.Fatal("a folder in place of the key was accepted")
	}
}

func TestStartsThatRaceEndWithOneSetOfKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "server")
	const n = 8
	var wg sync.WaitGroup
	states := make([]*State, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			states[i], errs[i] = LoadState(dir, settings.Default(), stateNow)
		}()
	}
	wg.Wait()
	final, err := LoadState(dir, settings.Default(), stateNow)
	if err != nil {
		t.Fatalf("a start after the race: %v", err)
	}
	defer final.Close()
	won := 0
	for i := range n {
		if errs[i] != nil {
			if !strings.Contains(errs[i].Error(), "start it again") && !strings.Contains(errs[i].Error(), "not one this server made") && !strings.Contains(errs[i].Error(), "is not the public half") {
				t.Errorf("start %d failed in an unexpected way: %v", i, errs[i])
			}
			continue
		}
		won++
		if states[i].Signing.VerifyingKey() != final.Signing.VerifyingKey() || states[i].TLSKey.VerifyingKey() != final.TLSKey.VerifyingKey() {
			t.Errorf("start %d went on with keys that are not the ones on disk", i)
		}
		states[i].Close()
	}
	if won == 0 {
		t.Fatal("no start won")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 4 {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("files left behind: %v", names)
	}
}

func TestClosedStateCannotSign(t *testing.T) {
	_, st := newState(t)
	pub := st.Signing.VerifyingKey()
	st.Close()
	if _, err := crypto.Sign(st.Signing, crypto.PurposeAudit, []byte("x")); err == nil {
		t.Fatal("a closed state still signs")
	}
	if pub.IsZero() {
		t.Fatal("the public key went with it")
	}
	(*State)(nil).Close() // must not panic
}

func TestTheLimitsOfSettingsAndCryptoAreTheSame(t *testing.T) {
	names := make([]string, crypto.MaxCertificateNames)
	for i := range names {
		names[i] = "h" + string(rune('a'+i)) + ".example.com"
	}
	s := settings.Default()
	s.Server.Names = names
	if err := s.Validate(); err != nil {
		t.Fatalf("%d names, which crypto makes a certificate for: %v", len(names), err)
	}
	if _, err := LoadState(filepath.Join(t.TempDir(), "s"), s, stateNow); err != nil {
		t.Fatalf("the most names: %v", err)
	}
	s.Server.Names = append(names, "one-more.example.com")
	if err := s.Validate(); err == nil {
		t.Fatal("the settings accept more names than a certificate can hold")
	}
}

// Each file the server makes is flushed together with its folder: a power cut
// after the first entry of the audit log was signed must not take the key that
// signed it.
func TestEveryFileTheServerMakesIsFlushedWithItsFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "server")
	var mu sync.Mutex
	var flushed []string
	t.Cleanup(func() { files = privatefs.Ops{} })
	files = privatefs.Ops{SyncFolder: func(d string) error {
		mu.Lock()
		defer mu.Unlock()
		// The file that was just linked is in the folder when it is flushed (the
		// temporary name it was linked from may still be).
		entries, err := os.ReadDir(d)
		if err != nil {
			return err
		}
		n := 0
		for _, e := range entries {
			if !strings.Contains(e.Name(), ".tmp-") {
				n++
			}
		}
		flushed = append(flushed, strconv.Itoa(n))
		return privatefs.SyncFolder(d)
	}}
	st, err := LoadState(dir, settings.Default(), stateNow)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Four files are made (signing key, its public half, TLS key, certificate), each
	// followed by a flush that already sees it.
	if got := strings.Join(flushed, ","); got != "1,2,3,4" {
		t.Fatalf("the folder held %s files at the flushes, want 1,2,3,4", got)
	}
	// A start that makes nothing flushes nothing.
	flushed = nil
	again, err := LoadState(dir, settings.Default(), stateNow)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	if len(flushed) != 0 {
		t.Fatalf("a start that made nothing flushed %d times", len(flushed))
	}
}

func TestAFolderThatCannotBeFlushedStopsTheStartAndLeavesNoKeyBehind(t *testing.T) {
	for name, failAt := range map[string]int{"signing key": 1, "public half": 2, "TLS key": 3, "certificate": 4} {
		dir := filepath.Join(t.TempDir(), "server")
		calls := 0
		t.Cleanup(func() { files = privatefs.Ops{} })
		files = privatefs.Ops{SyncFolder: func(string) error {
			calls++
			if calls == failAt {
				return errors.New("the disk said no")
			}
			return nil
		}}
		st, err := LoadState(dir, settings.Default(), stateNow)
		if err == nil || !strings.Contains(err.Error(), "could not be made durable") {
			if st != nil {
				st.Close()
			}
			t.Errorf("%s: got %v", name, err)
			continue
		}
		// What was refused is not there, so a later start makes it again; files made
		// by the steps before are kept, because they were flushed.
		entries, _ := os.ReadDir(dir)
		if len(entries) != failAt-1 {
			t.Errorf("%s: %d files are left, want %d", name, len(entries), failAt-1)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Errorf("%s: a temporary file was left: %s", name, e.Name())
			}
		}
	}
}
