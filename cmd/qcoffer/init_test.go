package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/store"
	_ "modernc.org/sqlite" // the vault's driver, for the test that makes the vault refuse a write
)

// recoveryKeyIn finds the recovery key in a saved kit, the way a person reads it
// off the page.
var recoveryKeyIn = regexp.MustCompile(`AGE-SECRET-KEY-PQ-1[A-Z0-9]+`)

// initFiles holds the places one setup uses.
type initFiles struct {
	dir, vault, kit, keys, data, config string
}

func newInitFiles(t *testing.T, config string) initFiles {
	t.Helper()
	dir := t.TempDir()
	f := initFiles{
		dir: dir, vault: filepath.Join(dir, "vault.db"), kit: filepath.Join(dir, "recovery-kit.html"),
		keys: filepath.Join(dir, "owner"), data: filepath.Join(dir, "server"), config: filepath.Join(dir, "qcoffer.toml"),
	}
	if err := os.WriteFile(f.config, []byte("[server]\nlisten = \"127.0.0.1:0\"\n"+config), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f initFiles) args(extra ...string) []string {
	return append([]string{"init", "--vault", f.vault, "--kit", f.kit, "--keys-dir", f.keys, "--data-dir", f.data, "--config", f.config}, extra...)
}

func (f initFiles) serveFiles() serveFiles {
	return serveFiles{dir: f.dir, vault: f.vault, data: f.data, config: f.config}
}

// answers is what a person types once they have read the kit: it is given the
// recovery key from the saved file and returns the text to type.
type answers func(key string) string

// last gives the end of the key, n characters of it, as a person reads it off.
func last(n int) answers { return func(key string) string { return key[len(key)-n:] + "\n" } }

// typed is a terminal that stays silent until the kit has been written, and then
// types the answer. Setup writes the kit first and asks afterwards, and the test
// has to read the kit to know what to type, as a person would.
func typed(t *testing.T, kit string, a answers) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
			b, err := os.ReadFile(kit) //nolint:gosec // the test's own file
			if err != nil {
				continue
			}
			if key := recoveryKeyIn.FindString(string(b)); key != "" {
				_, _ = io.WriteString(pw, a(key))
				return
			}
		}
	}()
	t.Cleanup(func() { _ = pr.Close() })
	return pr
}

// setUp runs "qcoffer init" with a person who types what a gives.
func setUp(t *testing.T, f initFiles, a answers, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	return setUpWith(t, f.kit, f.args(extra...), typed(t, f.kit, a))
}

// setUpWith runs "qcoffer init" with these arguments and this terminal.
func setUpWith(t *testing.T, kit string, args []string, in io.Reader) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code = runWith(ctx, args, in, &out, &errOut)
	return code, out.String(), errOut.String()
}

// notAskedToPrint fails if a refused setup got as far as telling the owner about
// a kit: nobody should be asked to print one for a setup that cannot be kept.
func notAskedToPrint(t *testing.T, what, out string) {
	t.Helper()
	if strings.Contains(out, "recovery kit is in") || strings.Contains(out, "the last 4 characters") {
		t.Errorf("%s: the owner was asked about a kit for a setup that could not be kept:\n%s", what, out)
	}
}

func openVault(t *testing.T, f initFiles) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), f.vault, store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test's own temporary folder
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// requireNothingSetUp fails if a setup left anything behind in the vault, the
// keys folder or as a kit.
func requireNothingSetUp(t *testing.T, f initFiles, what string) {
	t.Helper()
	if exists(f.kit) {
		t.Errorf("%s: the kit file was left behind", what)
	}
	if entries, _ := os.ReadDir(f.keys); len(entries) != 0 {
		t.Errorf("%s: %d files were left in the owner's key folder", what, len(entries))
	}
	if !exists(f.vault) {
		return
	}
	st := openVault(t, f)
	for _, kind := range []store.KeyKind{store.KeyOwner, store.KeyRecovery, store.KeyBreakGlass} {
		if got, err := st.PublicKeys(context.Background(), kind); err != nil || len(got) != 0 {
			t.Errorf("%s: the vault holds %d keys of kind %d: %v", what, len(got), kind, err)
		}
	}
}

func TestInitSetsAVaultUpAndNeverPrintsAKey(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, last(4))
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	for _, want := range []string{"q-coffer is set up.", "the last 4 characters of the recovery key", "try 1 of 3", "That is right.", "split in two", "Print it, keep the paper offline"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}

	// The kit is on disk, private, and holds the key; the output never does.
	kit := fileText(t, f.kit)
	key := recoveryKeyIn.FindString(kit)
	if key == "" {
		t.Fatal("there is no recovery key on the kit")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(f.kit); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the kit file has mode %v: %v", fi.Mode().Perm(), err)
		}
	}
	dir, err := keys.OpenDir(f.keys)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := loadOwner(dir)
	if err != nil {
		t.Fatalf("the owner's keys cannot be loaded: %v", err)
	}
	defer owner.Destroy()
	ownerText, _ := owner.Identity.Export()
	seed, _ := owner.Signing.Export()
	serverSeed, err := os.ReadFile(filepath.Join(f.data, server.SigningKeyFile)) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	all := out + errOut
	for name, secret := range map[string]string{
		"the recovery key": key, "the owner's identity": string(ownerText),
		"the owner's signing seed": string(seed[2:]), "the server's signing seed": string(serverSeed[2:]),
	} {
		if strings.Contains(all, secret) {
			t.Errorf("the output holds %s", name)
		}
	}
	if strings.Contains(all, "AGE-SECRET-KEY") {
		t.Error("the output holds a private key")
	}

	// The vault: the three keys, matching the kit and the folder.
	ctx := context.Background()
	st := openVault(t, f)
	owners, err := st.PublicKeys(ctx, store.KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].Recipient != owner.Recipient() || owners[0].Signing != owner.VerifyingKey() {
		t.Fatalf("the vault's owner is not the saved owner: %v %v", owners, err)
	}
	recoveries, err := st.PublicKeys(ctx, store.KeyRecovery)
	if err != nil || len(recoveries) != 1 {
		t.Fatalf("recovery keys: %v %v", recoveries, err)
	}
	fromKit, err := crypto.ParseIdentity([]byte(key))
	if err != nil {
		t.Fatalf("the kit's key is not an identity: %v", err)
	}
	defer fromKit.Destroy()
	if fromKit.Recipient() != recoveries[0].Recipient {
		t.Error("the key on the kit is not the recovery key on record")
	}
	// The fingerprints printed are the ones on the kit and match the keys, each
	// under its own label.
	recoveryFP, ownerFP := keys.ShortFingerprint(recoveries[0].Recipient.Fingerprint()), keys.ShortFingerprint(owners[0].Signing.Fingerprint())
	for _, fp := range []string{recoveryFP, ownerFP} {
		if !strings.Contains(out, fp) || !strings.Contains(kit, fp) {
			t.Errorf("the fingerprint %q is not both on the screen and on the kit", fp)
		}
	}
	// The audit-log key's fingerprint is on the kit and on the screen too, taken
	// from the server's own public file, which is what the owner keeps elsewhere.
	pubText, err := os.ReadFile(filepath.Join(f.data, server.SigningPublicFile)) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := crypto.ParseVerifyingKeyText(strings.TrimSpace(string(pubText)))
	if err != nil {
		t.Fatal(err)
	}
	auditFP := keys.ShortFingerprint(serverKey.Fingerprint())
	if !strings.Contains(kit, "Audit-log key: "+auditFP) {
		t.Errorf("the kit does not hold the audit-log key's fingerprint %q", auditFP)
	}
	if !strings.Contains(out, "owner key "+ownerFP+", recovery key "+recoveryFP+", audit-log key "+auditFP) {
		t.Errorf("the fingerprints are not under their own labels:\n%s", out)
	}
	glass, err := st.PublicKeys(ctx, store.KeyBreakGlass)
	if err != nil || len(glass) != 1 {
		t.Fatalf("break-glass keys: %v %v", glass, err)
	}
	shares, err := st.BreakGlassShares(ctx, glass[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	shares.Server.Destroy()

	// The first entry of the log is the setup, signed by the server whose key the
	// command made and checked by the same command a person would run.
	var vOut, vErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--vault", f.vault, "--server-key-file", filepath.Join(f.data, server.SigningPublicFile)}, &vOut, &vErr); code != 0 {
		t.Fatalf("audit verify: exit %d: %q %q", code, vOut.String(), vErr.String())
	}
	if !strings.Contains(vOut.String(), "Newest entry: 1:") {
		t.Fatalf("the log does not hold exactly the setup: %q", vOut.String())
	}
	// The check names the key it used by the fingerprint that is on the kit.
	if !strings.Contains(vOut.String(), "Server key checked with: "+auditFP+"\n") {
		t.Fatalf("the check does not say which key it used, as the kit does: %q", vOut.String())
	}
	if !strings.Contains(out, "Copy "+filepath.Join(f.data, server.SigningPublicFile)) {
		t.Error("the first setup does not tell the owner to copy the server's public key away")
	}
}

// The setup makes the vault ready for the server: the same folder and vault start
// a server whose log goes on from the setup's entry, and the owner's saved key
// signs a request that the server takes as the owner's.
func TestAVaultThatWasSetUpServesItsOwner(t *testing.T) {
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	st := openVault(t, f)
	owners, err := st.PublicKeys(context.Background(), store.KeyOwner)
	if err != nil || len(owners) != 1 {
		t.Fatalf("%v %v", owners, err)
	}
	dir, err := keys.OpenDir(f.keys)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := loadOwner(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Destroy()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	sf := f.serveFiles()
	s := startServe(t, sf.args())
	if s.addr == "" {
		t.Fatalf("the server did not start on a vault that was set up: %q", s.errOut.String())
	}
	req, err := http.NewRequest("GET", "https://"+s.addr+"/v1/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.SignHTTPRequest(req, nil, owners[0].ID, owner.Signing, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := s.client(t, sf).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"kind":"owner"`) || !strings.Contains(string(body), owners[0].ID.String()) {
		t.Fatalf("the owner's saved key was not taken as the owner's: %d %q", resp.StatusCode, body)
	}
	if code := s.stopServe(t); code != 0 {
		t.Fatalf("serve exit %d: %q", code, s.errOut.String())
	}
	var vOut, vErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--vault", f.vault, "--server-key-file", filepath.Join(f.data, server.SigningPublicFile)}, &vOut, &vErr); code != 0 {
		t.Fatalf("audit verify: exit %d: %q %q", code, vOut.String(), vErr.String())
	}
	if !strings.Contains(vOut.String(), "Newest entry: 3:") {
		t.Fatalf("the log is not the setup, the start and the stop: %q", vOut.String())
	}
}

func TestInitAsksAgainAfterAWrongAnswer(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, func(key string) string { return "ABCD\n" + key[len(key)-4:] + "\n" })
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if !strings.Contains(out, "That is not the end of the recovery key") || !strings.Contains(out, "try 2 of 3") {
		t.Fatalf("the first wrong answer was not said and asked again:\n%s", out)
	}
	if !exists(f.kit) {
		t.Fatal("the kit is gone after a setup that went through")
	}
}

func TestInitStopsAfterTooManyWrongAnswersAndLeavesNothing(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, func(string) string { return "AAAA\nBBBB\nCCCC\nDDDD\n" })
	if code != 1 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if !strings.Contains(errOut, "in 3 tries") || !strings.Contains(errOut, "nothing was set up") {
		t.Fatalf("the refusal does not say what happened: %q", errOut)
	}
	if strings.Contains(out, "try 4") {
		t.Error("a fourth try was offered")
	}
	requireNothingSetUp(t, f, "three wrong answers")
	st := openVault(t, f)
	if _, err := st.AuditHead(context.Background(), mustServerKey(t, f)); err != nil {
		t.Fatal(err)
	}

	// And a person can start again: nothing is in the way, and the second setup
	// does not say the server's keys are new.
	code, out2, errOut2 := setUp(t, f, last(4))
	if code != 0 {
		t.Fatalf("the setup after a failed one: exit %d: %q %q", code, out2, errOut2)
	}
	if strings.Contains(out2, "Server keys:") {
		t.Error("the second setup says the server's keys are new")
	}
}

func mustServerKey(t *testing.T, f initFiles) crypto.VerifyingKey {
	t.Helper()
	k, err := crypto.ParseVerifyingKeyText(strings.TrimSpace(fileText(t, filepath.Join(f.data, server.SigningPublicFile))))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestInitSettingsSayHowManyCharactersAndTries(t *testing.T) {
	f := newInitFiles(t, "[recovery]\nconfirm_characters = 6\nconfirm_attempts = 1\n")
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(out, "the last 6 characters") || !strings.Contains(out, "try 1 of 1") || !strings.Contains(errOut, "in 1 tries") {
		t.Fatalf("four characters were taken for six: exit %d\n%s\n%s", code, out, errOut)
	}
	requireNothingSetUp(t, f, "four characters for six")
	if code, out, errOut := setUp(t, f, last(6)); code != 0 {
		t.Fatalf("six characters: exit %d: %q %q", code, out, errOut)
	}
}

func TestInitStopsWhenNobodyAnswers(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, func(string) string { return "" })
	if code != 1 || !strings.Contains(errOut, "no answer was given") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	requireNothingSetUp(t, f, "an input that ends")
}

func TestInitStopsWhenItIsInterruptedWhileWaiting(t *testing.T) {
	f := newInitFiles(t, "")
	pr, pw := io.Pipe() // a terminal where nobody types
	defer func() { _ = pw.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() { done <- runWith(ctx, f.args(), pr, &out, &errOut) }()
	for end := time.Now().Add(30 * time.Second); !strings.Contains(out.String(), "(try 1 of 3)"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the question was never asked: %q %q", out.String(), errOut.String())
		}
	}
	cancel()
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(errOut.String(), "stopped") {
			t.Fatalf("exit %d: %q", code, errOut.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("setup did not stop when it was interrupted")
	}
	requireNothingSetUp(t, f, "an interrupted setup")
}

func TestInitRefusesAKitFileThatIsThere(t *testing.T) {
	f := newInitFiles(t, "")
	if err := os.WriteFile(f.kit, []byte("test-content: not a kit"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "exists already") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if fileText(t, f.kit) != "test-content: not a kit" {
		t.Fatal("a file that was there was changed")
	}
	if exists(f.vault) || exists(f.data) {
		t.Fatal("a refused setup made a vault or the server's keys")
	}
}

func TestInitRefusesAKitFolderThatIsNotThere(t *testing.T) {
	f := newInitFiles(t, "")
	f.kit = filepath.Join(f.dir, "no-such-folder", "kit.html")
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "is not there") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if exists(filepath.Dir(f.kit)) || exists(f.vault) {
		t.Fatal("a folder or a vault was made for a setup that was refused")
	}
}

func TestInitRefusesAKitInTheFolderOfTheOwnersKeys(t *testing.T) {
	f := newInitFiles(t, "")
	if err := os.MkdirAll(f.keys, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, kit := range []string{filepath.Join(f.keys, "kit.html"), filepath.Join(f.keys, "..", "owner", "kit.html"), filepath.Join(f.keys, "sub", "..", "kit.html")} {
		f.kit = kit
		code, _, errOut := setUp(t, f, last(4))
		if code != 1 || !strings.Contains(errOut, "must not go in the folder of your owner keys") {
			t.Errorf("%s: exit %d: %q", kit, code, errOut)
		}
		if exists(kit) {
			t.Errorf("%s: a kit was written next to the keys", kit)
		}
	}
	// A kit next to the folder is fine, and so is one in a folder whose name only starts the same.
	other := filepath.Join(f.dir, "owner-kit")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	f.kit = filepath.Join(other, "kit.html")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("a kit in a folder with a similar name: exit %d: %q %q", code, out, errOut)
	}
}

func TestInitDoesNotSetUpAVaultTwice(t *testing.T) {
	f := newInitFiles(t, "")
	if code, out, errOut := setUp(t, f, last(4)); code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	idBefore := fileText(t, filepath.Join(f.keys, keys.OwnerIdentityFile))
	kitBefore := fileText(t, f.kit)

	// Same vault, same folder.
	second := f
	second.kit = filepath.Join(f.dir, "second-kit.html")
	code, out, errOut := setUp(t, second, last(4))
	if code != 1 || !strings.Contains(errOut, "already holds owner keys") || !strings.Contains(errOut, "give another --keys-dir") {
		t.Fatalf("the same folder: exit %d: %q", code, errOut)
	}
	notAskedToPrint(t, "the same folder", out)
	// Same vault, another folder.
	third := second
	third.keys = filepath.Join(f.dir, "other-owner")
	code, out, errOut = setUp(t, third, last(4))
	if code != 1 || !strings.Contains(errOut, "this vault was set up already") || !strings.Contains(errOut, "cannot be made again") {
		t.Fatalf("the same vault: exit %d: %q", code, errOut)
	}
	notAskedToPrint(t, "the same vault", out)
	// Another vault, the same folder.
	fourth := second
	fourth.vault = filepath.Join(f.dir, "other.db")
	code, out, errOut = setUp(t, fourth, last(4))
	if code != 1 || !strings.Contains(errOut, "already holds owner keys") || !strings.Contains(errOut, "give another --keys-dir") {
		t.Fatalf("another vault, the same keys: exit %d: %q", code, errOut)
	}
	notAskedToPrint(t, "another vault, the same keys", out)
	for _, p := range []string{second.kit, third.kit, fourth.kit} {
		if exists(p) {
			t.Errorf("a refused setup wrote the kit %s", p)
		}
	}
	if fileText(t, filepath.Join(f.keys, keys.OwnerIdentityFile)) != idBefore || fileText(t, f.kit) != kitBefore {
		t.Fatal("a refused setup changed what the first one made")
	}
	if entries, _ := os.ReadDir(third.keys); len(entries) != 0 {
		t.Fatal("a refused setup wrote keys")
	}
	if code := run([]string{"audit", "verify", "--vault", f.vault, "--server-key-file", filepath.Join(f.data, server.SigningPublicFile)}, io.Discard, io.Discard); code != 0 {
		t.Fatal("the audit log of the first vault does not check out")
	}
}

func TestInitDoesNotGoOnWhenTheLogCannotBeAddedTo(t *testing.T) {
	f := newInitFiles(t, "")
	// A log in the vault that another key wrote.
	st := openVault(t, f)
	other, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	l, err := audit.New(st, other, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(context.Background(), audit.Event{ActorKind: crypto.ActorServer, Action: audit.ServerStarted, Result: audit.OK}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "audit log in this vault cannot be added to") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	notAskedToPrint(t, "a log that cannot be added to", out)
	// The kit was never written: the owner was not asked to print one.
	requireNothingSetUp(t, f, "a log that cannot be added to")
}

func TestInitTakesTheKitBackWhenTheVaultRefusesTheSetup(t *testing.T) {
	f := newInitFiles(t, "")
	st := openVault(t, f)
	_ = st.Close()
	db, err := sql.Open("sqlite", "file:"+f.vault+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TRIGGER stop_the_server_share BEFORE INSERT ON breakglass_shares BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "was not kept") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	requireNothingSetUp(t, f, "a vault that refused the setup")
	if strings.Contains(errOut, "AGE-SECRET-KEY") || strings.Contains(out, "q-coffer is set up") {
		t.Fatalf("the failure was reported as a success or showed a key: %q %q", out, errOut)
	}
}

func TestInitUsageMistakes(t *testing.T) {
	f := newInitFiles(t, "")
	cases := map[string][]string{
		"nothing":         {"init"},
		"no kit":          {"init", "--vault", f.vault},
		"no vault":        {"init", "--kit", f.kit},
		"an extra word":   append(f.args(), "extra"),
		"an unknown flag": append(f.args(), "--secret", "x"),
	}
	for name, args := range cases {
		var out, errOut bytes.Buffer
		if code := runWith(context.Background(), args, strings.NewReader(""), &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "Usage:") {
			t.Errorf("%s: exit %d: %q", name, code, errOut.String())
		}
	}
	if exists(f.vault) || exists(f.kit) || exists(f.keys) || exists(f.data) {
		t.Fatal("a command line that was refused made something")
	}
	var out, errOut bytes.Buffer
	if code := runWith(context.Background(), []string{"init", "-h"}, strings.NewReader(""), &out, &errOut); code != 0 || !strings.Contains(errOut.String(), "Usage:") {
		t.Errorf("-h: exit %d: %q", code, errOut.String())
	}
}

func TestInitRefusesABadSettingsFile(t *testing.T) {
	f := newInitFiles(t, "[recovery]\nconfirm_attempts = 0\n")
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "recovery.confirm_attempts") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if exists(f.vault) || exists(f.kit) {
		t.Fatal("a refused setup made something")
	}
}

func TestInitIsInTheHelpText(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"help"}, &out, io.Discard); code != 0 || !strings.Contains(out.String(), "init") {
		t.Fatalf("the help does not list init: %q", out.String())
	}
}

func TestInitReadsAnAnswerTypedWithWindowsLineEnds(t *testing.T) {
	f := newInitFiles(t, "")
	code, out, errOut := setUp(t, f, func(key string) string { return key[len(key)-4:] + "\r\n" })
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
}

func TestInitReadsAnAnswerThatEndsWithTheInput(t *testing.T) {
	f := newInitFiles(t, "")
	// No newline at the end: the terminal closed right after the last character.
	code, out, errOut := setUp(t, f, func(key string) string { return key[len(key)-4:] })
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
}

// endless is a terminal that never stops sending and never sends a line end.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func TestInitDoesNotReadEndlessInput(t *testing.T) {
	f := newInitFiles(t, "")
	done := make(chan int, 1)
	var errOut syncBuffer
	go func() { done <- runWith(context.Background(), f.args(), endless{}, io.Discard, &errOut) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit %d: %q", code, errOut.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("setup went on reading input that never ends")
	}
	requireNothingSetUp(t, f, "endless input")
}

func TestInitPutsTheKeysAndTheServerNextToTheVaultByDefault(t *testing.T) {
	f := newInitFiles(t, "")
	args := []string{"init", "--vault", f.vault, "--kit", f.kit, "--config", f.config}
	code, out, errOut := setUpWith(t, f.kit, args, typed(t, f.kit, last(4)))
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if !exists(filepath.Join(f.dir, "owner", keys.OwnerIdentityFile)) || !exists(filepath.Join(f.dir, "server", server.SigningKeyFile)) {
		t.Fatal("the keys and the server's folder are not next to the vault")
	}
	if !strings.Contains(out, "qcoffer serve --vault "+f.vault+" --config "+f.config+"\n") || strings.Contains(out, "--data-dir") {
		t.Fatalf("the hint for starting the server is not the short one for the default folders:\n%s", out)
	}
	// With a folder of its own for the server the hint says so.
	g := newInitFiles(t, "")
	g.data = filepath.Join(g.dir, "elsewhere")
	if code, out, errOut := setUp(t, g, last(4)); code != 0 || !strings.Contains(out, "qcoffer serve --vault "+g.vault+" --data-dir "+g.data+" --config "+g.config) {
		t.Fatalf("exit %d: the hint does not name the server's folder:\n%s\n%s", code, out, errOut)
	}
}

func TestInitRefusesAKitInAFolderThatLeadsToTheOwnersKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on this system")
	}
	f := newInitFiles(t, "")
	if err := os.MkdirAll(f.keys, 0o700); err != nil {
		t.Fatal(err)
	}
	// papers is a link to the folder of the owner's keys; later is a link to a
	// folder that is not made yet.
	papers := filepath.Join(f.dir, "papers")
	if err := os.Symlink(f.keys, papers); err != nil {
		t.Fatal(err)
	}
	f.kit = filepath.Join(papers, "kit.html")
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "must not go in the folder of your owner keys") {
		t.Fatalf("through a link: exit %d: %q", code, errOut)
	}
	if exists(filepath.Join(f.keys, "kit.html")) {
		t.Fatal("a kit was written to the folder of the keys through a link")
	}
}

func TestInitRefusesAKitInTheServersFolder(t *testing.T) {
	f := newInitFiles(t, "")
	if err := os.MkdirAll(f.data, 0o700); err != nil {
		t.Fatal(err)
	}
	f.kit = filepath.Join(f.data, "kit.html")
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "must not go in the folder of the server's keys") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if exists(f.kit) {
		t.Fatal("a kit was written to the server's folder")
	}
}

func TestResolveFollowsLinksInWhatIsThereAndKeepsWhatIsNot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on this system")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		real:                                  real,
		link:                                  real,
		filepath.Join(link, "sub", "deeper"):  filepath.Join(real, "sub", "deeper"),
		filepath.Join(dir, "nothing", "here"): filepath.Join(dir, "nothing", "here"),
		filepath.Join(link, "..", "real"):     real,
	} {
		if got := resolve(in); got != want {
			t.Errorf("resolve(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInitRefusesAKitInAFolderThatCannotBeLookedIn(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("this system has no folder modes to take away, or the superuser can look anywhere")
	}
	f := newInitFiles(t, "")
	closed := filepath.Join(f.dir, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:gosec // a folder needs its search bit back so that the test can clean up
	f.kit = filepath.Join(closed, "kit.html")
	code, _, errOut := setUp(t, f, last(4))
	if code != 1 || !strings.Contains(errOut, "could not be looked at") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
	if exists(f.vault) {
		t.Fatal("a vault was made for a setup that was refused")
	}
}

// loadOwner reads the owner's keys from a folder, with the context every test has.
func loadOwner(d *keys.Dir) (*keys.Owner, error) { return d.LoadOwner(context.Background()) }
