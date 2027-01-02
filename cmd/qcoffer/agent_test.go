package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/agentclient"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keychain/keychaintest"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/server/servertest"
)

var (
	codeLine        = regexp.MustCompile(`Code:\s+(\d+)`)
	fingerprintLine = regexp.MustCompile(`Fingerprint:\s+((?:[0-9a-f]{4} ){3}[0-9a-f]{4})`)
)

// anAgent is a folder for an agent's keys, a certificate file of a vault and a
// settings file that makes the agent ask often, and the command line that pairs it.
type anAgent struct {
	t      *testing.T
	vault  *servertest.Vault
	dir    string
	cert   string
	config string
}

func newAnAgent(t *testing.T, v *servertest.Vault) *anAgent {
	t.Helper()
	root := t.TempDir()
	a := &anAgent{t: t, vault: v, dir: filepath.Join(root, "agent"), cert: filepath.Join(root, "tls.crt"), config: filepath.Join(root, "qcoffer.toml")}
	if err := os.WriteFile(a.cert, v.CertPEM, 0o644); err != nil { //nolint:gosec // a certificate is public
		t.Fatal(err)
	}
	if err := os.WriteFile(a.config, []byte("[agent]\npoll_interval = '100ms'\npoll_max_interval = '100ms'\nmax_wait = '1m'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *anAgent) ownerFingerprint() string {
	return keys.ShortFingerprint(a.vault.Owner.VerifyingKey().Fingerprint())
}

func (a *anAgent) args(extra ...string) []string {
	base := []string{
		"agent", "pair", "--server", a.vault.URL, "--server-cert", a.cert, "--owner-fingerprint", a.ownerFingerprint(),
		"--label", "Claude Code on a test laptop", "--agent-dir", a.dir, "--config", a.config,
	}
	return append(base, extra...)
}

type running struct {
	out, errOut *syncBuffer
	done        chan int
	stop        context.CancelFunc
}

func (a *anAgent) start(args []string) *running {
	a.t.Helper()
	r := &running{out: &syncBuffer{}, errOut: &syncBuffer{}, done: make(chan int, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	a.t.Cleanup(cancel)
	go func() { r.done <- runWith(ctx, args, io.NopCloser(strings.NewReader("")), r.out, r.errOut) }()
	return r
}

func (r *running) waitFor(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(r.out.String(), text) {
		select {
		case code := <-r.done:
			t.Fatalf("the command ended with %d before it said %q: %q %q", code, text, r.out.String(), r.errOut.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the command did not say %q: %q", text, r.out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *running) wait(t *testing.T) int {
	t.Helper()
	select {
	case code := <-r.done:
		return code
	case <-time.After(30 * time.Second):
		t.Fatal("the command did not end")
		return -1
	}
}

// request is what the owner's device holds once it has read the agent's request.
func (a *anAgent) request() crypto.PairingRequest {
	a.t.Helper()
	store, err := agentclient.OpenStore(a.dir)
	if err != nil {
		a.t.Fatal(err)
	}
	r, ok, err := store.Pending()
	if err != nil || !ok {
		a.t.Fatalf("no request is kept: %v", err)
	}
	dir, err := keys.OpenAgentDir(a.dir, keys.WithKeychain(newKeychain(time.Second), keys.StorageAuto))
	if err != nil {
		a.t.Fatal(err)
	}
	agent, err := dir.LoadAgent(context.Background())
	if err != nil {
		a.t.Fatal(err)
	}
	defer agent.Destroy()
	return crypto.PairingRequest{Time: r.Time, Nonce: r.Nonce, Signing: agent.VerifyingKey(), Recipient: agent.Recipient(), Label: r.Label}
}

func noSecrets(t *testing.T, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(s, "AGE-SECRET-KEY") {
			t.Errorf("the output holds a private key: %q", s)
		}
	}
}

func TestAnAgentIsPairedFromTheCommandLine(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	r := a.start(a.args())
	r.waitFor(t, "Ctrl-C")

	out := r.out.String()
	req := a.request()
	code, _ := crypto.PairingCode(req, 6)
	if m := codeLine.FindStringSubmatch(out); m == nil || m[1] != code {
		t.Fatalf("the code shown is %v, the owner's is %q in %q", m, code, out)
	}
	fp := keys.ShortFingerprint(req.Signing.Fingerprint())
	if m := fingerprintLine.FindStringSubmatch(out); m == nil || m[1] != fp {
		t.Fatalf("the fingerprint shown is %v, the key's is %q", m, fp)
	}
	// The label is on a line of its own, apart from the code and the fingerprint.
	var labelLines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "Claude Code on a test laptop") {
			labelLines = append(labelLines, l)
		}
	}
	if len(labelLines) != 1 || strings.Contains(labelLines[0], code) || strings.Contains(labelLines[0], fp) || !strings.Contains(labelLines[0], "Label:") {
		t.Fatalf("the label is on %q", labelLines)
	}
	if !strings.Contains(out, "Made this agent's keys in "+a.dir) || !strings.Contains(out, "Note:") {
		t.Fatalf("the first run does not say that it made keys, in files as there is no keychain: %q", out)
	}

	if st := v.Approve(t, req, "Claude Code on a test laptop"); st != 200 {
		t.Fatalf("the vault answered %d", st)
	}
	if got := r.wait(t); got != 0 {
		t.Fatalf("exit %d: %q %q", got, r.out.String(), r.errOut.String())
	}
	out = r.out.String()
	for _, want := range []string{"This agent is paired.", v.URL, a.ownerFingerprint(), a.dir} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q: %q", want, out)
		}
	}
	noSecrets(t, out, r.errOut.String())
	if r.errOut.String() != "" {
		t.Errorf("stderr: %q", r.errOut.String())
	}

	store, _ := agentclient.OpenStore(a.dir)
	p, ok, err := store.Paired()
	if err != nil || !ok || p.Owner != v.Owner.VerifyingKey() || p.Address != v.URL {
		t.Fatalf("%+v %v %v", p, ok, err)
	}
	if _, ok, _ := store.Pending(); ok {
		t.Fatal("the request is kept")
	}
	// Plain files only this user can read, as this computer has no keychain.
	names := folderNames(t, a.dir)
	for _, want := range []string{keys.AgentIdentityFile, keys.AgentSigningFile, agentclient.PairedFile} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("the folder holds %v, not %s", names, want)
		}
	}

	// Running it again says so, and asks the vault nothing.
	r2 := a.start(a.args())
	if got := r2.wait(t); got != 1 || !strings.Contains(r2.errOut.String(), "paired already") || !strings.Contains(r2.errOut.String(), v.URL) {
		t.Fatalf("exit %d: %q %q", got, r2.out.String(), r2.errOut.String())
	}
	if status, body := v.Send(t, "GET", "/v1/pairings", nil); status != 200 || !strings.Contains(body, `"pairings":[]`) {
		t.Fatalf("the vault holds requests: %d %q", status, body)
	}
}

func TestWhatIsWrongWithTheCommandLineIsSaidBeforeAnythingIsMade(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	good := a.args()
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(good); i++ {
			if good[i] == flag {
				i++
				continue
			}
			out = append(out, good[i])
		}
		return out
	}
	with := func(flag, value string) []string {
		out := append([]string{}, good...)
		for i := range out {
			if out[i] == flag {
				out[i+1] = value
			}
		}
		return out
	}
	for name, args := range map[string][]string{
		"no command":              {"agent"},
		"an unknown command":      {"agent", "frobnicate"},
		"no server":               without("--server"),
		"no certificate":          without("--server-cert"),
		"no fingerprint":          without("--owner-fingerprint"),
		"no label":                without("--label"),
		"an address with http":    with("--server", "http://127.0.0.1:8443"),
		"an address with a path":  with("--server", "https://127.0.0.1:8443/v1"),
		"an address with a user":  with("--server", "https://me:pw@127.0.0.1:8443"),
		"a label with a control":  with("--label", "a\x1b[31mb"),
		"a label too long":        with("--label", strings.Repeat("a", 65)),
		"a fingerprint too short": with("--owner-fingerprint", "abcd"),
		"a fingerprint not hex":   with("--owner-fingerprint", "zzzz zzzz zzzz zzzz"),
		"a stray word":            append(append([]string{}, good...), "extra"),
		"an unknown flag":         append(append([]string{}, good...), "--frob"),
	} {
		var out, errOut bytes.Buffer
		if code := runWith(context.Background(), args, io.NopCloser(strings.NewReader("")), &out, &errOut); code != 2 {
			t.Errorf("%s: exit %d: %q %q", name, code, out.String(), errOut.String())
		}
		if _, err := os.Stat(a.dir); err == nil {
			t.Errorf("%s: the agent's folder was made", name)
			_ = os.RemoveAll(a.dir)
		}
	}
	// A mistake that is not in the command line's form is 1, and costs nothing either.
	for name, make := range map[string]func() []string{
		"a certificate file that is not there": func() []string { return with("--server-cert", filepath.Join(t.TempDir(), "none.crt")) },
		"a certificate that is not one": func() []string {
			p := filepath.Join(t.TempDir(), "x.crt")
			if err := os.WriteFile(p, []byte("not a certificate"), 0o600); err != nil {
				t.Fatal(err)
			}
			return with("--server-cert", p)
		},
		"a certificate file that is huge": func() []string {
			p := filepath.Join(t.TempDir(), "x.crt")
			if err := os.WriteFile(p, bytes.Repeat([]byte("x"), 1<<20), 0o600); err != nil {
				t.Fatal(err)
			}
			return with("--server-cert", p)
		},
		"a settings file with a bad value": func() []string {
			p := filepath.Join(t.TempDir(), "bad.toml")
			if err := os.WriteFile(p, []byte("[agent]\npoll_interval = '0s'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return with("--config", p)
		},
	} {
		var out, errOut bytes.Buffer
		if code := runWith(context.Background(), make(), io.NopCloser(strings.NewReader("")), &out, &errOut); code != 1 {
			t.Errorf("%s: exit %d: %q %q", name, code, out.String(), errOut.String())
		}
		if _, err := os.Stat(a.dir); err == nil {
			t.Errorf("%s: the agent's folder was made", name)
			_ = os.RemoveAll(a.dir)
		}
	}
	// And nothing reached the vault.
	if status, body := v.Send(t, "GET", "/v1/pairings", nil); status != 200 || !strings.Contains(body, `"pairings":[]`) {
		t.Fatalf("the vault holds requests: %d %q", status, body)
	}
}

func TestAnOwnerWhoDeniesEndsThePairingAndTheKeysAreKept(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	r := a.start(a.args())
	r.waitFor(t, "Ctrl-C")
	if st := v.Deny(t, a.request()); st != 200 {
		t.Fatalf("the vault answered %d", st)
	}
	if got := r.wait(t); got != 1 || !strings.Contains(r.errOut.String(), "denied") {
		t.Fatalf("exit %d: %q %q", got, r.out.String(), r.errOut.String())
	}
	store, _ := agentclient.OpenStore(a.dir)
	if _, ok, _ := store.Paired(); ok {
		t.Fatal("paired")
	}
	if _, ok, _ := store.Pending(); ok {
		t.Fatal("the request is kept")
	}
	dir, _ := keys.OpenAgentDir(a.dir, keys.WithKeychain(newKeychain(time.Second), keys.StorageAuto))
	if has, err := dir.HasAgent(); err != nil || !has {
		t.Fatalf("the agent's keys are gone: %v", err)
	}
	noSecrets(t, r.out.String(), r.errOut.String())
}

func TestAWrongOwnerFingerprintPairsNothingAndSaysWhyAndTheRightOneGoesOn(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	other, _ := crypto.NewSigningKey()
	t.Cleanup(other.Destroy)
	wrong := keys.ShortFingerprint(other.VerifyingKey().Fingerprint())
	args := a.args()
	for i := range args {
		if args[i] == "--owner-fingerprint" {
			args[i+1] = wrong
		}
	}
	r := a.start(args)
	r.waitFor(t, "Ctrl-C")
	first := codeLine.FindStringSubmatch(r.out.String())[1]
	if st := v.Approve(t, a.request(), "Claude Code on a test laptop"); st != 200 {
		t.Fatalf("%d", st)
	}
	got := r.wait(t)
	if got != 1 || !strings.Contains(r.errOut.String(), "not the one the fingerprint names") || !strings.Contains(r.errOut.String(), "Do not go on") {
		t.Fatalf("exit %d: %q %q", got, r.out.String(), r.errOut.String())
	}
	if strings.Contains(r.out.String(), "This agent is paired.") {
		t.Fatal("it says paired")
	}
	store, _ := agentclient.OpenStore(a.dir)
	if _, ok, _ := store.Paired(); ok {
		t.Fatal("paired")
	}
	if _, ok, _ := store.Pending(); !ok {
		t.Fatal("the request was forgotten")
	}

	// The right fingerprint, and it goes on with the same request, now approved.
	r2 := a.start(a.args())
	if got := r2.wait(t); got != 0 || !strings.Contains(r2.out.String(), "This agent is paired.") {
		t.Fatalf("exit %d: %q %q", got, r2.out.String(), r2.errOut.String())
	}
	if strings.Contains(r2.out.String(), first) {
		t.Fatalf("a request that was answered is shown again: %q", r2.out.String())
	}
}

func TestAStoppedRunIsTakenUpAgainWithTheSameRequest(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	r := a.start(a.args())
	r.waitFor(t, "Ctrl-C")
	first := r.out.String()
	r.stop()
	if got := r.wait(t); got != 1 || !strings.Contains(r.errOut.String(), "stopped") || !strings.Contains(r.errOut.String(), "run the command again") {
		t.Fatalf("exit %d: %q %q", got, r.out.String(), r.errOut.String())
	}

	r2 := a.start(a.args())
	r2.waitFor(t, "Ctrl-C")
	second := r2.out.String()
	if !strings.Contains(second, "Going on with the request an earlier run made.") || strings.Contains(second, "Made this agent's keys") {
		t.Fatalf("%q", second)
	}
	if codeLine.FindStringSubmatch(first)[1] != codeLine.FindStringSubmatch(second)[1] ||
		fingerprintLine.FindStringSubmatch(first)[1] != fingerprintLine.FindStringSubmatch(second)[1] {
		t.Fatalf("the code or fingerprint changed:\n%s\n%s", first, second)
	}
	r2.stop()
	r2.wait(t)
}

func TestTheAgentsKeysAreWrappedWithTheKeychainWhenThereIsOne(t *testing.T) {
	kc := keychaintest.New()
	useKeychain(t, kc)
	v := servertest.StartVault(t, nil)
	a := newAnAgent(t, v)
	r := a.start(a.args())
	r.waitFor(t, "Ctrl-C")
	if !strings.Contains(r.out.String(), "wrapped with a key in this computer's keychain") || strings.Contains(r.out.String(), "Note:") {
		t.Fatalf("%q", r.out.String())
	}
	names := folderNames(t, a.dir)
	for _, n := range names {
		if n == keys.AgentIdentityFile || n == keys.AgentSigningFile {
			t.Fatalf("the keys are in plain files: %v", names)
		}
	}
	wrapped := false
	for _, n := range names {
		wrapped = wrapped || n == keys.AgentWrappedFile
	}
	if !wrapped || len(kc.Accounts()) != 1 || !strings.HasPrefix(kc.Accounts()[0], "agent-") {
		t.Fatalf("the folder holds %v and the keychain %v", names, kc.Accounts())
	}
	// The same keys open again: the request is approved with them, and the command ends.
	if st := v.Approve(t, a.request(), "Claude Code on a test laptop"); st != 200 {
		t.Fatalf("%d", st)
	}
	if got := r.wait(t); got != 0 {
		t.Fatalf("exit %d: %q %q", got, r.out.String(), r.errOut.String())
	}
	noSecrets(t, r.out.String(), r.errOut.String())
}

func TestTheFolderOfTheAgentIsTheFlagThenTheEnvironmentThenTheUsersOwn(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("AppData", filepath.Join(home, "appdata"))
	t.Setenv(agentDirEnv, "")
	fallback, err := agentDirFor("")
	if err != nil || !strings.HasPrefix(fallback, home) || filepath.Base(fallback) != "agent" || filepath.Base(filepath.Dir(fallback)) != "qcoffer" {
		t.Fatalf("the default folder is %q: %v", fallback, err)
	}
	t.Setenv(agentDirEnv, "/from/the/environment")
	if got, _ := agentDirFor(""); got != "/from/the/environment" {
		t.Fatalf("%q", got)
	}
	if got, _ := agentDirFor("/from/the/flag"); got != "/from/the/flag" {
		t.Fatalf("%q", got)
	}
}

func TestHelpForTheAgentCommandsIsNotAnError(t *testing.T) {
	for _, args := range [][]string{{"agent", "help"}, {"agent", "--help"}, {"agent", "pair", "--help"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
		if !strings.Contains(out.String()+errOut.String(), "qcoffer agent pair") {
			t.Errorf("%v: %q %q", args, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "agent ") {
		t.Errorf("the list of commands lacks agent: %q", out.String())
	}
}
