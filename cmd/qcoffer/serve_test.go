package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/crypto/passkeytest"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/store"
)

// syncBuffer is a buffer that the server goroutine writes while the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// serving is a `qcoffer serve` that runs inside the test.
type serving struct {
	stop   context.CancelFunc
	done   chan int
	out    *syncBuffer
	errOut *syncBuffer
	addr   string
}

var listeningLine = regexp.MustCompile(`listening on https://(\S+) `)

// serveFiles holds the places a test server uses.
type serveFiles struct {
	dir, vault, data, config string
}

func newServeFiles(t *testing.T, extraConfig string) serveFiles {
	t.Helper()
	dir := t.TempDir()
	f := serveFiles{dir: dir, vault: filepath.Join(dir, "vault.db"), data: filepath.Join(dir, "server"), config: filepath.Join(dir, "qcoffer.toml")}
	cfg := "[server]\nlisten = \"127.0.0.1:0\"\n" + extraConfig
	if err := os.WriteFile(f.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f serveFiles) args() []string {
	return []string{"serve", "--vault", f.vault, "--data-dir", f.data, "--config", f.config}
}

// startServe starts the command and waits until it says where it listens, or
// until it ends.
func startServe(t *testing.T, args []string) *serving {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &serving{stop: cancel, done: make(chan int, 1), out: &syncBuffer{}, errOut: &syncBuffer{}}
	go func() { s.done <- runContext(ctx, args, s.out, s.errOut) }()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-s.done:
			s.done <- code
		case <-time.After(20 * time.Second):
			t.Error("qcoffer serve did not stop")
		}
	})
	deadline := time.After(20 * time.Second)
	for {
		if m := listeningLine.FindStringSubmatch(s.out.String()); m != nil {
			s.addr = m[1]
			return s
		}
		select {
		case code := <-s.done:
			s.done <- code
			return s
		case <-deadline:
			t.Fatalf("the server never said it was listening: %q %q", s.out.String(), s.errOut.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// stopServe stops it and returns its exit code.
func (s *serving) stopServe(t *testing.T) int {
	t.Helper()
	s.stop()
	select {
	case code := <-s.done:
		s.done <- code
		return code
	case <-time.After(20 * time.Second):
		t.Fatal("qcoffer serve did not stop")
		return -1
	}
}

// client trusts the certificate the server wrote, and demands the hybrid key
// exchange.
func (s *serving) client(t *testing.T, f serveFiles) *http.Client {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.data, server.TLSCertFile)) //nolint:gosec // a path the test made
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := server.ClientTLSConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
}

func TestServeAnswersOverHybridTLSAndWritesItsStartAndStopToTheLog(t *testing.T) {
	f := newServeFiles(t, "")
	s := startServe(t, f.args())
	if s.addr == "" {
		t.Fatalf("it did not start: %q", s.errOut.String())
	}
	if !strings.Contains(s.out.String(), "First start") || !strings.Contains(s.out.String(), server.SigningPublicFile) {
		t.Fatalf("the first start did not tell where to put the public key: %q", s.out.String())
	}

	resp, err := s.client(t, f).Get("https://" + s.addr + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"status":"ok"`) || resp.TLS == nil || resp.TLS.Version != 0x0304 {
		t.Fatalf("got %d %q over %+v", resp.StatusCode, body, resp.TLS)
	}

	if code := s.stopServe(t); code != 0 {
		t.Fatalf("exit %d: %q", code, s.errOut.String())
	}
	if _, err := net.DialTimeout("tcp", s.addr, time.Second); err == nil {
		t.Fatal("the port is still open after the stop")
	}

	// The log of the vault now has the start and the stop, and checks out with
	// the public key the first start wrote.
	pub := filepath.Join(f.data, server.SigningPublicFile)
	code, out, errOut := runCLI("audit", "verify", "--vault", f.vault, "--server-key-file", pub)
	if code != 0 || !strings.Contains(out, "2 entries") {
		t.Fatalf("audit verify: %d %q %q", code, out, errOut)
	}
	keyBefore, _ := os.ReadFile(pub) //nolint:gosec // a path the test made

	// A second run uses the same keys and goes on with the same log.
	s2 := startServe(t, f.args())
	if s2.addr == "" {
		t.Fatalf("the second start failed: %q", s2.errOut.String())
	}
	if strings.Contains(s2.out.String(), "First start") {
		t.Fatal("the second start said it was the first")
	}
	if code := s2.stopServe(t); code != 0 {
		t.Fatalf("exit %d: %q", code, s2.errOut.String())
	}
	if keyAfter, _ := os.ReadFile(pub); !bytes.Equal(keyBefore, keyAfter) { //nolint:gosec // a path the test made
		t.Fatal("the public key changed")
	}
	code, out, errOut = runCLI("audit", "verify", "--vault", f.vault, "--server-key-file", pub)
	if code != 0 || !strings.Contains(out, "4 entries") {
		t.Fatalf("audit verify after the second run: %d %q %q", code, out, errOut)
	}
}

func TestServeNeverPrintsAKey(t *testing.T) {
	f := newServeFiles(t, "")
	s := startServe(t, f.args())
	_ = s.stopServe(t)
	all := s.out.String() + s.errOut.String()
	for _, name := range []string{server.SigningKeyFile, server.TLSKeyFile} {
		seed, err := os.ReadFile(filepath.Join(f.data, name)) //nolint:gosec // a path the test made
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(all, string(seed[2:])) {
			t.Fatalf("the output holds the private key in %s", name)
		}
	}
	if strings.Contains(all, "AGE-SECRET-KEY") {
		t.Fatal("the output holds a private key")
	}
}

func TestServeDoesNotStartWhenItCannotBeTrusted(t *testing.T) {
	t.Run("a damaged key", func(t *testing.T) {
		f := newServeFiles(t, "")
		s := startServe(t, f.args())
		_ = s.stopServe(t)
		key := filepath.Join(f.data, server.SigningKeyFile)
		if err := os.WriteFile(key, []byte("test-value-not-a-real-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCLI(f.args()...)
		if code != 1 || !strings.Contains(errOut, server.SigningKeyFile) || strings.Contains(out, "listening") || strings.Contains(errOut, "test-value") {
			t.Fatalf("got %d %q %q", code, out, errOut)
		}
	})

	t.Run("another key for the same log", func(t *testing.T) {
		f := newServeFiles(t, "")
		s := startServe(t, f.args())
		_ = s.stopServe(t)
		// The keys are lost and made again: the log that was written with the
		// old key must not be continued with the new one.
		for _, name := range []string{server.SigningKeyFile, server.SigningPublicFile} {
			if err := os.Remove(filepath.Join(f.data, name)); err != nil {
				t.Fatal(err)
			}
		}
		code, out, errOut := runCLI(f.args()...)
		if code != 1 || strings.Contains(out, "listening") || !strings.Contains(errOut, "audit log could not be written") {
			t.Fatalf("got %d %q %q", code, out, errOut)
		}
	})

	t.Run("a log that was cut into", func(t *testing.T) {
		f := newServeFiles(t, "")
		s := startServe(t, f.args())
		_ = s.stopServe(t)
		(auditVault{path: f.vault}).tamper(t, "UPDATE audit_entries SET action = 99 WHERE seq = 1")
		code, out, errOut := runCLI(f.args()...)
		if code != 1 || strings.Contains(out, "listening") {
			t.Fatalf("got %d %q %q", code, out, errOut)
		}
	})

	t.Run("a port that is taken", func(t *testing.T) {
		busy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = busy.Close() }()
		f := newServeFiles(t, "")
		cfg := "[server]\nlisten = \"" + busy.Addr().String() + "\"\n"
		if err := os.WriteFile(f.config, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCLI(f.args()...)
		if code != 1 || strings.Contains(out, "listening") || !strings.Contains(errOut, "could not listen") {
			t.Fatalf("got %d %q %q", code, out, errOut)
		}
		// It did not say it started: nothing is in the log.
		pub := filepath.Join(f.data, server.SigningPublicFile)
		code, out, _ = runCLI("audit", "verify", "--vault", f.vault, "--server-key-file", pub)
		if code != 0 || !strings.Contains(out, "empty") {
			t.Fatalf("the log should be empty: %d %q", code, out)
		}
	})
}

func TestServeRefusesAnAddressOtherComputersCouldReachInPersonalMode(t *testing.T) {
	f := newServeFiles(t, "")
	if err := os.WriteFile(f.config, []byte("[server]\nlisten = \"0.0.0.0:8443\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(f.args()...)
	if code != 1 || strings.Contains(out, "listening") || !strings.Contains(errOut, "loopback") {
		t.Fatalf("got %d %q %q", code, out, errOut)
	}
	if _, err := os.Stat(f.data); err == nil {
		t.Fatal("keys were made for a server that was refused")
	}
}

func TestServeUsageMistakes(t *testing.T) {
	for name, args := range map[string][]string{
		"no vault":       {"serve"},
		"extra argument": {"serve", "--vault", "x.db", "extra"},
		"unknown flag":   {"serve", "--vault", "x.db", "--plain"},
		"another listen": {"serve", "--vault", "x.db", "--listen", "0.0.0.0:80"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("[server]\nnames = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("serve", "--vault", filepath.Join(t.TempDir(), "v.db"), "--config", bad); code != 1 || !strings.Contains(errOut, "server.names") {
		t.Fatalf("settings that do not hold: %d %q", code, errOut)
	}
	if code, _, errOut := runCLI("serve", "--help"); code != 0 || !strings.Contains(errOut, "X25519MLKEM768") {
		t.Fatalf("help: %d %q", code, errOut)
	}
	if _, out, _ := runCLI("help"); !strings.Contains(out, "serve") {
		t.Fatal("the help does not list serve")
	}
}

// A key in the vault's list can sign requests to a running `qcoffer serve`, once
// each, and nothing else gets in.
func TestServeAnswersSignedRequestsOnceEach(t *testing.T) {
	f := newServeFiles(t, "")
	ctx := context.Background()
	st, err := store.Open(ctx, f.vault, store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddPublicKey(ctx, store.PublicKey{ID: id, Kind: store.KeyAgent, Signing: key.VerifyingKey(), AddedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	s := startServe(t, f.args())
	if s.addr == "" {
		t.Fatalf("it did not start: %q", s.errOut.String())
	}
	c := s.client(t, f)
	signed := func() *http.Request {
		req, err := http.NewRequest("GET", "https://"+s.addr+"/v1/whoami", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := server.SignHTTPRequest(req, nil, id, key, time.Now()); err != nil {
			t.Fatal(err)
		}
		return req
	}
	do := func(req *http.Request) (int, string) {
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	req := signed()
	if code, body := do(req); code != 200 || !strings.Contains(body, `"kind":"agent"`) || !strings.Contains(body, id.String()) {
		t.Fatalf("a signed request: %d %q", code, body)
	}
	// The same request again is refused, and so is one with no signature.
	again := req.Clone(ctx)
	if code, _ := do(again); code != 401 {
		t.Fatalf("a copy of the request: %d", code)
	}
	plain, _ := http.NewRequest("GET", "https://"+s.addr+"/v1/whoami", nil)
	if code, _ := do(plain); code != 401 {
		t.Fatalf("an unsigned request: %d", code)
	}
	if code, body := do(signed()); code != 200 {
		t.Fatalf("a new signed request: %d %q", code, body)
	}
	// The nonces are in the vault file, so a new server on it refuses the copy too.
	if code := s.stopServe(t); code != 0 {
		t.Fatalf("exit %d: %q", code, s.errOut.String())
	}
	s2 := startServe(t, f.args())
	if s2.addr == "" {
		t.Fatalf("the second start failed: %q", s2.errOut.String())
	}
	req3 := req.Clone(ctx)
	req3.URL.Host = s2.addr
	req3.Host = ""
	c = s2.client(t, f)
	if code, _ := do(req3); code != 401 {
		t.Fatalf("a copy after a restart: %d", code)
	}
}

// The owner adds a passkey with a signed request and logs in with it, against a
// running `qcoffer serve`, and every step is in the audit log it wrote.
func TestServeLetsTheOwnerAddAPasskeyAndLogIn(t *testing.T) {
	f := newServeFiles(t, "")
	ctx := context.Background()
	st, err := store.Open(ctx, f.vault, store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	owner, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddPublicKey(ctx, store.PublicKey{ID: owner, Kind: store.KeyOwner, Signing: key.VerifyingKey(), AddedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	s := startServe(t, f.args())
	if s.addr == "" {
		t.Fatalf("it did not start: %q", s.errOut.String())
	}
	c := s.client(t, f)
	const appOrigin = "https://localhost:8443" // what the default settings expect
	do := func(req *http.Request) (int, []byte, http.Header) {
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b, resp.Header
	}
	signed := func(method, path string, body []byte) (int, []byte, http.Header) {
		req, err := http.NewRequest(method, "https://"+s.addr+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if err := server.SignHTTPRequest(req, body, owner, key, time.Now()); err != nil {
			t.Fatal(err)
		}
		return do(req)
	}
	browser := func(method, path string, body []byte, cookie string) (int, []byte, http.Header) {
		req, err := http.NewRequest(method, "https://"+s.addr+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", appOrigin)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: server.SessionCookie, Value: cookie}) //nolint:gosec // a request's cookie, not one that is set
		}
		return do(req)
	}
	type step struct {
		Ceremony string          `json:"ceremony"`
		Options  json.RawMessage `json:"options"`
	}
	phone := &passkeytest.Authenticator{Origin: appOrigin}

	code, body, _ := signed("POST", "/v1/passkeys/begin", nil)
	var reg step
	if code != 200 || json.Unmarshal(body, &reg) != nil {
		t.Fatalf("begin: %d %q", code, body)
	}
	created, err := phone.Create(reg.Options)
	if err != nil {
		t.Fatal(err)
	}
	if code, body, _ := signed("POST", "/v1/passkeys/finish?ceremony="+reg.Ceremony, created); code != 201 {
		t.Fatalf("finish: %d %q", code, body)
	}

	code, body, _ = browser("POST", "/v1/login/begin", nil, "")
	var login step
	if code != 200 || json.Unmarshal(body, &login) != nil {
		t.Fatalf("login begin: %d %q", code, body)
	}
	answer, err := phone.Get(login.Options)
	if err != nil {
		t.Fatal(err)
	}
	code, body, header := browser("POST", "/v1/login/finish?ceremony="+login.Ceremony, answer, "")
	if code != 200 {
		t.Fatalf("login finish: %d %q", code, body)
	}
	var cookie string
	for _, ck := range (&http.Response{Header: header}).Cookies() {
		if ck.Name == server.SessionCookie {
			cookie = ck.Value
		}
	}
	if cookie == "" {
		t.Fatal("no cookie")
	}
	if code, body, _ := browser("GET", "/v1/session", nil, cookie); code != 200 {
		t.Fatalf("session: %d %q", code, body)
	}
	if code, body, _ := browser("GET", "/v1/session", nil, ""); code != 401 {
		t.Fatalf("session without a cookie: %d %q", code, body)
	}

	if code := s.stopServe(t); code != 0 {
		t.Fatalf("exit %d: %q", code, s.errOut.String())
	}
	if strings.Contains(s.out.String()+s.errOut.String(), cookie) {
		t.Fatal("the program printed the login's token")
	}
	// started, a passkey added, a login, stopped.
	pub := filepath.Join(f.data, server.SigningPublicFile)
	if code, out, errOut := runCLI("audit", "verify", "--vault", f.vault, "--server-key-file", pub); code != 0 || !strings.Contains(out, "4 entries") {
		t.Fatalf("audit verify: %d %q %q", code, out, errOut)
	}
	// A restart forgets the login: it never outlives the process.
	s2 := startServe(t, f.args())
	if s2.addr == "" {
		t.Fatalf("the second start failed: %q", s2.errOut.String())
	}
	c = s2.client(t, f)
	s.addr = s2.addr
	if code, _, _ := browser("GET", "/v1/session", nil, cookie); code != 401 {
		t.Fatalf("a login came back after a restart: %d", code)
	}
}
