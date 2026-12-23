package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/settings"
)

// testCertificate makes a certificate for localhost, 127.0.0.1 and ::1, with a
// fresh key, the way the server makes its own.
func testCertificate(tb testing.TB) tls.Certificate {
	tb.Helper()
	key, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	der, err := crypto.NewTLSCertificate(key, crypto.CertificateOptions{
		DNSNames:  []string{"localhost"},
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		Now:       now.Add(-time.Minute),
		ValidFor:  time.Hour,
	})
	if err != nil {
		tb.Fatal(err)
	}
	cert, err := crypto.TLSCertificate(key, der, now)
	if err != nil {
		tb.Fatal(err)
	}
	return cert
}

func testSettings() settings.Settings {
	s := settings.Default()
	s.Server.Listen = "127.0.0.1:0"
	return s
}

// running is a server listening on a loopback port for the length of a test.
type running struct {
	srv  *Server
	addr string
	cert tls.Certificate
	stop context.CancelFunc
	done chan error
	logs *bytes.Buffer
}

// start serves a new server with the settings after mutate, and registers extra
// routes through routes before it listens.
func start(t *testing.T, mutate func(*settings.Settings), routes func(*Server)) *running {
	t.Helper()
	return startWith(t, mutate, nil, routes)
}

// startWith is start with a change to the options the server is made from.
func startWith(t *testing.T, mutate func(*settings.Settings), options func(*Options), routes func(*Server)) *running {
	t.Helper()
	set := testSettings()
	if mutate != nil {
		mutate(&set)
	}
	cert := testCertificate(t)
	logs := &bytes.Buffer{}
	opts := Options{Settings: set, Certificate: cert, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if options != nil {
		options(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if routes != nil {
		routes(srv)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{srv: srv, addr: ln.Addr().String(), cert: cert, stop: cancel, done: make(chan error, 1), logs: logs}
	go func() { r.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-r.done:
			if err != nil {
				t.Errorf("Serve ended with %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("the server did not stop")
		}
	})
	return r
}

// clientConfig is a TLS client that trusts the server's certificate. curves and
// the versions are the client's choice.
func (r *running) clientConfig(curves []tls.CurveID, minV, maxV uint16) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(r.cert.Leaf)
	return &tls.Config{RootCAs: pool, ServerName: "localhost", CurvePreferences: curves, MinVersion: minV, MaxVersion: maxV}
}

func (r *running) dial(t *testing.T, cfg *tls.Config) (*tls.Conn, error) {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", r.addr, cfg)
	if err == nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, err
}

// client returns an HTTP client that connects to the server whatever the URL says.
func (r *running) client(cfg *tls.Config) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: cfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, r.addr)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (r *running) hybridClient() *http.Client {
	return r.client(r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13))
}

func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestHealthIsAnsweredOverHybridTLS(t *testing.T) {
	r := start(t, nil, nil)
	resp, body := get(t, r.hybridClient(), "https://localhost/v1/health")
	if resp.StatusCode != 200 || strings.TrimSpace(body) != `{"status":"ok","api":1}` {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("the connection used %+v, want TLS 1.3 with X25519MLKEM768", resp.TLS)
	}
	h := resp.Header
	if h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("headers: %v", h)
	}
	if resp.ProtoMajor != 1 {
		t.Fatalf("answered with HTTP/%d.%d", resp.ProtoMajor, resp.ProtoMinor)
	}
}

// The rule: a client that cannot do the hybrid key exchange is refused.
func TestClientsWithoutTheHybridKeyExchangeAreRefused(t *testing.T) {
	hits := 0
	r := start(t, nil, func(s *Server) {
		s.handle("/v1/_hit", methods{http.MethodGet: func(w http.ResponseWriter, _ *http.Request) { hits++; writeJSON(w, 200, "hit") }})
	})
	cases := map[string][]tls.CurveID{
		"X25519 alone":                {tls.X25519},
		"P-256 alone":                 {tls.CurveP256},
		"P-384 alone":                 {tls.CurveP384},
		"P-521 alone":                 {tls.CurveP521},
		"all the classical groups":    {tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		"another hybrid, P-256":       {tls.SecP256r1MLKEM768},
		"another hybrid, P-384":       {tls.SecP384r1MLKEM1024},
		"ML-KEM alone":                {tls.MLKEM1024},
		"other hybrids and classical": {tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256},
	}
	for name, curves := range cases {
		t.Run(name, func(t *testing.T) {
			conn, err := r.dial(t, r.clientConfig(curves, tls.VersionTLS13, tls.VersionTLS13))
			if err == nil {
				t.Fatalf("the handshake succeeded with %v: %v", curves, conn.ConnectionState().CurveID)
			}
		})
	}
	if hits != 0 {
		t.Fatal("a route ran for a client that was refused")
	}
	// The same client with the hybrid group added is served, so the refusals
	// above are about the key exchange and not about anything else in the test.
	conn, err := r.dial(t, r.clientConfig([]tls.CurveID{tls.X25519, tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if conn.ConnectionState().CurveID != tls.X25519MLKEM768 {
		t.Fatalf("control used %v", conn.ConnectionState().CurveID)
	}
}

func TestOlderTLSIsRefused(t *testing.T) {
	r := start(t, nil, nil)
	for name, v := range map[string]uint16{"1.2": tls.VersionTLS12, "1.1": tls.VersionTLS11, "1.0": tls.VersionTLS10} {
		t.Run(name, func(t *testing.T) {
			cfg := r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS10, v)
			if _, err := r.dial(t, cfg); err == nil {
				t.Fatalf("a TLS %s handshake succeeded", name)
			}
		})
	}
}

func TestEveryHybridClientGetsTheSameKeyExchange(t *testing.T) {
	r := start(t, nil, nil)
	for name, curves := range map[string][]tls.CurveID{
		"only the hybrid":                {tls.X25519MLKEM768},
		"classical first":                {tls.X25519, tls.X25519MLKEM768},
		"hybrid first":                   {tls.X25519MLKEM768, tls.X25519},
		"with the other hybrids":         {tls.SecP256r1MLKEM768, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
		"the library's own default list": nil,
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := r.dial(t, r.clientConfig(curves, tls.VersionTLS13, tls.VersionTLS13))
			if err != nil {
				t.Fatal(err)
			}
			st := conn.ConnectionState()
			if st.CurveID != tls.X25519MLKEM768 || st.Version != tls.VersionTLS13 {
				t.Fatalf("negotiated %v at version %x", st.CurveID, st.Version)
			}
		})
	}
}

func TestNoHTTP2AndNoResumption(t *testing.T) {
	r := start(t, nil, nil)
	cfg := r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	for i := range 3 {
		conn, err := r.dial(t, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Reading makes the client take in the session ticket, if there was one.
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = conn.Read(make([]byte, 1))
		st := conn.ConnectionState()
		if st.NegotiatedProtocol != "http/1.1" {
			t.Fatalf("protocol %q, want http/1.1", st.NegotiatedProtocol)
		}
		if st.DidResume {
			t.Fatalf("connection %d resumed an earlier session; every connection must make its own key exchange", i)
		}
	}
}

func TestPlainHTTPOnTheTLSPortGetsNoAnswer(t *testing.T) {
	r := start(t, nil, nil)
	conn, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
	data, _ := io.ReadAll(conn)
	if strings.Contains(string(data), `"status"`) || strings.Contains(string(data), "200") {
		t.Fatalf("plain HTTP was answered: %q", data)
	}
}

func TestTheTLSConfigAllowsOneKeyExchangeAndNothingElse(t *testing.T) {
	cert := testCertificate(t)
	cfg, err := TLSConfig(cert)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("curves %v", cfg.CurvePreferences)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions %x to %x", cfg.MinVersion, cfg.MaxVersion)
	}
	if cfg.GetConfigForClient != nil || cfg.GetCertificate != nil || cfg.VerifyConnection != nil || cfg.VerifyPeerCertificate != nil {
		t.Fatal("a callback could change what a connection uses")
	}
	if !cfg.SessionTicketsDisabled || cfg.ClientAuth != tls.NoClientCert || cfg.InsecureSkipVerify {
		t.Fatalf("session tickets disabled %v, client auth %v", cfg.SessionTicketsDisabled, cfg.ClientAuth)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("protocols %v", cfg.NextProtos)
	}
	// Each call gives its own configuration, so one caller cannot change another's.
	other, _ := TLSConfig(cert)
	other.CurvePreferences[0] = tls.X25519
	if cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("two configurations share their curve list")
	}
}

func TestNoServerWithoutACertificate(t *testing.T) {
	good := testCertificate(t)
	noLeaf := good
	noLeaf.Leaf = nil
	for name, cert := range map[string]tls.Certificate{
		"empty":    {},
		"no key":   {Certificate: good.Certificate, Leaf: good.Leaf},
		"no chain": {PrivateKey: good.PrivateKey, Leaf: good.Leaf},
		"no names": noLeaf,
	} {
		if _, err := New(Options{Settings: testSettings(), Certificate: cert}); !errors.Is(err, ErrNoCertificate) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := TLSConfig(tls.Certificate{}); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("TLSConfig: %v", err)
	}
	bad := testSettings()
	bad.Server.IdleTimeout = 0
	if _, err := New(Options{Settings: bad, Certificate: good}); err == nil {
		t.Fatal("settings that do not hold together were accepted")
	}
}

// The second lock: a handler reached over a connection that is not the hybrid
// post-quantum one refuses it, even if a listener was built without the config.
func TestTheHandlerRefusesAConnectionThatIsNotQuantumSafe(t *testing.T) {
	cert := testCertificate(t)
	srv, err := New(Options{Settings: testSettings(), Certificate: cert})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	t.Run("plain HTTP", func(t *testing.T) {
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		resp, body := get(t, ts.Client(), ts.URL+"/v1/health")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "X25519MLKEM768") || strings.Contains(body, "status") {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
	})

	weak := func(name string, curves []tls.CurveID, maxV uint16) {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewUnstartedServer(srv.Handler())
			ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curves, MaxVersion: maxV}
			ts.StartTLS()
			defer ts.Close()
			c := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519}, MaxVersion: maxV},
				DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, n, ts.Listener.Addr().String())
				},
			}}
			resp, body := get(t, c, "https://localhost/v1/health")
			if resp.StatusCode != http.StatusForbidden || strings.Contains(body, `"status"`) {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
		})
	}
	weak("TLS 1.3 with X25519", []tls.CurveID{tls.X25519}, tls.VersionTLS13)
	// There is no TLS 1.2 case: an ML-DSA certificate cannot be used before
	// TLS 1.3 at all, which the library says when a client asks for it.
}

func TestOnlyTheNamesOfTheCertificateAreAnswered(t *testing.T) {
	r := start(t, nil, nil)
	c := r.hybridClient()
	for host, want := range map[string]int{
		"localhost":                  200,
		"LOCALHOST":                  200,
		"localhost:8443":             200,
		"127.0.0.1":                  200,
		"127.0.0.1:8443":             200,
		"[::1]":                      200,
		"[::1]:8443":                 200,
		"[::ffff:127.0.0.1]":         200,
		"evil.example.com":           421,
		"localhost.evil.example.com": 421,
		"evil-localhost":             421,
		"192.0.2.1":                  421,
		"192.0.2.1:8443":             421,
		"127.0.0.2":                  421,
		"[2001:db8::1]":              421,
		"localhost@evil.example.com": 421,
	} {
		req, err := http.NewRequest("GET", "https://localhost/v1/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("Host %q: %v", host, err)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %q: got %d %q, want %d", host, resp.StatusCode, b, want)
		}
		if want == 421 && (strings.Contains(string(b), "evil") || strings.Contains(string(b), "192.0.2")) {
			t.Errorf("Host %q: the answer repeats the name: %q", host, b)
		}
	}
}

func TestUnknownPathsAndMethodsAnswerInPlainLanguage(t *testing.T) {
	r := start(t, nil, nil)
	c := r.hybridClient()
	resp, body := get(t, c, "https://localhost/v1/does-not-exist-test-value-not-a-real-secret")
	if resp.StatusCode != 404 || !strings.Contains(body, msgNotFound) || strings.Contains(body, "test-value") {
		t.Fatalf("404: got %d %q", resp.StatusCode, body)
	}
	if resp, _ := get(t, c, "https://localhost/"); resp.StatusCode != 404 {
		t.Fatalf("root: %d", resp.StatusCode)
	}
	if resp, _ := get(t, c, "https://localhost/v1/health/"); resp.StatusCode != 404 {
		t.Fatalf("trailing slash: %d", resp.StatusCode)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"} {
		req, _ := http.NewRequest(m, "https://localhost/v1/health", strings.NewReader("{}"))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, HEAD" || !strings.Contains(string(b), msgBadMethod) {
			t.Errorf("%s: got %d allow %q body %q", m, resp.StatusCode, resp.Header.Get("Allow"), b)
		}
	}
	req, _ := http.NewRequest("HEAD", "https://localhost/v1/health", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(b) != 0 {
		t.Fatalf("HEAD: %d with %d bytes", resp.StatusCode, len(b))
	}
}

func echoRoute(s *Server) {
	s.handle("/v1/_echo", methods{http.MethodPost: func(w http.ResponseWriter, r *http.Request) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		writeJSON(w, 200, map[string]int{"read": len(body)})
	}})
}

func TestTheLargestRequestIsTheSetting(t *testing.T) {
	r := start(t, func(s *settings.Settings) { s.Limits.MaxRequestBytes = 100 }, echoRoute)
	c := r.hybridClient()
	post := func(n int, chunked bool) (int, string) {
		var body io.Reader = bytes.NewReader(bytes.Repeat([]byte("a"), n))
		if chunked {
			body = io.MultiReader(body) // hides the length, so the request is sent in chunks
		}
		resp, err := c.Post("https://localhost/v1/_echo", "application/octet-stream", body)
		if err != nil {
			t.Fatalf("POST %d bytes (chunked %v): %v", n, chunked, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, chunked := range []bool{false, true} {
		for n, want := range map[int]int{0: 200, 1: 200, 99: 200, 100: 200, 101: 413, 5000: 413} {
			code, body := post(n, chunked)
			if code != want {
				t.Errorf("%d bytes (chunked %v): got %d %q, want %d", n, chunked, code, body, want)
			}
			if want == 413 && code == 413 && !strings.Contains(body, msgTooLarge) {
				t.Errorf("%d bytes: %q", n, body)
			}
		}
	}
}

func TestALargeBodyIsRefusedByItsLengthEvenWhereNobodyReadsIt(t *testing.T) {
	r := start(t, func(s *settings.Settings) { s.Limits.MaxRequestBytes = 100 }, nil)
	c := r.hybridClient()
	// A small body that is still being sent gets the answer, because the library
	// reads and drops it before it closes.
	for _, n := range []int{101, 5000} {
		resp, err := c.Post("https://localhost/v1/health", "application/octet-stream", bytes.NewReader(make([]byte, n)))
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("%d bytes: got %d, want 413 from the length alone", n, resp.StatusCode)
		}
	}
	// A large body is not read: the connection is closed, and the client sees
	// the answer or the close, never a success.
	for _, n := range []int{200_000, 1 << 20} {
		resp, err := c.Post("https://localhost/v1/health", "application/octet-stream", bytes.NewReader(make([]byte, n)))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("%d bytes: got %d", n, resp.StatusCode)
			}
		}
	}
}

func TestAFailureInsideAnswersWithAFixedMessageAndKeepsServing(t *testing.T) {
	r := start(t, nil, func(s *Server) {
		s.handle("/v1/_boom", methods{http.MethodGet: func(http.ResponseWriter, *http.Request) {
			panic("test-value-not-a-real-secret")
		}})
	})
	c := r.hybridClient()
	req, _ := http.NewRequest("GET", "https://localhost/v1/_boom", nil)
	req.Header.Set("X-Test", "test-value-not-a-real-secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 500 || !strings.Contains(string(b), msgInternalError) || strings.Contains(string(b), "test-value") {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
	if strings.Contains(r.logs.String(), "test-value") {
		t.Fatalf("the log holds what the request or the failure held: %q", r.logs.String())
	}
	if !strings.Contains(r.logs.String(), "failure") {
		t.Fatalf("the failure was not logged: %q", r.logs.String())
	}
	if resp, _ := get(t, c, "https://localhost/v1/health"); resp.StatusCode != 200 {
		t.Fatal("the server stopped answering after a failure")
	}
}

func TestAClientThatDoesNotFinishItsHeadersIsLetGo(t *testing.T) {
	r := start(t, func(s *settings.Settings) {
		s.Server.HeaderTimeout = settings.Duration(300 * time.Millisecond)
		s.Server.RequestTimeout = settings.Duration(time.Minute) // so only the header timeout can end it
	}, nil)
	conn, err := r.dial(t, r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nX-Slow: ")
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(conn)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("the server held a silent connection for %v (read error %v)", elapsed, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the server never closed a connection that sent half a request")
	}
}

func TestHeadersLargerThanTheSettingAreRefused(t *testing.T) {
	r := start(t, func(s *settings.Settings) { s.Server.MaxHeaderBytes = 1024 }, nil)
	req, _ := http.NewRequest("GET", "https://localhost/v1/health", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 8192))
	resp, err := r.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestStoppingLetsAnAnswerFinishAndThenClosesTheDoor(t *testing.T) {
	started := make(chan struct{})
	r := start(t, nil, func(s *Server) {
		s.handle("/v1/_slow", methods{http.MethodGet: func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			time.Sleep(400 * time.Millisecond)
			writeJSON(w, 200, "finished")
		}})
	})
	c := r.hybridClient()
	type result struct {
		code int
		body string
	}
	res := make(chan result, 1)
	go func() {
		resp, err := c.Get("https://localhost/v1/_slow")
		if err != nil {
			res <- result{0, err.Error()}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		res <- result{resp.StatusCode, string(b)}
	}()
	<-started
	r.stop()
	if got := <-res; got.code != 200 || !strings.Contains(got.body, "finished") {
		t.Fatalf("the request in progress got %d %q", got.code, got.body)
	}
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup, which waits for it too
		if err != nil {
			t.Fatalf("Serve after an orderly stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	if conn, err := net.DialTimeout("tcp", r.addr, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("the port still accepts connections after the stop")
	}
}

func TestServeReturnsWhenItsListenerFails(t *testing.T) {
	srv, err := New(Options{Settings: testSettings(), Certificate: testCertificate(t)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(context.Background(), ln) }()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Serve returned nil for a listener that failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestListenKeepsToLoopbackInPersonalMode(t *testing.T) {
	cert := testCertificate(t)
	srv, err := New(Options{Settings: testSettings(), Certificate: cert})
	if err != nil {
		t.Fatal(err)
	}
	// Settings that were changed after they were checked are checked again.
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.1:8443", "[2001:db8::1]:8443", ":8443", "example.com:8443", "127.0.0.1"} {
		srv.set.Server.Listen = addr
		if ln, err := srv.Listen(); err == nil {
			_ = ln.Close()
			t.Errorf("personal mode listened on %q", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		srv.set.Server.Listen = addr
		ln, err := srv.Listen()
		if err != nil {
			t.Logf("%s: %v (the machine may have no such address)", addr, err)
			continue
		}
		_ = ln.Close()
	}
	// Server mode may listen elsewhere; an address of the machine that is not
	// loopback is not assumed here, so the check is that it is not refused for
	// being non-loopback.
	srv.set.Server.Mode = settings.ModeServer
	srv.set.Server.Listen = "0.0.0.0:0"
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("server mode: %v", err)
	}
	_ = ln.Close()
}

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true, "127.5.5.5:1": true,
		"0.0.0.0:1": false, "[::]:1": false, ":1": false, "192.0.2.1:1": false, "example.com:1": false, "127.0.0.1": false, "": false,
		"[::ffff:127.0.0.1]:1": true, "[::ffff:192.0.2.1]:1": false,
	} {
		if got := loopbackAddr(addr); got != want {
			t.Errorf("%q: got %v, want %v", addr, got, want)
		}
	}
}

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{
		"localhost": "localhost", "LocalHost:8443": "localhost", "127.0.0.1:1": "127.0.0.1", "[::1]:1": "::1", "[::1]": "::1",
		"[::ffff:127.0.0.1]:9": "127.0.0.1", "": "", "a:b:c": "a:b:c",
	} {
		if got := hostName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestTheLongestCertificateLifetimeIsTheSameInSettingsAndCrypto(t *testing.T) {
	s := settings.Default()
	s.Server.CertificateValidFor = settings.Duration(crypto.MaxCertificateValidity)
	if err := s.Validate(); err != nil {
		t.Fatalf("the longest lifetime crypto makes is refused by the settings: %v", err)
	}
	s.Server.CertificateValidFor = settings.Duration(crypto.MaxCertificateValidity + time.Hour)
	if err := s.Validate(); err == nil {
		t.Fatal("the settings accept a lifetime that crypto refuses")
	}
}

func TestTheErrorLogDoesNotQuoteClients(t *testing.T) {
	// A client that cannot do the key exchange is expected, and nothing about
	// it reaches the log.
	r := start(t, nil, nil)
	_, err := r.dial(t, r.clientConfig([]tls.CurveID{tls.X25519}, tls.VersionTLS13, tls.VersionTLS13))
	if err == nil {
		t.Fatal("expected a refusal")
	}
	time.Sleep(50 * time.Millisecond)
	if r.logs.Len() != 0 {
		t.Fatalf("a refused handshake was logged: %q", r.logs.String())
	}
}

func TestJSONErrorsAreValidJSON(t *testing.T) {
	r := start(t, nil, nil)
	_, body := get(t, r.hybridClient(), "https://localhost/nothing")
	var e errorBody
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error == "" {
		t.Fatalf("%q: %v", body, err)
	}
}

// closedWithin reports whether the server closes conn within d. Anything it
// writes first (an answer, an error) is read and dropped.
func closedWithin(conn net.Conn, d time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, conn)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

func TestAnIdleConnectionIsClosedAndASlowBodyIsCutOff(t *testing.T) {
	r := start(t, func(s *settings.Settings) {
		s.Server.HeaderTimeout = settings.Duration(200 * time.Millisecond)
		s.Server.RequestTimeout = settings.Duration(600 * time.Millisecond)
		s.Server.IdleTimeout = settings.Duration(300 * time.Millisecond)
	}, echoRoute)
	cfg := r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)

	t.Run("idle", func(t *testing.T) {
		// A server of its own, whose only short limit is the idle one: with no
		// idle time the library falls back to the read time.
		r := start(t, func(s *settings.Settings) {
			s.Server.RequestTimeout = settings.Duration(time.Minute)
			s.Server.IdleTimeout = settings.Duration(300 * time.Millisecond)
		}, nil)
		conn, err := r.dial(t, r.clientConfig([]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
		// The answer arrives, and then the connection is kept open for the next
		// request, but not for longer than the idle time.
		br := make([]byte, 512)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := conn.Read(br); err != nil || !strings.Contains(string(br[:n]), "200 OK") {
			t.Fatalf("no answer: %v", err)
		}
		if !closedWithin(conn, 3*time.Second) {
			t.Fatal("an idle connection was kept open past the idle timeout")
		}
	})

	t.Run("body that does not arrive", func(t *testing.T) {
		conn, err := r.dial(t, cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "POST /v1/_echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc")
		if !closedWithin(conn, 3*time.Second) {
			t.Fatal("a body that never finished held the connection open")
		}
	})
}

func TestTheClientConfigTrustsOneCertificateAndOneKeyExchange(t *testing.T) {
	r := start(t, nil, nil)
	certPEM := pemOf(r.cert.Certificate[0])
	cfg, err := ClientTLSConfig(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 || cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || cfg.InsecureSkipVerify {
		t.Fatalf("config %+v", cfg)
	}
	cfg.ServerName = "localhost"
	conn, err := r.dial(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if conn.ConnectionState().CurveID != tls.X25519MLKEM768 {
		t.Fatal("not the hybrid key exchange")
	}

	t.Run("another server's certificate", func(t *testing.T) {
		other := start(t, nil, nil)
		c2, _ := ClientTLSConfig(pemOf(other.cert.Certificate[0]))
		c2.ServerName = "localhost"
		if _, err := r.dial(t, c2); err == nil {
			t.Fatal("trusted a server it has no certificate for")
		}
	})

	t.Run("a server that cannot do the hybrid key exchange", func(t *testing.T) {
		ts := httptest.NewUnstartedServer(http.NotFoundHandler())
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{r.cert}, CurvePreferences: []tls.CurveID{tls.X25519}}
		ts.StartTLS()
		defer ts.Close()
		c3, _ := ClientTLSConfig(certPEM)
		c3.ServerName = "localhost"
		if conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), c3); err == nil {
			_ = conn.Close()
			t.Fatal("the client used a classical key exchange")
		}
	})

	for name, in := range map[string][]byte{
		"empty": nil, "text": []byte("test-value-not-a-certificate"), "two": append(append([]byte(nil), certPEM...), certPEM...),
		"trailing": append(append([]byte(nil), certPEM...), "x"...), "wrong type": bytes.ReplaceAll(certPEM, []byte("CERTIFICATE"), []byte("PRIVATE KEY")),
		"cut": certPEM[:len(certPEM)/2],
	} {
		if _, err := ClientTLSConfig(in); !errors.Is(err, ErrBadServerCertificate) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	a, _ := ClientTLSConfig(certPEM)
	b, _ := ClientTLSConfig(certPEM)
	a.CurvePreferences[0] = tls.X25519
	if b.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("two client configurations share their curve list")
	}
}
