package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// authNow is the server's clock in these tests. It is set by the test, so no
// test depends on how long it takes.
var authNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// A signer is a key pair with an entry in the vault's list of keys.
type signer struct {
	id   store.ID
	kind store.KeyKind
	key  *crypto.SigningKey
}

// signedFixture is a running server with a vault that holds an owner key, an
// agent key, a device key and a recovery entry that has no signing key.
type signedFixture struct {
	*running
	st       *store.Store
	path     string
	clock    atomic.Int64
	owner    signer
	agent    signer
	device   signer
	recovery store.ID
	// log is the audit log the server writes to, and serverKey its public half.
	log       *audit.Log
	serverKey crypto.VerifyingKey
}

func (f *signedFixture) now() time.Time { return time.Unix(f.clock.Load(), 0) }

func newSigner(t *testing.T, st *store.Store, n byte, kind store.KeyKind) signer {
	t.Helper()
	key, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	id := store.ID{n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, 1}
	if err := st.AddPublicKey(context.Background(), store.PublicKey{ID: id, Kind: kind, Signing: key.VerifyingKey(), AddedAt: authNow}); err != nil {
		t.Fatal(err)
	}
	return signer{id: id, kind: kind, key: key}
}

func startSigned(t *testing.T, mutate func(*settings.Settings), routes func(*Server, *signedFixture)) *signedFixture {
	t.Helper()
	f := &signedFixture{path: filepath.Join(t.TempDir(), "vault.db")}
	f.clock.Store(authNow.Unix())
	st, err := store.Open(context.Background(), f.path, store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.st = st
	f.owner = newSigner(t, st, 0x10, store.KeyOwner)
	f.agent = newSigner(t, st, 0xab, store.KeyAgent)
	f.device = newSigner(t, st, 0x30, store.KeyDevice)
	rcpt := newTestRecipient(t)
	f.recovery = store.ID{0x40, 1}
	if err := st.AddPublicKey(context.Background(), store.PublicKey{ID: f.recovery, Kind: store.KeyRecovery, Recipient: rcpt, AddedAt: authNow}); err != nil {
		t.Fatal(err)
	}
	logKey, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logKey.Destroy)
	if f.log, err = audit.New(st, logKey, f.now); err != nil {
		t.Fatal(err)
	}
	f.serverKey = logKey.VerifyingKey()
	f.running = startWith(t, mutate, func(o *Options) { o.Store, o.Now, o.Log = st, f.now, f.log }, func(s *Server) {
		if routes != nil {
			routes(s, f)
		}
	})
	return f
}

func newTestRecipient(t *testing.T) crypto.Recipient {
	t.Helper()
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Destroy)
	return id.Recipient()
}

// signedRequest is one request ready to send, so that a test can send it twice
// or change it before it goes.
type signedRequest struct {
	method, url string
	host        string // sent as the Host header; empty means the URL's
	body        []byte
	header      string // the value of the header
	rec         crypto.RequestRecord
	sig         []byte
}

// sign builds a request as a client would: the target and the host come from the
// URL, and the time is the server's clock plus offset seconds.
func (f *signedFixture) sign(t *testing.T, who signer, method, url string, body []byte, offset int64) *signedRequest {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignHTTPRequest(req, body, who.id, who.key, f.now().Add(time.Duration(offset)*time.Second)); err != nil {
		t.Fatal(err)
	}
	h := req.Header.Get(AuthHeader)
	fields, ok := parseAuth(h)
	if !ok {
		t.Fatal("the client wrote a header the server cannot read")
	}
	return &signedRequest{
		method: method, url: url, body: body, header: h,
		rec: crypto.RequestRecord{
			Signer: who.id, Time: fields.time, Nonce: fields.nonce, Method: method,
			Host: strings.ToLower(req.URL.Host), Target: req.URL.RequestURI(), Body: body,
		},
		sig: fields.signature,
	}
}

type answer struct {
	status int
	body   string
	header http.Header
}

func (f *signedFixture) send(t *testing.T, r *signedRequest) answer {
	t.Helper()
	a, err := f.sendE(r)
	if err != nil {
		t.Fatalf("%s %s: %v", r.method, r.url, err)
	}
	return a
}

// sendE is send for a goroutine other than the test's: it gives the error back.
func (f *signedFixture) sendE(r *signedRequest) (answer, error) {
	req, err := http.NewRequest(r.method, r.url, bytes.NewReader(r.body))
	if err != nil {
		return answer{}, err
	}
	if r.host != "" {
		req.Host = r.host
	}
	if r.header != "" {
		req.Header.Set(AuthHeader, r.header)
	}
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return answer{status: resp.StatusCode, body: string(b), header: resp.Header}, nil
}

func (f *signedFixture) nonces(t *testing.T) int {
	t.Helper()
	// The store has no call that lists nonces, and none is wanted: a second,
	// read-only connection counts the rows.
	db, err := sql.Open("sqlite", "file:"+f.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request_nonces`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const whoami = "https://localhost/v1/whoami"

func TestASignedRequestIsAnswered(t *testing.T) {
	f := startSigned(t, nil, nil)
	for _, c := range []struct {
		who  signer
		kind string
	}{{f.owner, "owner"}, {f.agent, "agent"}, {f.device, "device"}} {
		a := f.send(t, f.sign(t, c.who, "GET", whoami, nil, 0))
		var got whoamiBody
		if a.status != 200 || json.Unmarshal([]byte(a.body), &got) != nil || got.Kind != c.kind || got.Key != c.who.id.String() {
			t.Fatalf("%s: got %d %q", c.kind, a.status, a.body)
		}
	}
	if got := f.nonces(t); got != 3 {
		t.Fatalf("%d nonces were written for 3 requests", got)
	}
}

func TestAddressesThatNeedASignatureRefuseEveryOtherWayIn(t *testing.T) {
	f := startSigned(t, nil, nil)
	for name, set := range map[string]func(*http.Request){
		"nothing":        func(*http.Request) {},
		"a bearer token": func(r *http.Request) { r.Header.Set("Authorization", "Bearer test-value-not-a-real-secret") },
		"a cookie":       func(r *http.Request) { r.Header.Set("Cookie", "session=test-value-not-a-real-secret") },
		"basic auth":     func(r *http.Request) { r.SetBasicAuth("owner", "test-value-not-a-real-secret") },
		"a query token":  func(r *http.Request) { r.URL.RawQuery = "token=test-value-not-a-real-secret" },
	} {
		req, _ := http.NewRequest("GET", whoami, nil)
		set(req)
		resp, err := f.hybridClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != AuthHeader || !strings.Contains(string(b), msgNeedsSignature) {
			t.Errorf("%s: got %d %q", name, resp.StatusCode, b)
		}
	}
	if f.nonces(t) != 0 {
		t.Fatal("a request without a signature wrote a nonce")
	}
}

func TestMalformedHeadersAreRefused(t *testing.T) {
	f := startSigned(t, nil, nil)
	good := f.sign(t, f.agent, "GET", whoami, nil, 0)
	parts := strings.Split(good.header, ".")
	if len(parts) != 5 {
		t.Fatalf("the header has %d parts", len(parts))
	}
	with := func(i int, v string) string {
		p := append([]string(nil), parts...)
		p[i] = v
		return strings.Join(p, ".")
	}
	cases := map[string]string{
		"empty":               " ",
		"only a version":      "1",
		"another version":     with(0, "2"),
		"version zero":        with(0, "0"),
		"no key":              with(1, ""),
		"short key":           with(1, parts[1][:30]),
		"upper-case key":      with(1, strings.ToUpper(parts[1])),
		"key of zeros":        with(1, strings.Repeat("0", 32)),
		"key that is not hex": with(1, strings.Repeat("z", 32)),
		"no time":             with(2, ""),
		"time with a sign":    with(2, "+"+parts[2]),
		"time with zeros":     with(2, "0"+parts[2]),
		"time of zero":        with(2, "0"),
		"time too long":       with(2, strings.Repeat("9", 25)),
		"time in hex":         with(2, "0x5f"),
		"short nonce":         with(3, parts[3][:20]),
		"long nonce":          with(3, parts[3]+"AA"),
		"padded nonce":        with(3, parts[3]+"=="),
		"nonce with a plus":   with(3, "+"+parts[3][1:]),
		"empty signature":     with(4, ""),
		"padded signature":    with(4, parts[4]+"="),
		"signature in std":    with(4, strings.ReplaceAll(parts[4], "-", "+")),
		"a sixth part":        good.header + ".x",
		"a dot short":         strings.Join(parts[:4], "."),
		"a line break":        good.header + "\r\nX: y",
	}
	for name, h := range cases {
		r := *good
		r.header = h
		a, err := f.sendRaw(&r)
		if err != nil {
			continue // the client library itself refuses a header it cannot write
		}
		if a.status != 401 {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
		}
	}
	if f.nonces(t) != 0 {
		t.Fatal("a malformed request wrote a nonce")
	}
	// The control: the header as it was made, once, is accepted.
	if a := f.send(t, good); a.status != 200 {
		t.Fatalf("the good header gave %d %q", a.status, a.body)
	}
}

// sendRaw is send for a header that may not be legal to write.
func (f *signedFixture) sendRaw(r *signedRequest) (answer, error) {
	req, err := http.NewRequest(r.method, r.url, bytes.NewReader(r.body))
	if err != nil {
		return answer{}, err
	}
	req.Header["Q-Coffer-Auth"] = []string{r.header}
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return answer{status: resp.StatusCode, body: string(b), header: resp.Header}, nil
}

func TestTwoHeadersAreRefused(t *testing.T) {
	f := startSigned(t, nil, nil)
	one := f.sign(t, f.agent, "GET", whoami, nil, 0)
	two := f.sign(t, f.agent, "GET", whoami, nil, 0)
	req, _ := http.NewRequest("GET", whoami, nil)
	req.Header.Add(AuthHeader, one.header)
	req.Header.Add(AuthHeader, two.header)
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("two headers gave %d", resp.StatusCode)
	}
	if f.nonces(t) != 0 {
		t.Fatal("a request with two headers wrote a nonce")
	}
}

// Every part of the request is covered by the signature: a request that is
// changed on its way is refused, and nothing is written for it.
func TestAChangedRequestIsRefused(t *testing.T) {
	f := startSigned(t, nil, func(s *Server, f *signedFixture) {
		echo := func(w http.ResponseWriter, r *http.Request, _ Caller) {
			b, _ := readBody(w, r)
			writeJSON(w, 200, string(b))
		}
		for _, path := range []string{"/v1/_echo", "/v1/_echo2"} {
			s.handle(path, methods{
				http.MethodGet:  s.signed(anyoneWhoSigns, echo),
				http.MethodPost: s.signed(anyoneWhoSigns, echo),
				http.MethodPut:  s.signed(anyoneWhoSigns, echo),
			})
		}
	})
	const url = "https://localhost/v1/_echo?after=7&limit=10"
	body := []byte(`{"note":"test-value-not-a-real-secret"}`)
	base := func() *signedRequest { return f.sign(t, f.agent, "POST", url, body, 0) }

	other := f.sign(t, f.owner, "POST", url, body, 0)
	otherID := f.owner.id
	changes := map[string]func(*signedRequest){
		"method":   func(r *signedRequest) { r.method = "PUT" },
		"path":     func(r *signedRequest) { r.url = "https://localhost/v1/_echo2?after=7&limit=10" },
		"query":    func(r *signedRequest) { r.url = "https://localhost/v1/_echo?after=8&limit=10" },
		"no query": func(r *signedRequest) { r.url = "https://localhost/v1/_echo" },
		"host": func(r *signedRequest) {
			r.url = strings.Replace(r.url, "localhost", "127.0.0.1", 1)
			r.host = "127.0.0.1"
		},
		"body":       func(r *signedRequest) { r.body = []byte(`{"note":"test-value-not-a-real-secreT"}`) },
		"body added": func(r *signedRequest) { r.body = append(bytes.Clone(r.body), ' ') },
		"no body":    func(r *signedRequest) { r.body = nil },
		"time":       func(r *signedRequest) { r.header = replaceField(r.header, 2, bumpTime) },
		"nonce":      func(r *signedRequest) { r.header = replaceField(r.header, 3, flipFirst) },
		"signature": func(r *signedRequest) {
			r.header = replaceField(r.header, 4, func(s string) string { return flipAt(s, 1000) })
		},
		"signature start": func(r *signedRequest) {
			r.header = replaceField(r.header, 4, func(s string) string { return flipAt(s, 5) })
		},
		"another key's id": func(r *signedRequest) {
			r.header = replaceField(r.header, 1, func(string) string { return otherID.String() })
		},
		"another key's signature": func(r *signedRequest) {
			r.header = replaceField(r.header, 4, func(string) string { return b64.EncodeToString(other.sig) })
		},
	}
	for name, change := range changes {
		r := base()
		change(r)
		a := f.send(t, r)
		if a.status != 401 {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
			continue
		}
		if !strings.Contains(a.body, msgBadSignature) {
			t.Errorf("%s: the answer was %q", name, a.body)
		}
	}
	if f.nonces(t) != 0 {
		t.Fatalf("%d nonces were written for requests that were changed", f.nonces(t))
	}
	// And the unchanged one is accepted, so the refusals above were about the change.
	if a := f.send(t, base()); a.status != 200 {
		t.Fatalf("the control gave %d %q", a.status, a.body)
	}
}

func replaceField(h string, i int, change func(string) string) string {
	p := strings.Split(h, ".")
	p[i] = change(p[i])
	return strings.Join(p, ".")
}

func bumpTime(s string) string { return s[:len(s)-1] + string(rune('0'+(int(s[len(s)-1]-'0')+1)%10)) }

func flipFirst(s string) string { return flipAt(s, 0) }

// flipAt changes the character at i to another one of the base64 alphabet.
func flipAt(s string, i int) string {
	c := byte('A')
	if s[i] == 'A' {
		c = 'B'
	}
	return s[:i] + string(c) + s[i+1:]
}

func TestASignedRequestCannotBeUsedTwice(t *testing.T) {
	f := startSigned(t, nil, nil)
	r := f.sign(t, f.agent, "GET", whoami, nil, 0)
	if a := f.send(t, r); a.status != 200 {
		t.Fatalf("the first use: %d %q", a.status, a.body)
	}
	for i := range 3 {
		a := f.send(t, r)
		if a.status != 401 || !strings.Contains(a.body, msgReplayed) {
			t.Fatalf("copy %d: got %d %q", i, a.status, a.body)
		}
	}
	// A new request of the same key is its own request.
	if a := f.send(t, f.sign(t, f.agent, "GET", whoami, nil, 0)); a.status != 200 {
		t.Fatalf("a new request: %d %q", a.status, a.body)
	}
	// A copy is refused for as long as the time check would still pass it, and the
	// clock moving on far enough makes it stale rather than new: it is never
	// accepted again.
	f.clock.Add(int64(settings.Default().Requests.NonceTTL.D() / time.Second))
	if a := f.send(t, r); a.status != 401 || !strings.Contains(a.body, msgStaleClock) {
		t.Fatalf("a copy after the nonce was forgotten: %d %q", a.status, a.body)
	}
}

// The nonce at the very edge of what the time check lets through is still
// remembered: the settings force the list to be kept at least twice as long as
// the skew.
func TestACopyIsRefusedForAsLongAsItCouldPassTheTimeCheck(t *testing.T) {
	f := startSigned(t, nil, nil)
	skew := int64(settings.Default().Requests.MaxClockSkew.D() / time.Second)
	// Signed 60 s in the future, accepted now: it stays fresh until the clock is
	// 120 s on.
	r := f.sign(t, f.agent, "GET", whoami, nil, skew)
	if a := f.send(t, r); a.status != 200 {
		t.Fatalf("the first use: %d %q", a.status, a.body)
	}
	f.clock.Add(2 * skew)
	if a := f.send(t, r); a.status != 401 || !strings.Contains(a.body, msgReplayed) {
		t.Fatalf("a copy at the end of its freshness: %d %q", a.status, a.body)
	}
	f.clock.Add(1)
	if a := f.send(t, r); a.status != 401 || !strings.Contains(a.body, msgStaleClock) {
		t.Fatalf("a copy one second later: %d %q", a.status, a.body)
	}
}

func TestACopyIsRefusedAfterARestart(t *testing.T) {
	f := startSigned(t, nil, nil)
	r := f.sign(t, f.agent, "GET", whoami, nil, 0)
	if a := f.send(t, r); a.status != 200 {
		t.Fatalf("the first use: %d %q", a.status, a.body)
	}
	// A second server on the same file, as after a restart: its memory is empty,
	// the vault's is not.
	second := startWith(t, nil, func(o *Options) { o.Store, o.Now = f.st, f.now }, nil)
	f2 := &signedFixture{running: second, st: f.st, path: f.path}
	f2.clock.Store(f.clock.Load())
	if a := f2.send(t, r); a.status != 401 || !strings.Contains(a.body, msgReplayed) {
		t.Fatalf("a copy after a restart: %d %q", a.status, a.body)
	}
}

func TestCopiesThatArriveTogetherAreAnsweredOnce(t *testing.T) {
	f := startSigned(t, nil, nil)
	r := f.sign(t, f.agent, "GET", whoami, nil, 0)
	var ok, replayed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			a, err := f.sendE(r)
			if err != nil {
				t.Error(err)
				return
			}
			switch {
			case a.status == 200:
				ok.Add(1)
			case a.status == 401 && strings.Contains(a.body, msgReplayed):
				replayed.Add(1)
			default:
				t.Errorf("got %d %q", a.status, a.body)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 || replayed.Load() != 11 {
		t.Fatalf("%d answered and %d refused, want 1 and 11", ok.Load(), replayed.Load())
	}
}

func TestTheTimeOfARequestIsChecked(t *testing.T) {
	f := startSigned(t, nil, nil)
	for _, c := range []struct {
		name   string
		offset int64
		want   int
		msg    string
	}{
		{"now", 0, 200, ""},
		{"60 s old", -60, 200, ""},
		{"60 s ahead", 60, 200, ""},
		{"61 s old", -61, 401, msgStaleClock},
		{"61 s ahead", 61, 401, msgStaleClock},
		{"an hour old", -3600, 401, msgStaleClock},
		{"a day ahead", 86400, 401, msgStaleClock},
	} {
		a := f.send(t, f.sign(t, f.agent, "GET", whoami, nil, c.offset))
		if a.status != c.want || !strings.Contains(a.body, c.msg) {
			t.Errorf("%s: got %d %q", c.name, a.status, a.body)
		}
	}
	if got := f.nonces(t); got != 3 {
		t.Fatalf("%d nonces were written; only the 3 accepted requests may write one", got)
	}
	// A stale request is told so only if it is genuine: a forged one is told its
	// signature is wrong, and no one learns anything about the clock.
	forged := f.sign(t, f.agent, "GET", whoami, nil, -3600)
	forged.header = replaceField(forged.header, 4, func(s string) string { return flipAt(s, 700) })
	if a := f.send(t, forged); a.status != 401 || !strings.Contains(a.body, msgBadSignature) {
		t.Fatalf("a forged old request: %d %q", a.status, a.body)
	}
	// The setting is the one that counts.
	tight := startSigned(t, func(s *settings.Settings) {
		s.Requests.MaxClockSkew = settings.Duration(5 * time.Second)
		s.Requests.NonceTTL = settings.Duration(10 * time.Second)
	}, nil)
	if a := tight.send(t, tight.sign(t, tight.agent, "GET", whoami, nil, 5)); a.status != 200 {
		t.Fatalf("5 s ahead with a skew of 5 s: %d %q", a.status, a.body)
	}
	if a := tight.send(t, tight.sign(t, tight.agent, "GET", whoami, nil, 6)); a.status != 401 {
		t.Fatalf("6 s ahead with a skew of 5 s: %d %q", a.status, a.body)
	}
}

func TestOnlyTheKindsOfKeyAnAddressTakesAreServed(t *testing.T) {
	var ran atomic.Int32
	f := startSigned(t, nil, func(s *Server, _ *signedFixture) {
		s.handle("/v1/_owner", methods{http.MethodGet: s.signed([]store.KeyKind{store.KeyOwner}, func(w http.ResponseWriter, _ *http.Request, c Caller) {
			ran.Add(1)
			writeJSON(w, 200, c.Key.String())
		})})
	})
	const url = "https://localhost/v1/_owner"
	if a := f.send(t, f.sign(t, f.owner, "GET", url, nil, 0)); a.status != 200 {
		t.Fatalf("the owner: %d %q", a.status, a.body)
	}
	for name, who := range map[string]signer{"an agent": f.agent, "a device": f.device} {
		a := f.send(t, f.sign(t, who, "GET", url, nil, 0))
		if a.status != 403 || !strings.Contains(a.body, msgNotAllowed) {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
		}
	}
	if ran.Load() != 1 {
		t.Fatalf("the handler ran %d times", ran.Load())
	}
	// A key that is not allowed in writes nothing: its nonce is not spent.
	if got := f.nonces(t); got != 1 {
		t.Fatalf("%d nonces are kept, want 1 (the owner's)", got)
	}
	// A forged request from an agent is not told what the address needs.
	forged := f.sign(t, f.agent, "GET", url, nil, 0)
	forged.header = replaceField(forged.header, 4, func(s string) string { return flipAt(s, 900) })
	if a := f.send(t, forged); a.status != 401 {
		t.Fatalf("a forged request from an agent: %d %q", a.status, a.body)
	}
}

func TestAKeyThatIsNotInTheListOrCannotSignIsRefused(t *testing.T) {
	f := startSigned(t, nil, nil)
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)
	// A key the vault does not know: its signature is perfectly good.
	unknown := signer{id: store.ID{9, 9, 9}, kind: store.KeyAgent, key: stranger}
	a := f.send(t, f.sign(t, unknown, "GET", whoami, nil, 0))
	if a.status != 401 || !strings.Contains(a.body, msgBadSignature) {
		t.Fatalf("an unknown key: %d %q", a.status, a.body)
	}
	// An entry that is only a recipient: it can sign nothing.
	noSigning := signer{id: f.recovery, kind: store.KeyRecovery, key: stranger}
	b := f.send(t, f.sign(t, noSigning, "GET", whoami, nil, 0))
	if b.status != 401 || b.body != a.body {
		t.Fatalf("a key that cannot sign: %d %q, want the answer an unknown key gets", b.status, b.body)
	}
	// The key of one entry under the id of another.
	swapped := signer{id: f.agent.id, kind: store.KeyAgent, key: f.owner.key}
	c := f.send(t, f.sign(t, swapped, "GET", whoami, nil, 0))
	if c.status != 401 || c.body != a.body {
		t.Fatalf("the wrong key under an id: %d %q", c.status, c.body)
	}
	if f.nonces(t) != 0 {
		t.Fatal("a refused request wrote a nonce")
	}
	// Each refusal is one answer and one line in the log, not two of either.
	if n := strings.Count(f.logs.String(), "a signed request was not accepted"); n != 3 {
		t.Fatalf("%d lines for 3 refusals:\n%s", n, f.logs.String())
	}
}

// Whoever cannot sign cannot make the list of nonces grow: a flood of requests
// with bad signatures leaves the vault's file as it was.
func TestARequestThatIsNotGenuineLeavesNothingBehind(t *testing.T) {
	f := startSigned(t, nil, nil)
	for i := range 20 {
		r := f.sign(t, f.agent, "GET", whoami, nil, 0)
		r.header = replaceField(r.header, 4, func(s string) string { return flipAt(s, 100+i) })
		if a := f.send(t, r); a.status != 401 {
			t.Fatalf("got %d", a.status)
		}
	}
	if f.nonces(t) != 0 {
		t.Fatal("requests with bad signatures wrote nonces")
	}
}

func TestAFullListRefusesNewRequestsButNotCopies(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Requests.MaxNonces = 100 }, nil)
	first := f.sign(t, f.agent, "GET", whoami, nil, 0)
	if a := f.send(t, first); a.status != 200 {
		t.Fatalf("the first: %d %q", a.status, a.body)
	}
	for i := 1; i < 100; i++ {
		n := [crypto.RequestNonceSize]byte{byte(i), 1}
		if err := f.st.UseRequestNonce(context.Background(), f.owner.id, n, f.now(), 5*time.Minute, 100); err != nil {
			t.Fatal(err)
		}
	}
	a := f.send(t, f.sign(t, f.agent, "GET", whoami, nil, 0))
	if a.status != 503 || !strings.Contains(a.body, msgBusy) || a.header.Get("Retry-After") != "300" {
		t.Fatalf("a full list: %d %q %v", a.status, a.body, a.header)
	}
	// A copy of the first is still told it is a copy: nothing was forgotten.
	if b := f.send(t, first); b.status != 401 || !strings.Contains(b.body, msgReplayed) {
		t.Fatalf("a copy with a full list: %d %q", b.status, b.body)
	}
	// When the nonces run out there is room again.
	f.clock.Add(300)
	if c := f.send(t, f.sign(t, f.agent, "GET", whoami, nil, 0)); c.status != 200 {
		t.Fatalf("after they ran out: %d %q", c.status, c.body)
	}
}

// A request signed for one address of the vault is not good for another: not for
// another name, and not for another port, which is what tells two vaults on one
// computer apart.
func TestARequestIsBoundToTheAddressOfTheVault(t *testing.T) {
	f := startSigned(t, nil, nil)
	for name, c := range map[string]struct{ signedFor, sentTo string }{
		"another name":           {"localhost", "127.0.0.1"},
		"a port added":           {"localhost", "localhost:8443"},
		"a port dropped":         {"localhost:8443", "localhost"},
		"another port":           {"localhost:8443", "localhost:9443"},
		"the same name in upper": {"localhost", "LOCALHOST"},
	} {
		r := f.sign(t, f.agent, "GET", "https://"+c.signedFor+"/v1/whoami", nil, 0)
		r.url, r.host = "https://localhost/v1/whoami", c.sentTo
		a := f.send(t, r)
		want := 401
		if name == "the same name in upper" {
			want = 200 // the host is read in lower case on both sides
		}
		if a.status != want {
			t.Errorf("%s: signed for %s, sent to %s: %d %q", name, c.signedFor, c.sentTo, a.status, a.body)
		}
	}
	// The same address with the same port is served.
	p := f.sign(t, f.agent, "GET", "https://localhost:8443/v1/whoami", nil, 0)
	p.url, p.host = "https://localhost/v1/whoami", "localhost:8443"
	if a := f.send(t, p); a.status != 200 {
		t.Fatalf("the same address with a port: %d %q", a.status, a.body)
	}
	if f.nonces(t) != 2 {
		t.Fatalf("%d nonces were written, want 2", f.nonces(t))
	}
}

// What a handler gets: who it is, the hash that names the request, and the body.
func TestTheHandlerGetsTheCallerTheHashAndTheBody(t *testing.T) {
	type got struct {
		c    Caller
		body string
	}
	seen := make(chan got, 1)
	f := startSigned(t, nil, func(s *Server, _ *signedFixture) {
		s.handle("/v1/_post", methods{http.MethodPost: s.signed(anyoneWhoSigns, func(w http.ResponseWriter, r *http.Request, c Caller) {
			b, ok := readBody(w, r)
			if !ok {
				return
			}
			seen <- got{c, string(b)}
			writeJSON(w, 200, "ok")
		})})
	})
	body := []byte("test-value-not-a-real-secret")
	r := f.sign(t, f.agent, "POST", "https://localhost/v1/_post", body, 0)
	if a := f.send(t, r); a.status != 200 {
		t.Fatalf("got %d %q", a.status, a.body)
	}
	g := <-seen
	want, err := crypto.RequestHash(r.rec, r.sig)
	if err != nil {
		t.Fatal(err)
	}
	if g.c.Key != f.agent.id || g.c.Kind != store.KeyAgent || g.c.Request != want || g.body != string(body) {
		t.Fatalf("the handler got %+v", g)
	}
	if hex.EncodeToString(g.c.Request[:]) == strings.Repeat("0", 128) {
		t.Fatal("the request hash is zero")
	}
}

func TestWithoutAVaultTheSignedAddressesAreUnavailable(t *testing.T) {
	r := start(t, nil, nil)
	resp, body := get(t, r.hybridClient(), "https://localhost/v1/whoami")
	if resp.StatusCode != 503 || !strings.Contains(body, msgInternalError) {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestARequestTooLargeIsRefusedBeforeItsBodyIsChecked(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Limits.MaxRequestBytes = 1024 }, nil)
	r := f.sign(t, f.agent, "GET", whoami, bytes.Repeat([]byte("x"), 2048), 0)
	if a := f.send(t, r); a.status != 413 {
		t.Fatalf("got %d %q", a.status, a.body)
	}
	if f.nonces(t) != 0 {
		t.Fatal("a refused request wrote a nonce")
	}
}

// No answer, and no line of the log, repeats what a client sent.
func TestNothingTheClientSentIsRepeated(t *testing.T) {
	f := startSigned(t, nil, nil)
	const marker = "test-value-not-a-real-secret"
	for _, h := range []string{marker, "1." + strings.Repeat("a", 32) + ".5." + marker + "." + marker} {
		req, _ := http.NewRequest("GET", whoami+"?q="+marker, nil)
		req.Header.Set(AuthHeader, h)
		req.Header.Set("Authorization", "Bearer "+marker)
		resp, err := f.hybridClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(b), marker) || strings.Contains(headerText(resp.Header), marker) {
			t.Fatalf("an answer repeats what was sent: %q", b)
		}
	}
	bad := f.sign(t, f.agent, "GET", whoami+"?q="+marker, nil, 0)
	bad.header = replaceField(bad.header, 4, func(s string) string { return flipAt(s, 50) })
	f.send(t, bad)
	if strings.Contains(f.logs.String(), marker) || strings.Contains(f.logs.String(), bad.header) {
		t.Fatalf("the log repeats what was sent: %s", f.logs.String())
	}
}

func headerText(h http.Header) string {
	var sb strings.Builder
	for k, v := range h {
		sb.WriteString(k + ": " + strings.Join(v, ",") + "\n")
	}
	return sb.String()
}

func TestTheClientsHeaderIsTheOneTheServerReads(t *testing.T) {
	for _, n := range []int{0, 1, 2, 4096} {
		key, err := crypto.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		id := store.ID{1, 2, 3}
		req, _ := http.NewRequest("POST", "https://vault.example.com/v1/x?y=1", nil)
		body := bytes.Repeat([]byte("b"), n)
		if err := SignHTTPRequest(req, body, id, key, authNow); err != nil {
			t.Fatal(err)
		}
		f, ok := parseAuth(req.Header.Get(AuthHeader))
		if !ok || f.key != id || f.time != authNow.Unix() || formatAuth(f) != req.Header.Get(AuthHeader) {
			t.Fatalf("n=%d: the header does not parse back as it was written", n)
		}
		sent, _ := io.ReadAll(req.Body)
		if !bytes.Equal(sent, body) || req.ContentLength != int64(n) {
			t.Fatalf("n=%d: the body that is sent is not the body that was signed", n)
		}
		if n > 0 {
			again, err := req.GetBody()
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := io.ReadAll(again); !bytes.Equal(b, body) {
				t.Fatal("GetBody gives another body")
			}
		}
		key.Destroy()
	}
	// A destroyed key signs nothing, and nothing is set.
	key, _ := crypto.NewSigningKey()
	key.Destroy()
	req, _ := http.NewRequest("GET", "https://vault.example.com/v1/x", nil)
	if err := SignHTTPRequest(req, nil, store.ID{1}, key, authNow); !errors.Is(err, crypto.ErrNoKey) || req.Header.Get(AuthHeader) != "" {
		t.Fatalf("got %v", err)
	}
}

// A request made by hand with no method is a GET, as the HTTP library sends it,
// so the signature must be for a GET.
func TestARequestWithNoMethodIsSignedAsAGet(t *testing.T) {
	f := startSigned(t, nil, nil)
	req := &http.Request{URL: mustURL(t, whoami)}
	if err := SignHTTPRequest(req, nil, f.agent.id, f.agent.key, f.now()); err != nil {
		t.Fatal(err)
	}
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
}

// Only the kinds of key that have a signing key may sign.
func TestOnlyOwnersAgentsAndDevicesCanSign(t *testing.T) {
	want := []store.KeyKind{store.KeyOwner, store.KeyAgent, store.KeyDevice}
	if len(anyoneWhoSigns) != len(want) {
		t.Fatalf("%v", anyoneWhoSigns)
	}
	for i, k := range want {
		if anyoneWhoSigns[i] != k {
			t.Fatalf("%v", anyoneWhoSigns)
		}
	}
}

func FuzzParseAuth(f *testing.F) {
	valid := formatAuth(authFields{
		key: store.ID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, time: 1_800_000_000,
		nonce: [crypto.RequestNonceSize]byte{1, 2, 3}, signature: bytes.Repeat([]byte{7}, 3311),
	})
	for _, s := range []string{
		valid, "", ".", "....", "1....", "1.0102030405060708090a0b0c0d0e0f10.1.AAAAAAAAAAAAAAAAAAAAAA.AA",
		valid + ".", valid[:len(valid)-1], strings.ToUpper(valid), strings.ReplaceAll(valid, "1.", "01."),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, ok := parseAuth(s)
		if !ok {
			return
		}
		// Whatever was accepted is the one spelling of what it says, so what is
		// checked is exactly what was signed.
		if formatAuth(got) != s {
			t.Fatalf("accepted a second spelling: %q", s)
		}
		if got.key.IsZero() || got.time < 1 || len(got.signature) == 0 {
			t.Fatal("accepted something that is not whole")
		}
	})
}

// The header is read in one form only, and every part is checked on its own, so
// that no refusal depends on a later check making up for it.
func TestParseAuthRefusesEveryPartThatIsNotWhole(t *testing.T) {
	good := authFields{
		key: store.ID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, time: 1_800_000_000,
		nonce: [crypto.RequestNonceSize]byte{1}, signature: []byte{1, 2, 3},
	}
	if got, ok := parseAuth(formatAuth(good)); !ok || got.key != good.key || got.time != good.time || got.nonce != good.nonce || !bytes.Equal(got.signature, good.signature) {
		t.Fatal("the header does not read back as it was written")
	}
	text := formatAuth(good)
	parts := strings.Split(text, ".")
	with := func(i int, v string) string {
		p := append([]string(nil), parts...)
		p[i] = v
		return strings.Join(p, ".")
	}
	for name, h := range map[string]string{
		"another version": with(0, "2"),
		"zero key":        with(1, strings.Repeat("0", 32)),
		"zero time":       with(2, "0"),
		"no time":         with(2, ""),
		"short nonce":     with(3, b64.EncodeToString(make([]byte, 15))),
		"long nonce":      with(3, b64.EncodeToString(make([]byte, 17))),
		"no signature":    with(4, ""),
		"too few parts":   strings.Join(parts[:4], "."),
		"too many parts":  text + ".1",
		"many many parts": strings.Repeat(".", 50),
	} {
		if _, ok := parseAuth(h); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Decimal times: one spelling each.
func TestParseDecimalHasOneSpelling(t *testing.T) {
	for s, want := range map[string]bool{
		"1": true, "9": true, "10": true, "1700000000": true, "9223372036854775807": true,
		"": false, "0": true, "01": false, "+1": false, "-1": false, "1 ": false, " 1": false, "1e3": false,
		"9223372036854775808": false, "99999999999999999999": false, "１": false,
	} {
		if _, ok := parseDecimal(s); ok != want {
			t.Errorf("%q: got %v, want %v", s, ok, want)
		}
	}
}

// Base64 with unused bits that are set is a second text for the same bytes.
func TestNonCanonicalBase64IsRefused(t *testing.T) {
	// 16 bytes encode to 22 characters whose last one carries 4 unused bits.
	canon := b64.EncodeToString(bytes.Repeat([]byte{0}, 16))
	if _, ok := decodeB64(canon); !ok {
		t.Fatal("the canonical form is refused")
	}
	if _, ok := decodeB64(canon[:21] + "B"); ok {
		t.Fatal("a form with unused bits set was accepted")
	}
	// The library skips line breaks, which would be a second text for the same bytes.
	for _, bad := range []string{canon[:10] + "\r" + canon[10:], canon[:10] + "\n" + canon[10:], canon + "\n", "\r\n" + canon} {
		if _, ok := decodeB64(bad); ok {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
