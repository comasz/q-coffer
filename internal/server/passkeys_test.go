package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/crypto/passkeytest"
	"github.com/comasz/q-coffer/internal/passkey"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// The browser's side of every test here is a pretend phone (see passkeytest) and
// plain requests with the headers a browser sends. The owner's side is a signed
// request, as the owner's device makes it.

const (
	appOrigin = "https://localhost:8443"
	apiBase   = "https://localhost"
)

func newPhone(alg passkeytest.Algorithm) *passkeytest.Authenticator {
	return &passkeytest.Authenticator{Origin: appOrigin, Algorithm: alg}
}

var passkeyAlgorithms = map[string]passkeytest.Algorithm{"ML-DSA-65": passkeytest.MLDSA65, "EdDSA": passkeytest.EdDSA}

// browser is one request a browser would make: the headers are the test's to set.
type browserRequest struct {
	method, path string
	body         []byte
	origin       string // "" sends none
	cookie       string // the value of the session cookie, "" sends none
	extra        map[string]string
}

func (f *signedFixture) browse(t *testing.T, r browserRequest) answer {
	t.Helper()
	req, err := http.NewRequest(r.method, apiBase+r.path, bytes.NewReader(r.body))
	if err != nil {
		t.Fatal(err)
	}
	if r.origin != "" {
		req.Header.Set("Origin", r.origin)
	}
	if r.cookie != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: r.cookie}) //nolint:gosec // a request's cookie, not one that is set
	}
	for k, v := range r.extra {
		req.Header.Set(k, v)
	}
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return answer{status: resp.StatusCode, body: string(b), header: resp.Header}
}

func (f *signedFixture) ownerSends(t *testing.T, method, path string, body []byte) answer {
	t.Helper()
	return f.send(t, f.sign(t, f.owner, method, apiBase+path, body, 0))
}

type step struct {
	Ceremony string          `json:"ceremony"`
	Expires  int64           `json:"expires"`
	Options  json.RawMessage `json:"options"`
}

func decodeStep(t *testing.T, a answer) step {
	t.Helper()
	var s step
	if a.status != 200 || json.Unmarshal([]byte(a.body), &s) != nil || len(s.Ceremony) != 32 || len(s.Options) == 0 {
		t.Fatalf("not a step: %d %q", a.status, a.body)
	}
	return s
}

// addPasskey registers a phone through the owner's signed requests, and returns
// the vault's id for the passkey.
func (f *signedFixture) addPasskey(t *testing.T, phone *passkeytest.Authenticator) string {
	t.Helper()
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	created, err := phone.Create(begin.Options)
	if err != nil {
		t.Fatal(err)
	}
	a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created)
	var got registeredBody
	if a.status != 201 || json.Unmarshal([]byte(a.body), &got) != nil || len(got.ID) != 32 {
		t.Fatalf("a good passkey was not added: %d %q", a.status, a.body)
	}
	return got.ID
}

// beginLogin and finishLogin are the two requests of a login, as the page makes them.
func (f *signedFixture) beginLogin(t *testing.T, origin string) answer {
	t.Helper()
	return f.browse(t, browserRequest{method: "POST", path: "/v1/login/begin", origin: origin})
}

func (f *signedFixture) finishLogin(t *testing.T, ceremony string, answerJSON []byte, origin string) answer {
	t.Helper()
	return f.browse(t, browserRequest{method: "POST", path: "/v1/login/finish?ceremony=" + ceremony, body: answerJSON, origin: origin})
}

// login runs a whole login with a phone and returns the vault's answer to the
// last request.
func (f *signedFixture) login(t *testing.T, phone *passkeytest.Authenticator) answer {
	t.Helper()
	begin := decodeStep(t, f.beginLogin(t, appOrigin))
	got, err := phone.Get(begin.Options)
	if err != nil {
		t.Fatal(err)
	}
	return f.finishLogin(t, begin.Ceremony, got, appOrigin)
}

// loginCookie runs a good login and returns the value of the cookie it set.
func (f *signedFixture) loginCookie(t *testing.T, phone *passkeytest.Authenticator) string {
	t.Helper()
	a := f.login(t, phone)
	if a.status != 200 {
		t.Fatalf("a good login was refused: %d %q", a.status, a.body)
	}
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if c.Name == SessionCookie {
			return c.Value
		}
	}
	t.Fatal("a login set no cookie")
	return ""
}

func (f *signedFixture) entries(t *testing.T) []crypto.AuditEntry {
	t.Helper()
	recs, err := f.st.AuditEntries(context.Background(), f.serverKey, store.AuditHead{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]crypto.AuditEntry, len(recs))
	for i, r := range recs {
		out[i] = r.Entry
	}
	return out
}

// loginEntries are the entries of the owner's logins and passkeys.
func (f *signedFixture) loginEntries(t *testing.T) []crypto.AuditEntry {
	t.Helper()
	var out []crypto.AuditEntry
	for _, e := range f.entries(t) {
		switch audit.Action(e.Action) {
		case audit.OwnerLoggedIn, audit.PasskeyAdded, audit.PasskeyRemoved:
			out = append(out, e)
		}
	}
	return out
}

func (f *signedFixture) requireAuditChainIsGood(t *testing.T) {
	t.Helper()
	if _, err := audit.Verify(context.Background(), f.st, f.serverKey, audit.VerifyOptions{PageSize: 100}); err != nil {
		t.Fatalf("the audit log does not check out: %v", err)
	}
}

func (f *signedFixture) passkeys(t *testing.T, cookie string) []passkeyBody {
	t.Helper()
	a := f.browse(t, browserRequest{method: "GET", path: "/v1/passkeys", cookie: cookie})
	var got struct {
		Passkeys []passkeyBody `json:"passkeys"`
	}
	if a.status != 200 || json.Unmarshal([]byte(a.body), &got) != nil {
		t.Fatalf("the list of passkeys: %d %q", a.status, a.body)
	}
	return got.Passkeys
}

func TestTheOwnerAddsAPasskeyAndLogsInWithIt(t *testing.T) {
	for name, alg := range passkeyAlgorithms {
		t.Run(name, func(t *testing.T) {
			f := startSigned(t, nil, nil)
			phone := newPhone(alg)
			id := f.addPasskey(t, phone)

			a := f.login(t, phone)
			if a.status != 200 {
				t.Fatalf("login: %d %q", a.status, a.body)
			}
			var body loggedInBody
			if err := json.Unmarshal([]byte(a.body), &body); err != nil || body.Passkey != id || body.Expires != f.now().Add(15*time.Minute).Unix() {
				t.Fatalf("the answer to a login: %q %v", a.body, err)
			}
			cookies := (&http.Response{Header: a.header}).Cookies()
			if len(cookies) != 1 {
				t.Fatalf("%d cookies were set", len(cookies))
			}
			c := cookies[0]
			if c.Name != "__Host-qcoffer-session" || len(c.Value) != crypto.SessionTokenLen || c.Path != "/" || c.Domain != "" ||
				!c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 3600 {
				t.Fatalf("the cookie is not the short, host-only, secure, same-site one: %+v", c)
			}
			if strings.Contains(a.body, c.Value) {
				t.Fatal("the token is in the body, where a page can read it")
			}

			// The cookie opens the session addresses.
			info := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: c.Value})
			var sess sessionBody
			if info.status != 200 || json.Unmarshal([]byte(info.body), &sess) != nil || sess.Passkey != id || sess.Started != f.now().Unix() {
				t.Fatalf("session: %d %q", info.status, info.body)
			}
			list := f.passkeys(t, c.Value)
			if len(list) != 1 || list[0].ID != id || list[0].Added != f.now().Unix() || list[0].LastUsed != f.now().Unix() {
				t.Fatalf("the passkeys: %+v", list)
			}

			// The log says what happened, and who.
			var kinds []audit.Action
			for _, e := range f.loginEntries(t) {
				kinds = append(kinds, audit.Action(e.Action))
				if e.ActorKind != crypto.ActorOwner || store.ID(e.Actor) != f.owner.id || e.Result != uint8(audit.OK) || store.ID(e.Item).String() != id {
					t.Errorf("entry %d: %+v", e.Seq, e)
				}
				if audit.Action(e.Action) == audit.PasskeyAdded && e.Request == ([crypto.AuditHashSize]byte{}) {
					t.Error("the entry for adding a passkey does not name the signed request")
				}
				if audit.Action(e.Action) == audit.OwnerLoggedIn && e.Request != ([crypto.AuditHashSize]byte{}) {
					t.Error("a login has no signed request to name")
				}
			}
			if len(kinds) != 2 || kinds[0] != audit.PasskeyAdded || kinds[1] != audit.OwnerLoggedIn {
				t.Fatalf("the log has %v", kinds)
			}
			f.requireAuditChainIsGood(t)
		})
	}
}

func TestOnlyTheOwnersSignatureAddsOrRemovesAPasskey(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	id := f.addPasskey(t, phone)
	cookie := f.loginCookie(t, phone) // a login is not enough
	entriesBefore := len(f.entries(t))

	// Begin a registration as the owner so that there is a step to finish.
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	other := newPhone(passkeytest.EdDSA)
	created, err := other.Create(begin.Options)
	if err != nil {
		t.Fatal(err)
	}
	attempts := map[string]struct {
		method, path string
		body         []byte
	}{
		"begin":  {"POST", "/v1/passkeys/begin", nil},
		"finish": {"POST", "/v1/passkeys/finish?ceremony=" + begin.Ceremony, created},
		"remove": {"DELETE", "/v1/passkeys/" + id, nil},
	}
	for name, at := range attempts {
		for who, sender := range map[string]func() answer{
			"nobody": func() answer {
				return f.browse(t, browserRequest{method: at.method, path: at.path, body: at.body, origin: appOrigin})
			},
			"a login": func() answer {
				return f.browse(t, browserRequest{method: at.method, path: at.path, body: at.body, origin: appOrigin, cookie: cookie})
			},
			"an agent": func() answer { return f.send(t, f.sign(t, f.agent, at.method, apiBase+at.path, at.body, 0)) },
			"a device": func() answer { return f.send(t, f.sign(t, f.device, at.method, apiBase+at.path, at.body, 0)) },
			"a bearer": func() answer {
				return f.browse(t, browserRequest{method: at.method, path: at.path, body: at.body, extra: map[string]string{"Authorization": "Bearer test-value-not-a-real-secret"}})
			},
		} {
			a := sender()
			if a.status != 401 && a.status != 403 {
				t.Errorf("%s by %s: got %d %q", name, who, a.status, a.body)
			}
		}
	}
	if got := f.passkeys(t, cookie); len(got) != 1 || got[0].ID != id {
		t.Fatalf("a request that was not the owner's changed the passkeys: %+v", got)
	}
	if got := len(f.entries(t)); got != entriesBefore {
		t.Fatalf("a refused request wrote %d audit entries", got-entriesBefore)
	}
	// The owner's own finish still works: none of the above used up the step.
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created); a.status != 201 {
		t.Fatalf("the owner's finish: %d %q", a.status, a.body)
	}
}

func TestALoginOpensSessionAddressesAndASignatureOpensOnlySignedOnes(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	cookie := f.loginCookie(t, phone)

	a := f.browse(t, browserRequest{method: "GET", path: "/v1/whoami", cookie: cookie})
	if a.status != 401 || !strings.Contains(a.body, msgNeedsSignature) {
		t.Fatalf("a login opened a signed address: %d %q", a.status, a.body)
	}
	s := f.send(t, f.sign(t, f.owner, "GET", apiBase+"/v1/session", nil, 0))
	if s.status != 401 || !strings.Contains(s.body, msgNeedsLogin) {
		t.Fatalf("a signature opened a session address: %d %q", s.status, s.body)
	}
	l := f.send(t, f.sign(t, f.owner, "GET", apiBase+"/v1/passkeys", nil, 0))
	if l.status != 401 {
		t.Fatalf("a signature listed the passkeys: %d %q", l.status, l.body)
	}
}

func TestEveryWayOfRefusingALoginCookie(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	cookie := f.loginCookie(t, phone)
	other := f.loginCookie(t, phone)

	cases := map[string]browserRequest{
		"no cookie":                    {method: "GET", path: "/v1/session"},
		"a cookie that is not a token": {method: "GET", path: "/v1/session", cookie: "test-value-not-a-real-secret"},
		"another cookie's name":        {method: "GET", path: "/v1/session", extra: map[string]string{"Cookie": "session=" + cookie}},
		"without the host prefix":      {method: "GET", path: "/v1/session", extra: map[string]string{"Cookie": "qcoffer-session=" + cookie}},
		"a bearer token":               {method: "GET", path: "/v1/session", extra: map[string]string{"Authorization": "Bearer " + cookie}},
		"a header named like it":       {method: "GET", path: "/v1/session", extra: map[string]string{SessionCookie: cookie}},
		"a changed token":              {method: "GET", path: "/v1/session", cookie: cookie[:len(cookie)-2] + "AA"},
		"two cookies of the name":      {method: "GET", path: "/v1/session", extra: map[string]string{"Cookie": SessionCookie + "=" + cookie + "; " + SessionCookie + "=" + other}},
		"a token in the query":         {method: "GET", path: "/v1/session?token=" + cookie},
	}
	for name, r := range cases {
		a := f.browse(t, r)
		if a.status != 401 || !strings.Contains(a.body, msgNeedsLogin) {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
		}
	}
	if a := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: cookie}); a.status != 200 {
		t.Fatalf("the good cookie: %d", a.status)
	}
}

func TestALoginIsShortAndEndsWithItsTime(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	cookie := f.loginCookie(t, phone)
	get := func() int {
		return f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: cookie}).status
	}
	// Busy: every 10 minutes keeps the idle time away but not the hour.
	for i := 1; i <= 5; i++ {
		f.clock.Add(10 * 60)
		if got := get(); got != 200 {
			t.Fatalf("after %d minutes the login was refused with %d", i*10, got)
		}
	}
	f.clock.Add(9*60 + 59) // 59m59s after the start
	if got := get(); got != 200 {
		t.Fatalf("a second before its hour was up: %d", got)
	}
	f.clock.Add(1)
	if got := get(); got != 401 {
		t.Fatalf("at the end of its hour: %d", got)
	}
	// An idle one ends too.
	cookie = f.loginCookie(t, phone)
	f.clock.Add(15*60 - 1)
	if got := get(); got != 200 {
		t.Fatalf("a second before the idle time: %d", got)
	}
	f.clock.Add(15 * 60)
	if got := get(); got != 401 {
		t.Fatalf("after the idle time: %d", got)
	}
}

func TestLoggingOutEndsOnlyThatLoginAndNeedsTheAppsOrigin(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	a, b := f.loginCookie(t, phone), f.loginCookie(t, phone)
	for name, origin := range map[string]string{"no origin": "", "another site": "https://evil.example", "the same host on another port": "https://localhost:9443", "http": "http://localhost:8443", "null": "null"} {
		got := f.browse(t, browserRequest{method: "POST", path: "/v1/logout", cookie: a, origin: origin})
		if got.status != 403 || !strings.Contains(got.body, msgForeignOrigin) {
			t.Errorf("%s: got %d %q", name, got.status, got.body)
		}
	}
	two := f.browse(t, browserRequest{method: "POST", path: "/v1/logout", cookie: a, origin: appOrigin, extra: map[string]string{}})
	if two.status != 200 {
		t.Fatalf("logout: %d %q", two.status, two.body)
	}
	cleared := (&http.Response{Header: two.header}).Cookies()
	if len(cleared) != 1 || cleared[0].Name != SessionCookie || cleared[0].MaxAge != -1 || cleared[0].Value != "" || !cleared[0].Secure || !cleared[0].HttpOnly {
		t.Fatalf("the browser was not told to drop the cookie: %+v", cleared)
	}
	if got := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: a}); got.status != 401 {
		t.Fatalf("a login that was ended: %d", got.status)
	}
	if got := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: b}); got.status != 200 {
		t.Fatalf("another login was ended too: %d", got.status)
	}
	// The second origin header is no better than none.
	req, _ := http.NewRequest("POST", apiBase+"/v1/logout", nil)
	req.Header.Add("Origin", appOrigin)
	req.Header.Add("Origin", "https://evil.example")
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: b}) //nolint:gosec // a request's cookie, not one that is set
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("two origins: %d", resp.StatusCode)
	}
	// A GET is not a change and needs no origin; a login is not ended by one.
	if got := f.browse(t, browserRequest{method: "GET", path: "/v1/logout", cookie: b}); got.status != 405 {
		t.Fatalf("logging out with a GET: %d", got.status)
	}
	if got := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: b}); got.status != 200 {
		t.Fatalf("the login did not survive: %d", got.status)
	}
}

func TestRemovingAPasskeyEndsTheLoginsMadeWithItAndRefusesItAtOnce(t *testing.T) {
	f := startSigned(t, nil, nil)
	keep, drop := newPhone(passkeytest.MLDSA65), newPhone(passkeytest.EdDSA)
	keepID := f.addPasskey(t, keep)
	dropID := f.addPasskey(t, drop)
	keepCookie, dropCookie := f.loginCookie(t, keep), f.loginCookie(t, drop)

	a := f.ownerSends(t, "DELETE", "/v1/passkeys/"+dropID, nil)
	var got removedBody
	if a.status != 200 || json.Unmarshal([]byte(a.body), &got) != nil || got.ID != dropID || got.LoginsEnded != 1 || got.Left != 1 {
		t.Fatalf("removal: %d %q", a.status, a.body)
	}
	if s := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: dropCookie}); s.status != 401 {
		t.Fatalf("a login made with the removed passkey went on: %d", s.status)
	}
	if s := f.browse(t, browserRequest{method: "GET", path: "/v1/session", cookie: keepCookie}); s.status != 200 {
		t.Fatalf("a login made with the other passkey ended: %d", s.status)
	}
	if l := f.login(t, drop); l.status != 401 {
		t.Fatalf("the removed passkey logged in: %d %q", l.status, l.body)
	}
	if l := f.login(t, keep); l.status != 200 {
		t.Fatalf("the other passkey was refused: %d %q", l.status, l.body)
	}
	if list := f.passkeys(t, keepCookie); len(list) != 1 || list[0].ID != keepID {
		t.Fatalf("the list after the removal: %+v", list)
	}
	removed := 0
	for _, e := range f.loginEntries(t) {
		if audit.Action(e.Action) == audit.PasskeyRemoved {
			removed++
			if store.ID(e.Item).String() != dropID || store.ID(e.Actor) != f.owner.id || e.Result != uint8(audit.OK) || e.Request == ([crypto.AuditHashSize]byte{}) {
				t.Errorf("the entry of the removal: %+v", e)
			}
		}
	}
	if removed != 1 {
		t.Fatalf("%d entries for one removal", removed)
	}
	for _, path := range []string{"/v1/passkeys/" + dropID, "/v1/passkeys/" + store.ID{9}.String(), "/v1/passkeys/not-an-id", "/v1/passkeys/" + strings.Repeat("0", 32)} {
		if a := f.ownerSends(t, "DELETE", path, nil); a.status != 404 {
			t.Errorf("%s: %d %q", path, a.status, a.body)
		}
	}
	f.requireAuditChainIsGood(t)
}

func TestARegistrationThatIsNotTheOwnersDeviceIsRefusedAndLogged(t *testing.T) {
	f := startSigned(t, nil, nil)
	cases := map[string]func(*passkeytest.Authenticator){
		"another web address":         func(a *passkeytest.Authenticator) { a.Origin = "https://evil.example" },
		"the owner not verified":      func(a *passkeytest.Authenticator) { a.NoUserVerification = true },
		"another challenge":           func(a *passkeytest.Authenticator) { a.OtherChallenge = true },
		"an attestation it asked not": func(a *passkeytest.Authenticator) { a.AttestationFormat = "packed" },
		"another host":                func(a *passkeytest.Authenticator) { a.RPID = "example.com" },
	}
	for name, mutate := range cases {
		before := len(f.entries(t))
		phone := newPhone(passkeytest.MLDSA65)
		mutate(phone)
		begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
		created, err := phone.Create(begin.Options)
		if err != nil {
			t.Fatal(err)
		}
		a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created)
		if a.status != 400 || !strings.Contains(a.body, msgNotRegistered) {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
		}
		es := f.entries(t)
		if len(es) != before+1 || audit.Action(es[len(es)-1].Action) != audit.PasskeyAdded || es[len(es)-1].Result != uint8(audit.Denied) ||
			es[len(es)-1].Item != ([16]byte{}) || store.ID(es[len(es)-1].Actor) != f.owner.id {
			t.Errorf("%s: the log has %d new entries, the last %+v", name, len(es)-before, es[len(es)-1])
		}
		// The step is used up by a refusal.
		if again := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created); again.status != 410 {
			t.Errorf("%s: the step was usable twice: %d", name, again.status)
		}
	}
	if got := f.passkeysInStore(t); len(got) != 0 {
		t.Fatalf("%d passkeys were stored although every one was refused", len(got))
	}
}

func TestAStepOfTheWrongKindOrOwnerOrAgeCannotFinishARegistration(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	other := newPhone(passkeytest.MLDSA65)
	// A login step used as a registration.
	loginStep := decodeStep(t, f.beginLogin(t, appOrigin))
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	created, _ := other.Create(begin.Options)
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+loginStep.Ceremony, created); a.status != 410 {
		t.Errorf("a login step finished a registration: %d %q", a.status, a.body)
	}
	for name, q := range map[string]string{
		"no step":         "",
		"an empty step":   "?ceremony=",
		"a short step":    "?ceremony=abcd",
		"a step of zeros": "?ceremony=" + strings.Repeat("0", 32),
		"two steps":       "?ceremony=" + begin.Ceremony + "&ceremony=" + begin.Ceremony,
		"capitals":        "?ceremony=" + strings.ToUpper(begin.Ceremony),
		"not hex":         "?ceremony=" + strings.Repeat("z", 32),
	} {
		if a := f.ownerSends(t, "POST", "/v1/passkeys/finish"+q, created); a.status != 400 {
			t.Errorf("%s: got %d %q", name, a.status, a.body)
		}
	}
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+store.ID{0xee}.String(), created); a.status != 410 {
		t.Errorf("a step that was never begun: %d", a.status)
	}
	// The real step still works once, and never twice.
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created); a.status != 201 {
		t.Fatalf("the real step: %d %q", a.status, a.body)
	}
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created); a.status != 410 {
		t.Fatalf("the same step twice: %d %q", a.status, a.body)
	}
	// One that waited too long.
	late := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	created2, _ := newPhone(passkeytest.EdDSA).Create(late.Options)
	f.clock.Add(5 * 60)
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+late.Ceremony, created2); a.status != 410 {
		t.Fatalf("a step that ran out: %d %q", a.status, a.body)
	}
}

func TestADeviceCannotBeAddedTwiceAndThereIsARoomLimit(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Passkeys.MaxPasskeys = 2 }, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	// The page excludes what is registered, and a device that reads the list
	// refuses by itself.
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	if _, err := phone.Create(begin.Options); err == nil {
		t.Fatal("the device made a second passkey for the same account")
	}
	// A second device is welcome, up to the setting.
	f.addPasskey(t, newPhone(passkeytest.EdDSA))
	// The room is full now (2 of 2): the next begin is refused.
	a := f.ownerSends(t, "POST", "/v1/passkeys/begin", nil)
	if a.status != 409 || !strings.Contains(a.body, msgTooManyPasskeys) {
		t.Fatalf("a third passkey: %d %q", a.status, a.body)
	}
}

func TestTheSameCredentialIsNeverStoredTwice(t *testing.T) {
	f := startSigned(t, nil, nil)
	first := newPhone(passkeytest.EdDSA)
	first.FixedCredentialID = bytes.Repeat([]byte{0x42}, 32)
	f.addPasskey(t, first)
	second := newPhone(passkeytest.MLDSA65)
	second.IgnoreExclude, second.FixedCredentialID = true, bytes.Repeat([]byte{0x42}, 32)
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	created, err := second.Create(begin.Options)
	if err != nil {
		t.Fatal(err)
	}
	a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created)
	if a.status != 409 || !strings.Contains(a.body, msgAlreadyRegistered) {
		t.Fatalf("the same credential id again: %d %q", a.status, a.body)
	}
	have, _ := f.st.Passkeys(context.Background())
	if len(have) != 1 {
		t.Fatalf("%d passkeys", len(have))
	}
}

func TestOnlyTheAppsOwnOriginMayBeginOrFinishALogin(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	for name, origin := range map[string]string{"none": "", "another site": "https://evil.example", "another port": "https://localhost:9443", "http": "http://localhost:8443", "null": "null", "the host and a path": "https://localhost:8443/"} {
		if a := f.beginLogin(t, origin); a.status != 403 || !strings.Contains(a.body, msgForeignOrigin) {
			t.Errorf("begin from %s: %d %q", name, a.status, a.body)
		}
	}
	begin := decodeStep(t, f.beginLogin(t, appOrigin))
	got, _ := phone.Get(begin.Options)
	for name, origin := range map[string]string{"none": "", "another site": "https://evil.example"} {
		if a := f.finishLogin(t, begin.Ceremony, got, origin); a.status != 403 {
			t.Errorf("finish from %s: %d %q", name, a.status, a.body)
		}
	}
	// A refused origin did not use the step up.
	if a := f.finishLogin(t, begin.Ceremony, got, appOrigin); a.status != 200 {
		t.Fatalf("the step was used up by a refusal: %d %q", a.status, a.body)
	}
}

func TestALoginNeedsAPasskeyToExist(t *testing.T) {
	f := startSigned(t, nil, nil)
	if a := f.beginLogin(t, appOrigin); a.status != 409 || !strings.Contains(a.body, msgNoPasskeys) {
		t.Fatalf("a login on a vault with no passkey: %d %q", a.status, a.body)
	}
	if got := f.srv.sessions.Len(f.now()); got != 0 {
		t.Fatalf("%d logins", got)
	}
}

func TestAnAnswerIsUsedOnceAndForItsOwnStep(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	begin := decodeStep(t, f.beginLogin(t, appOrigin))
	answerJSON, _ := phone.Get(begin.Options)
	if a := f.finishLogin(t, begin.Ceremony, answerJSON, appOrigin); a.status != 200 {
		t.Fatalf("%d %q", a.status, a.body)
	}
	// The answer again for the same step: the step is gone.
	if a := f.finishLogin(t, begin.Ceremony, answerJSON, appOrigin); a.status != 410 {
		t.Fatalf("a recorded answer was accepted again: %d %q", a.status, a.body)
	}
	// ... and for a new step, which has a challenge of its own.
	next := decodeStep(t, f.beginLogin(t, appOrigin))
	if a := f.finishLogin(t, next.Ceremony, answerJSON, appOrigin); a.status != 401 {
		t.Fatalf("a recorded answer was accepted for another step: %d %q", a.status, a.body)
	}
	// A step that ran out.
	late := decodeStep(t, f.beginLogin(t, appOrigin))
	got, _ := phone.Get(late.Options)
	f.clock.Add(5 * 60)
	if a := f.finishLogin(t, late.Ceremony, got, appOrigin); a.status != 410 {
		t.Fatalf("a step that ran out: %d %q", a.status, a.body)
	}
	for name, q := range map[string]string{"no step": "", "an unknown step": "?ceremony=" + store.ID{0xee}.String(), "a bad step": "?ceremony=nope"} {
		a := f.browse(t, browserRequest{method: "POST", path: "/v1/login/finish" + q, body: got, origin: appOrigin})
		want := 400
		if name == "an unknown step" {
			want = 410
		}
		if a.status != want {
			t.Errorf("%s: %d %q", name, a.status, a.body)
		}
	}
}

func TestEveryLoginThatIsNotTheOwnersGetsTheSameAnswerAndNoCookie(t *testing.T) {
	cases := map[string]func(*passkeytest.Authenticator){
		"another web address":     func(a *passkeytest.Authenticator) { a.Origin = "https://evil.example" },
		"another host":            func(a *passkeytest.Authenticator) { a.RPID = "example.com" },
		"another challenge":       func(a *passkeytest.Authenticator) { a.OtherChallenge = true },
		"the owner not verified":  func(a *passkeytest.Authenticator) { a.NoUserVerification = true },
		"the owner not present":   func(a *passkeytest.Authenticator) { a.NoUserPresence = true },
		"a changed signature":     func(a *passkeytest.Authenticator) { a.BadSignature = true },
		"another user handle":     func(a *passkeytest.Authenticator) { a.UserHandle = bytes.Repeat([]byte{7}, 16) },
		"a registration's answer": func(a *passkeytest.Authenticator) { a.WrongType = true },
	}
	var first string
	for name, mutate := range cases {
		f := startSigned(t, nil, nil)
		phone := newPhone(passkeytest.MLDSA65)
		f.addPasskey(t, phone)
		mutate(phone)
		a := f.login(t, phone)
		if a.status != 401 || !strings.Contains(a.body, msgLoginRefused) {
			t.Errorf("%s: %d %q", name, a.status, a.body)
		}
		if first == "" {
			first = a.body
		} else if a.body != first {
			t.Errorf("%s: the words differ from another refusal: %q vs %q", name, a.body, first)
		}
		if len((&http.Response{Header: a.header}).Cookies()) != 0 {
			t.Errorf("%s: a cookie was set", name)
		}
		if f.srv.sessions.Len(f.now()) != 0 {
			t.Errorf("%s: a login was granted", name)
		}
		// A known passkey that fails is written to the log, as a refusal of the owner's login.
		es := f.loginEntries(t)
		last := es[len(es)-1]
		if audit.Action(last.Action) != audit.OwnerLoggedIn || last.Result != uint8(audit.Denied) || store.ID(last.Actor) != f.owner.id {
			t.Errorf("%s: the log has %+v", name, last)
		}
		if got := f.passkeysInStore(t); len(got) != 1 || got[0].SignCount != 0 && name == "another challenge" {
			t.Errorf("%s: %+v", name, got)
		}
		f.requireAuditChainIsGood(t)
	}
}

func (f *signedFixture) passkeysInStore(t *testing.T) []store.Passkey {
	t.Helper()
	have, err := f.st.Passkeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return have
}

func TestAPasskeyThatIsNotKnownIsRefusedAndLeavesNoLine(t *testing.T) {
	f := startSigned(t, nil, nil)
	f.addPasskey(t, newPhone(passkeytest.EdDSA))
	stranger := newPhone(passkeytest.EdDSA)
	// The stranger registers on a vault of their own, which is not this one.
	g := startSigned(t, nil, nil)
	g.addPasskey(t, stranger)
	before := len(f.entries(t))
	a := f.login(t, stranger)
	if a.status != 401 || !strings.Contains(a.body, msgLoginRefused) {
		t.Fatalf("%d %q", a.status, a.body)
	}
	if len(f.entries(t)) != before {
		t.Fatal("a login by nobody who is known wrote a line, which anyone could make the log fill with")
	}
}

func TestACopyOfAPasskeyIsRefusedByItsCounterAndTheRealOneStillWorks(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	stolen := phone.Clone()
	if a := f.login(t, phone); a.status != 200 { // counter 1
		t.Fatalf("%d %q", a.status, a.body)
	}
	if a := f.login(t, phone); a.status != 200 { // counter 2
		t.Fatalf("%d %q", a.status, a.body)
	}
	if a := f.login(t, stolen); a.status != 401 { // the copy says 1
		t.Fatalf("a copy that counted less: %d %q", a.status, a.body)
	}
	es := f.loginEntries(t)
	if last := es[len(es)-1]; audit.Action(last.Action) != audit.OwnerLoggedIn || last.Result != uint8(audit.Denied) {
		t.Fatalf("the copy left no line: %+v", last)
	}
	if got := f.passkeysInStore(t); got[0].SignCount != 2 {
		t.Fatalf("the counter is %d", got[0].SignCount)
	}
	if a := f.login(t, phone); a.status != 200 { // counter 3
		t.Fatalf("the real device after the copy: %d %q", a.status, a.body)
	}
	// A copy that is ahead of the owner wins the counter: the owner's next login
	// is the one that is refused, which is how the owner finds out.
	for range 5 {
		_, _ = stolen.Get(mustOptions(t, f))
	}
	if a := f.login(t, stolen); a.status != 200 {
		t.Fatalf("a copy that is ahead: %d %q", a.status, a.body)
	}
	if a := f.login(t, phone); a.status != 401 {
		t.Fatalf("the owner after the copy ran ahead: %d %q", a.status, a.body)
	}
}

// mustOptions begins a login and returns its options, for a phone to use up counter values.
func mustOptions(t *testing.T, f *signedFixture) []byte {
	t.Helper()
	return decodeStep(t, f.beginLogin(t, appOrigin)).Options
}

func TestAPasskeyThatCountsNothingLogsInEveryTime(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	phone.NoCounter, phone.BackupEligible, phone.BackupState = true, true, true
	f.addPasskey(t, phone)
	for i := range 3 {
		if a := f.login(t, phone); a.status != 200 {
			t.Fatalf("login %d: %d %q", i, a.status, a.body)
		}
	}
	list := f.passkeysInStore(t)
	if !list[0].BackupEligible || !list[0].BackupState {
		t.Fatalf("the flags were lost: %+v", list[0])
	}
}

func TestNoLoginIsGrantedWithoutItsLineInTheAuditLog(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	// Someone who holds the file changes an entry: the log no longer checks out,
	// and the vault does not add to it.
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test
	if _, err := db.Exec(`UPDATE audit_entries SET result = result + 1 WHERE seq = (SELECT MAX(seq) FROM audit_entries)`); err != nil {
		t.Fatal(err)
	}
	a := f.login(t, phone)
	if a.status != 503 || !strings.Contains(a.body, msgNoAuditLog) {
		t.Fatalf("a login with a log that cannot be written: %d %q", a.status, a.body)
	}
	if len((&http.Response{Header: a.header}).Cookies()) != 0 || f.srv.sessions.Len(f.now()) != 0 {
		t.Fatal("a login was granted without its line")
	}
	// Nor is a passkey added or removed without one.
	begin := decodeStep(t, f.ownerSends(t, "POST", "/v1/passkeys/begin", nil))
	created, _ := newPhone(passkeytest.EdDSA).Create(begin.Options)
	if a := f.ownerSends(t, "POST", "/v1/passkeys/finish?ceremony="+begin.Ceremony, created); a.status != 503 {
		t.Fatalf("a passkey was added without its line: %d %q", a.status, a.body)
	}
	if got := f.passkeysInStore(t); len(got) != 1 {
		t.Fatalf("%d passkeys", len(got))
	}
	if a := f.ownerSends(t, "DELETE", "/v1/passkeys/"+f.passkeysInStore(t)[0].ID.String(), nil); a.status != 503 {
		t.Fatalf("a passkey was removed without its line: %d %q", a.status, a.body)
	}
	if got := f.passkeysInStore(t); len(got) != 1 {
		t.Fatalf("%d passkeys after the refused removal", len(got))
	}
}

func TestFailedLoginsFillTheLogOnlyAsFarAsTheSettingAllows(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Passkeys.MaxFailedLogins = 3 }, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	denied := func() int {
		n := 0
		for _, e := range f.loginEntries(t) {
			if audit.Action(e.Action) == audit.OwnerLoggedIn && e.Result == uint8(audit.Denied) {
				n++
			}
		}
		return n
	}
	bad := newPhone(passkeytest.EdDSA)
	*bad = *phone
	bad.BadSignature = true
	for i := range 10 {
		if a := f.login(t, bad); a.status != 401 {
			t.Fatalf("failure %d: %d", i, a.status)
		}
	}
	if got := denied(); got != 3 {
		t.Fatalf("%d failed logins were written, the setting is 3", got)
	}
	// The owner is not locked out by it, and the success is always written.
	if a := f.login(t, phone); a.status != 200 {
		t.Fatalf("the owner after ten failures: %d %q", a.status, a.body)
	}
	ok := 0
	for _, e := range f.loginEntries(t) {
		if audit.Action(e.Action) == audit.OwnerLoggedIn && e.Result == uint8(audit.OK) {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d entries for one good login", ok)
	}
	// A new window starts after the old one: failures are written again.
	f.clock.Add(10 * 60)
	if a := f.login(t, bad); a.status != 401 {
		t.Fatal(a.status)
	}
	if got := denied(); got != 4 {
		t.Fatalf("%d failed logins are written after the window, want 4", got)
	}
}

func TestPasskeyAddressesRefuseWhatIsNotTheirMethod(t *testing.T) {
	f := startSigned(t, nil, nil)
	for _, c := range []struct{ method, path, allow string }{
		{"GET", "/v1/login/begin", "POST"}, {"GET", "/v1/login/finish", "POST"}, {"POST", "/v1/session", "GET, HEAD"},
		{"GET", "/v1/logout", "POST"}, {"POST", "/v1/passkeys", "GET, HEAD"}, {"GET", "/v1/passkeys/begin", "POST"},
		{"GET", "/v1/passkeys/finish", "POST"}, {"GET", "/v1/passkeys/" + store.ID{1}.String(), "DELETE"},
		{"PUT", "/v1/passkeys/" + store.ID{1}.String(), "DELETE"}, {"DELETE", "/v1/passkeys/begin", "POST"},
	} {
		a := f.browse(t, browserRequest{method: c.method, path: c.path, origin: appOrigin})
		if a.status != 405 || a.header.Get("Allow") != c.allow {
			t.Errorf("%s %s: %d allow=%q", c.method, c.path, a.status, a.header.Get("Allow"))
		}
	}
	// No answer carries a CORS header, so no other site's page can read one.
	a := f.browse(t, browserRequest{method: "OPTIONS", path: "/v1/login/begin", origin: "https://evil.example"})
	if a.status != 405 || a.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("a preflight: %d %v", a.status, a.header)
	}
	if got := f.beginLogin(t, appOrigin); got.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("an answer allows another page to read it")
	}
}

func TestWithoutAVaultOrALogThePasskeyAddressesAnswer503(t *testing.T) {
	r := start(t, nil, nil) // no store, no log
	for _, c := range []struct{ method, path string }{{"POST", "/v1/login/begin"}, {"POST", "/v1/login/finish?ceremony=" + store.ID{1}.String()}} {
		req, _ := http.NewRequest(c.method, "https://localhost"+c.path, nil)
		req.Header.Set("Origin", appOrigin)
		resp, err := r.hybridClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 503 || !strings.Contains(string(b), msgPasskeysOff) {
			t.Errorf("%s: %d %q", c.path, resp.StatusCode, b)
		}
	}
	// A vault without a log is no better.
	f := startSigned(t, nil, nil)
	f.srv.audit = nil
	if a := f.beginLogin(t, appOrigin); a.status != 503 {
		t.Errorf("a server with no audit log: %d %q", a.status, a.body)
	}
}

func TestNothingOfALoginIsLoggedOrAnswered(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, phone)
	begin := decodeStep(t, f.beginLogin(t, appOrigin))
	got, _ := phone.Get(begin.Options)
	a := f.finishLogin(t, begin.Ceremony, got, appOrigin)
	cookie := (&http.Response{Header: a.header}).Cookies()[0].Value
	bad := newPhone(passkeytest.MLDSA65)
	*bad = *phone
	bad.OtherChallenge = true
	f.login(t, bad)
	creds := phone.Credentials()[0]
	secrets := map[string]string{
		"the token": cookie, "the credential id": base64.RawURLEncoding.EncodeToString(creds),
		"the credential id in hex": hexOf(creds),
	}
	var challenge struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(begin.Options, &challenge)
	secrets["the challenge"] = challenge.PublicKey.Challenge
	logs := f.logs.String()
	for name, v := range secrets {
		if v == "" {
			t.Fatalf("%s is empty: the test looks for nothing", name)
		}
		if strings.Contains(logs, v) {
			t.Errorf("the log of the server holds %s", name)
		}
		if strings.Contains(a.body, v) && name != "the credential id" {
			t.Errorf("the answer to the login holds %s", name)
		}
		for _, e := range f.entries(t) {
			if strings.Contains(string(mustJSON(t, e)), v) {
				t.Errorf("an audit entry holds %s", name)
			}
		}
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheListOfPasskeysShowsNoKeyAndNoCredentialID(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	cookie := f.loginCookie(t, phone)
	a := f.browse(t, browserRequest{method: "GET", path: "/v1/passkeys", cookie: cookie})
	have := f.passkeysInStore(t)[0]
	for name, secret := range map[string][]byte{"the credential id": have.CredentialID, "the public key": have.PublicKey} {
		for _, enc := range []string{base64.RawURLEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), hexOf(secret)} {
			if strings.Contains(a.body, enc) {
				t.Errorf("the list shows %s", name)
			}
		}
	}
	var m map[string][]map[string]any
	if err := json.Unmarshal([]byte(a.body), &m); err != nil || len(m["passkeys"]) != 1 {
		t.Fatalf("%q %v", a.body, err)
	}
	for k := range m["passkeys"][0] {
		switch k {
		case "id", "added", "last_used", "backup_eligible", "backup_state":
		default:
			t.Errorf("the list has a field %q", k)
		}
	}
}

func TestRacingAnswersToOneStepLogInOnce(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.EdDSA)
	f.addPasskey(t, phone)
	begin := decodeStep(t, f.beginLogin(t, appOrigin))
	got, _ := phone.Get(begin.Options)
	const racers = 8
	results := make(chan int, racers)
	for range racers {
		go func() {
			req, _ := http.NewRequest("POST", apiBase+"/v1/login/finish?ceremony="+begin.Ceremony, bytes.NewReader(got))
			req.Header.Set("Origin", appOrigin)
			resp, err := f.hybridClient().Do(req)
			if err != nil {
				results <- -1
				return
			}
			_ = resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	won := 0
	for range racers {
		if <-results == 200 {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%d logins were granted for one answer", won)
	}
	if got := f.srv.sessions.Len(f.now()); got != 1 {
		t.Fatalf("%d sessions", got)
	}
}

func TestARegistrationKeepsTheDevicesCounterAndALoginMustGoAboveIt(t *testing.T) {
	f := startSigned(t, nil, nil)
	phone := newPhone(passkeytest.MLDSA65)
	phone.StartCounter = 7
	f.addPasskey(t, phone)
	if got := f.passkeysInStore(t)[0].SignCount; got != 7 {
		t.Fatalf("the vault kept the counter %d, the device said 7", got)
	}
	if a := f.login(t, phone); a.status != 200 { // 8
		t.Fatalf("%d %q", a.status, a.body)
	}
	if got := f.passkeysInStore(t)[0].SignCount; got != 8 {
		t.Fatalf("after a login the counter is %d", got)
	}
}

// Two owners' devices each begin a registration while there is room for one,
// and both answer: the room is checked again when the second is stored.
func TestTwoRegistrationsThatBeganTogetherCannotTakeTheLastPlace(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Passkeys.MaxPasskeys = 1 }, nil)
	second := newSigner(t, f.st, 0x11, store.KeyOwner)
	beginAs := func(who signer) step {
		return decodeStep(t, f.send(t, f.sign(t, who, "POST", apiBase+"/v1/passkeys/begin", nil, 0)))
	}
	b1, b2 := beginAs(f.owner), beginAs(second)
	c1, err := newPhone(passkeytest.MLDSA65).Create(b1.Options)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := newPhone(passkeytest.EdDSA).Create(b2.Options)
	if err != nil {
		t.Fatal(err)
	}
	finish := func(who signer, b step, body []byte) answer {
		return f.send(t, f.sign(t, who, "POST", apiBase+"/v1/passkeys/finish?ceremony="+b.Ceremony, body, 0))
	}
	if a := finish(f.owner, b1, c1); a.status != 201 {
		t.Fatalf("the first: %d %q", a.status, a.body)
	}
	if a := finish(second, b2, c2); a.status != 409 || !strings.Contains(a.body, msgTooManyPasskeys) {
		t.Fatalf("the second: %d %q", a.status, a.body)
	}
	if got := f.passkeysInStore(t); len(got) != 1 {
		t.Fatalf("%d passkeys for a room of one", len(got))
	}
	// The log said the second was added before it was stored, so it also says it was not.
	es := f.loginEntries(t)
	last := es[len(es)-1]
	if audit.Action(last.Action) != audit.PasskeyAdded || last.Result != uint8(audit.Failed) || store.ID(last.Actor) != second.id {
		t.Fatalf("the last line: %+v", last)
	}
	if n := len(es); n != 3 || es[1].Result != uint8(audit.OK) || store.ID(es[1].Actor) != second.id {
		t.Fatalf("the lines of the passkeys: %+v", es)
	}
	f.requireAuditChainIsGood(t)
}

func TestAnAnswerWhoseCounterDidNotRiseInTheWriteIsRefusedAndLogged(t *testing.T) {
	// Two answers with one counter that arrive together both pass the check when
	// they are read, since neither is stored yet. The write checks again.
	f := startSigned(t, nil, nil)
	f.addPasskey(t, newPhone(passkeytest.EdDSA))
	pk := f.passkeysInStore(t)[0]
	ctx := context.Background()
	if err := f.st.RecordPasskeyUse(ctx, pk.ID, 5, false, f.now()); err != nil {
		t.Fatal(err)
	}
	before := len(f.entries(t))
	rec := httptest.NewRecorder()
	f.srv.grantLogin(ctx, rec, passkey.Login{Passkey: pk, SignCount: 5}, f.now())
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), msgLoginRefused) || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("a counter that did not rise: %d %q", rec.Code, rec.Body.String())
	}
	if f.srv.sessions.Len(f.now()) != 0 {
		t.Fatal("a login was granted")
	}
	es := f.entries(t)
	if len(es) != before+1 || es[len(es)-1].Result != uint8(audit.Denied) || audit.Action(es[len(es)-1].Action) != audit.OwnerLoggedIn {
		t.Fatalf("the log: %+v", es[before:])
	}
	rec = httptest.NewRecorder()
	f.srv.grantLogin(ctx, rec, passkey.Login{Passkey: pk, SignCount: 6}, f.now())
	if rec.Code != 200 || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("a counter that rose: %d %q", rec.Code, rec.Body.String())
	}
}

func TestTheListSaysWhichPasskeysWereNeverUsedAndHowTheyAreKept(t *testing.T) {
	f := startSigned(t, nil, nil)
	used, idle := newPhone(passkeytest.MLDSA65), newPhone(passkeytest.EdDSA)
	idle.BackupEligible, idle.BackupState = true, true
	usedID := f.addPasskey(t, used)
	idleID := f.addPasskey(t, idle)
	cookie := f.loginCookie(t, used)
	got := map[string]passkeyBody{}
	for _, p := range f.passkeys(t, cookie) {
		got[p.ID] = p
	}
	if p := got[usedID]; p.LastUsed != f.now().Unix() || p.BackupEligible || p.BackupState {
		t.Errorf("the passkey that was used: %+v", p)
	}
	if p := got[idleID]; p.LastUsed != 0 || !p.BackupEligible || !p.BackupState || p.Added != f.now().Unix() {
		t.Errorf("the passkey that was not: %+v", p)
	}
}

func TestWithoutAVaultFileThePasskeyAddressesAnswer503(t *testing.T) {
	f := startSigned(t, nil, nil)
	f.addPasskey(t, newPhone(passkeytest.EdDSA))
	cookie := f.loginCookie(t, newPhoneLike(t, f))
	f.srv.store = nil
	for name, a := range map[string]answer{
		"begin a login":  f.beginLogin(t, appOrigin),
		"finish a login": f.finishLogin(t, store.ID{1}.String(), []byte("{}"), appOrigin),
		"the list":       f.browse(t, browserRequest{method: "GET", path: "/v1/passkeys", cookie: cookie}),
	} {
		if a.status != 503 {
			t.Errorf("%s: %d %q", name, a.status, a.body)
		}
	}
}

// newPhoneLike registers a second phone and returns it, so that a test has a login
// that does not depend on the first.
func newPhoneLike(t *testing.T, f *signedFixture) *passkeytest.Authenticator {
	t.Helper()
	p := newPhone(passkeytest.MLDSA65)
	f.addPasskey(t, p)
	return p
}
