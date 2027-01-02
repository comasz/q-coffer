package agentclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/server/servertest"
)

// The vault's answers, written here as the documentation describes them and not by
// the code under test, so that a change in how they are read shows.

func theID() KeyID { return KeyID{0xab, 0xcd, 0xef, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8} }

func wireWaiting(id KeyID) map[string]any {
	return map[string]any{"id": id.String(), "status": "waiting", "expires": time.Now().Add(10 * time.Minute).Unix(), "code_digits": 6}
}

func wireApproved(t testing.TB, id KeyID) map[string]any {
	t.Helper()
	m := wireWaiting(id)
	m["status"] = "approved"
	m["approval"] = map[string]any{
		"approved_at": time.Now().Unix(),
		"label":       base64.RawURLEncoding.EncodeToString([]byte("a sealed label that is not sealed")),
		"signature":   base64.RawURLEncoding.EncodeToString([]byte("a signature that is not one")),
		"owner":       newOwnerKey(t).String(),
	}
	return m
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnAnswerInTheDocumentedFormIsRead(t *testing.T) {
	id := theID()
	a, err := parseAnswer(marshal(t, wireWaiting(id)), id)
	if err != nil || a.Status != Waiting || a.ID != id || a.CodeDigits != 6 || a.Approval != nil || a.Expires.IsZero() {
		t.Fatalf("a waiting answer reads as %+v, %v", a, err)
	}
	m := wireWaiting(id)
	m["status"], m["expires"], m["code_digits"] = "denied", 0, 12
	a, err = parseAnswer(marshal(t, m), id)
	if err != nil || a.Status != Denied || !a.Expires.IsZero() || a.CodeDigits != 12 || a.Approval != nil {
		t.Fatalf("a denied answer reads as %+v, %v", a, err)
	}
	m = wireApproved(t, id)
	ap := m["approval"].(map[string]any)
	a, err = parseAnswer(append(marshal(t, m), " \n\t\n"...), id)
	if err != nil || a.Status != Approved || a.Approval == nil {
		t.Fatalf("an approved answer reads as %+v, %v", a, err)
	}
	if a.Approval.ApprovedAt != ap["approved_at"].(int64) || a.Approval.Owner.String() != ap["owner"] ||
		string(a.Approval.Label) != "a sealed label that is not sealed" || string(a.Approval.Signature) != "a signature that is not one" {
		t.Fatalf("the approval is read as %+v", a.Approval)
	}
}

func TestAnAnswerThatIsNotInTheDocumentedFormIsNotRead(t *testing.T) {
	id := theID()
	approval := func(m map[string]any) map[string]any { return m["approval"].(map[string]any) }
	approved := func(f func(m map[string]any)) func(map[string]any) {
		return func(m map[string]any) {
			m["status"] = "approved"
			m["approval"] = wireApproved(t, id)["approval"]
			f(m)
		}
	}
	for _, c := range []struct {
		name string
		edit func(m map[string]any)
	}{
		{"an unknown field", func(m map[string]any) { m["extra"] = 1 }},
		{"no id", func(m map[string]any) { delete(m, "id") }},
		{"no status", func(m map[string]any) { delete(m, "status") }},
		{"no expires", func(m map[string]any) { delete(m, "expires") }},
		{"no code digits", func(m map[string]any) { delete(m, "code_digits") }},
		{"a null id", func(m map[string]any) { m["id"] = nil }},
		{"a null status", func(m map[string]any) { m["status"] = nil }},
		{"an id that is a number", func(m map[string]any) { m["id"] = 5 }},
		{"an id in capitals", func(m map[string]any) { m["id"] = strings.ToUpper(id.String()) }},
		{"an id that is short", func(m map[string]any) { m["id"] = id.String()[:30] }},
		{"an id that is not hex", func(m map[string]any) { m["id"] = strings.Repeat("zz", 16) }},
		{"an id of zeros", func(m map[string]any) { m["id"] = strings.Repeat("00", 16) }},
		{"a status in capitals", func(m map[string]any) { m["status"] = "Waiting" }},
		{"a status of another word", func(m map[string]any) { m["status"] = "done" }},
		{"an empty status", func(m map[string]any) { m["status"] = "" }},
		{"a status with a space", func(m map[string]any) { m["status"] = "waiting " }},
		{"five digits", func(m map[string]any) { m["code_digits"] = 5 }},
		{"thirteen digits", func(m map[string]any) { m["code_digits"] = 13 }},
		{"no digits", func(m map[string]any) { m["code_digits"] = 0 }},
		{"negative digits", func(m map[string]any) { m["code_digits"] = -6 }},
		{"digits in words", func(m map[string]any) { m["code_digits"] = "six" }},
		{"digits with a fraction", func(m map[string]any) { m["code_digits"] = 6.5 }},
		{"a negative time", func(m map[string]any) { m["expires"] = -1 }},
		{"a time past any clock", func(m map[string]any) { m["expires"] = int64(1)<<41 + 1 }},
		{"a time in words", func(m map[string]any) { m["expires"] = "tomorrow" }},
		{"a time with a fraction", func(m map[string]any) { m["expires"] = 1.5 }},
		{"an approval on a waiting request", func(m map[string]any) { m["approval"] = wireApproved(t, id)["approval"] }},
		{"an approval on a denied request", func(m map[string]any) { m["status"] = "denied"; m["approval"] = wireApproved(t, id)["approval"] }},
		{"an approved request with no approval", func(m map[string]any) { m["status"] = "approved" }},
		{"an approved request with a null approval", func(m map[string]any) { m["status"] = "approved"; m["approval"] = nil }},
		{"an approval that is not an object", approved(func(m map[string]any) { m["approval"] = "yes" })},
		{"an unknown field in the approval", approved(func(m map[string]any) { approval(m)["extra"] = 1 })},
		{"no time of approval", approved(func(m map[string]any) { delete(approval(m), "approved_at") })},
		{"no label", approved(func(m map[string]any) { delete(approval(m), "label") })},
		{"no signature", approved(func(m map[string]any) { delete(approval(m), "signature") })},
		{"no owner", approved(func(m map[string]any) { delete(approval(m), "owner") })},
		{"a time of approval of zero", approved(func(m map[string]any) { approval(m)["approved_at"] = 0 })},
		{"a negative time of approval", approved(func(m map[string]any) { approval(m)["approved_at"] = -5 })},
		{"a time of approval past any clock", approved(func(m map[string]any) { approval(m)["approved_at"] = int64(1)<<41 + 1 })},
		{"a label that is empty", approved(func(m map[string]any) { approval(m)["label"] = "" })},
		{"a label with padding", approved(func(m map[string]any) { approval(m)["label"] = "YWJj" + "ZA==" })},
		{"a label with a line break", approved(func(m map[string]any) { approval(m)["label"] = "YWJj\nZGVm" })},
		{"a label in the other alphabet", approved(func(m map[string]any) { approval(m)["label"] = "+/+/" })},
		{"a label with bits left over", approved(func(m map[string]any) { approval(m)["label"] = "YWJjZB" })},
		{"a signature that is empty", approved(func(m map[string]any) { approval(m)["signature"] = "" })},
		{"a signature that is not base64", approved(func(m map[string]any) { approval(m)["signature"] = "!!!!" })},
		{"an owner that is not a key", approved(func(m map[string]any) { approval(m)["owner"] = "not a key" })},
		{"an owner that is empty", approved(func(m map[string]any) { approval(m)["owner"] = "" })},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := wireWaiting(id)
			c.edit(m)
			if _, err := parseAnswer(marshal(t, m), id); !errors.Is(err, ErrBadAnswer) {
				t.Fatalf("an answer with %s was read: %v", c.name, err)
			}
		})
	}

	good := marshal(t, wireWaiting(id))
	for name, body := range map[string][]byte{
		"nothing":                   nil,
		"not JSON":                  []byte("waiting"),
		"an array":                  []byte("[]"),
		"null":                      []byte("null"),
		"a string":                  []byte(`"waiting"`),
		"an object that stops":      good[:len(good)-1],
		"two objects":               append(append([]byte{}, good...), good...),
		"an object and a word":      append(append([]byte{}, good...), " x"...),
		"an object and a number":    append(append([]byte{}, good...), " 5"...),
		"an object and a comma":     append(append([]byte{}, good...), ','),
		"an object and a NUL":       append(append([]byte{}, good...), 0),
		"an object after a NUL":     append([]byte{0}, good...),
		"an object in a list":       append(append([]byte{'['}, good...), ']'),
		"an object with a comment":  append(append([]byte{}, good...), "// a comment"...),
		"an object with an unknown": bytes.Replace(good, []byte(`"status"`), []byte(`"statuses"`), 1),
	} {
		if _, err := parseAnswer(body, id); !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s was read: %v", name, err)
		}
	}

	// An answer about another request is not about this one, whatever else is right.
	other := id
	other[0] ^= 1
	if _, err := parseAnswer(marshal(t, wireWaiting(other)), id); !errors.Is(err, ErrWrongRequest) {
		t.Fatalf("an answer about another request was read: %v", err)
	}
}

func TestTheEdgesOfAnAnswerAreTheEdgesOfTheDocumentation(t *testing.T) {
	id := theID()
	for _, c := range []struct {
		field string
		value any
		ok    bool
	}{
		{"code_digits", 6, true}, {"code_digits", 12, true}, {"code_digits", 5, false}, {"code_digits", 13, false},
		{"expires", 0, true}, {"expires", 1, true}, {"expires", int64(1) << 40, true}, {"expires", int64(1)<<40 + 1, false}, {"expires", -1, false},
	} {
		m := wireWaiting(id)
		m[c.field] = c.value
		_, err := parseAnswer(marshal(t, m), id)
		if (err == nil) != c.ok {
			t.Errorf("%s = %v: %v", c.field, c.value, err)
		}
	}
	for _, c := range []struct {
		at int64
		ok bool
	}{{1, true}, {int64(1) << 40, true}, {0, false}, {int64(1)<<40 + 1, false}} {
		m := wireApproved(t, id)
		m["approval"].(map[string]any)["approved_at"] = c.at
		_, err := parseAnswer(marshal(t, m), id)
		if (err == nil) != c.ok {
			t.Errorf("approved_at = %d: %v", c.at, err)
		}
	}
}

func TestTheAdviceOnWhenToTryAgainIsOnlyEverAWholeNumberOfSeconds(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"":                              0,
		"0":                             0,
		"1":                             time.Second,
		"7":                             7 * time.Second,
		"60":                            time.Minute,
		"86400":                         24 * time.Hour,
		"86401":                         24 * time.Hour,
		"999999999":                     24 * time.Hour,
		"9999999999":                    0, // longer than anything a number of seconds is written as
		"99999999999999999":             0,
		" 5":                            0,
		"5 ":                            0,
		"-1":                            0,
		"+5":                            0,
		"1e3":                           0,
		"1.5":                           0,
		"five":                          0,
		"Wed, 21 Oct 2037 07:28:00 GMT": 0,
		"٥":                             0, // a digit of another script
	} {
		if got := parseRetryAfter(in); got != want {
			t.Errorf("Retry-After %q is read as %v, not %v", in, got, want)
		}
	}
}

// A vault that answers as its script says, and remembers what it was asked.
type scripted struct {
	mu    sync.Mutex
	calls []seen
	reply func(w http.ResponseWriter, r *http.Request, n int)
}

type seen struct {
	method, path, contentType, accept, userAgent, acceptEncoding string
	body                                                         []byte
}

func (s *scripted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.calls = append(s.calls, seen{
		method: r.Method, path: r.URL.Path, contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"),
		userAgent: r.Header.Get("User-Agent"), acceptEncoding: r.Header.Get("Accept-Encoding"), body: body,
	})
	n := len(s.calls)
	s.mu.Unlock()
	s.reply(w, r, n)
}

func (s *scripted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *scripted) first() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[0]
}

func replyWith(status int, body []byte, headers ...string) func(http.ResponseWriter, *http.Request, int) {
	return func(w http.ResponseWriter, _ *http.Request, _ int) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

func vaultOpts() VaultOptions {
	return VaultOptions{Timeout: 5 * time.Second, MaxResponseBytes: 64 << 10}
}

// aVault starts a fake vault that answers as the script says and returns a client of it.
func aVault(t *testing.T, reply func(http.ResponseWriter, *http.Request, int), o VaultOptions) (*Vault, *scripted, *servertest.Fake) {
	t.Helper()
	s := &scripted{reply: reply}
	f := servertest.Start(t, s)
	v, err := NewVault(f.URL, f.CertPEM, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v, s, f
}

func aPairingRequest(t *testing.T) (crypto.PairingRequest, []byte) {
	t.Helper()
	signing, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signing.Destroy)
	identity, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Destroy)
	nonce, err := crypto.NewPairingNonce()
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.PairingRequest{Time: time.Now().Unix(), Nonce: nonce, Signing: signing.VerifyingKey(), Recipient: identity.Recipient(), Label: "a test agent"}
	sig, err := crypto.SignPairingRequest(signing, r)
	if err != nil {
		t.Fatal(err)
	}
	return r, sig
}

func idOf(t *testing.T, r crypto.PairingRequest) [crypto.PairingIDSize]byte {
	t.Helper()
	id, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestARequestIsSentAsTheVaultTakesItAndNothingElseIsAsked(t *testing.T) {
	r, sig := aPairingRequest(t)
	id := idOf(t, r)
	for _, status := range []int{http.StatusCreated, http.StatusOK} {
		v, s, _ := aVault(t, replyWith(status, marshal(t, wireWaiting(KeyID(id)))), vaultOpts())
		a, err := v.Submit(context.Background(), r, sig)
		if err != nil || a.Status != Waiting || a.ID != id {
			t.Fatalf("%d: %+v, %v", status, a, err)
		}
		got := s.first()
		want, err := server.EncodePairingRequest(r, sig)
		if err != nil {
			t.Fatal(err)
		}
		if got.method != "POST" || got.path != "/v1/pairings" || got.contentType != "application/json" || !bytes.Equal(got.body, want) {
			t.Fatalf("the vault was sent %+v", got)
		}
		if got.accept != "application/json" || got.userAgent != "qcoffer-agent" {
			t.Fatalf("the vault was told %q and %q of the client", got.accept, got.userAgent)
		}
		// No compressed answer is asked for: what comes is read as it comes.
		if got.acceptEncoding != "" {
			t.Fatalf("the client asked for an encoding: %q", got.acceptEncoding)
		}
	}
}

func TestAnAnswerToARequestThatIsAnotherStatusIsARefusalInOurWords(t *testing.T) {
	r, sig := aPairingRequest(t)
	for _, status := range []int{202, 204, 206, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 409, 413, 415, 429, 500, 502, 503, 504, 418} {
		v, _, _ := aVault(t, replyWith(status, []byte("VAULT-WORDS")), vaultOpts())
		_, err := v.Submit(context.Background(), r, sig)
		var se *StatusError
		if !errors.As(err, &se) || se.Status != status {
			t.Fatalf("a %d answer gave %v", status, err)
		}
		if se.Error() == "" || strings.Contains(se.Error(), "VAULT-WORDS") {
			t.Fatalf("the words for %d are %q", status, se.Error())
		}
	}
	// Each refusal that has its own words says what to do about it.
	for status, word := range map[int]string{
		400: "clock", 409: "same code", 429: "only so fast", 503: "cannot take", 302: "never followed", 415: "different version", 500: "failed to answer",
	} {
		if msg := (&StatusError{Status: status, RetryAfter: 3 * time.Second}).Error(); !strings.Contains(msg, word) {
			t.Errorf("the words for %d are %q, which lack %q", status, msg, word)
		}
	}
	if msg := (&StatusError{Status: 429, RetryAfter: 1500 * time.Millisecond}).Error(); !strings.Contains(msg, "in 2 seconds") {
		t.Errorf("a wait that is not whole is rounded up: %q", msg)
	}
}

func TestAPollAsksAboutTheRequestAndNothingElseAndReadsTheAnswer(t *testing.T) {
	id := KeyID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	v, s, _ := aVault(t, replyWith(200, marshal(t, wireWaiting(id))), vaultOpts())
	a, err := v.Poll(context.Background(), id)
	if err != nil || a.Status != Waiting {
		t.Fatalf("%+v, %v", a, err)
	}
	got := s.first()
	if got.method != "GET" || got.path != "/v1/pairings/0102030405060708090a0b0c0d0e0f10" || len(got.body) != 0 || got.contentType != "" {
		t.Fatalf("the vault was sent %+v", got)
	}

	// 404 is the vault saying it does not know the request, whatever it says with it.
	v, _, _ = aVault(t, replyWith(404, []byte("\x1b[31mno such thing\x1b[0m")), vaultOpts())
	if _, err := v.Poll(context.Background(), id); !errors.Is(err, ErrNotKnown) {
		t.Fatalf("404 gave %v", err)
	}
	// Any other status that is not 200 is a refusal, and a 201 is not an answer to a question.
	for _, status := range []int{201, 204, 301, 400, 429, 500, 503} {
		v, _, _ := aVault(t, replyWith(status, marshal(t, wireWaiting(id))), vaultOpts())
		var se *StatusError
		if _, err := v.Poll(context.Background(), id); !errors.As(err, &se) || se.Status != status {
			t.Fatalf("a %d answer to a poll gave %v", status, err)
		}
	}
}

func TestWhatTheVaultAsksAboutWhenToTryAgainIsKeptAndBounded(t *testing.T) {
	id := theID()
	for header, want := range map[string]time.Duration{"7": 7 * time.Second, "": 0, "soon": 0, "100000": 24 * time.Hour} {
		v, _, _ := aVault(t, replyWith(429, nil, "Retry-After", header), vaultOpts())
		var se *StatusError
		if _, err := v.Poll(context.Background(), id); !errors.As(err, &se) || se.RetryAfter != want {
			t.Fatalf("Retry-After %q gave %v (%+v)", header, err, se)
		}
	}
}

func TestNothingTheVaultWritesInAnErrorIsEverRepeated(t *testing.T) {
	r, sig := aPairingRequest(t)
	id := KeyID(idOf(t, r))
	attack := "\x1b[2J\x1b]0;owned\x07\x1b[31mINJECTED-TEXT"
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request, int){
		"a refusal with a body":     replyWith(400, []byte(attack)),
		"a refusal as JSON":         replyWith(409, marshal(t, map[string]string{"error": attack})),
		"a refusal with a header":   replyWith(503, nil, "Retry-After", attack, "X-Error", attack),
		"an id in the answer":       replyWith(200, marshal(t, map[string]any{"id": attack, "status": "waiting", "expires": 0, "code_digits": 6})),
		"a status in the answer":    replyWith(200, marshal(t, map[string]any{"id": id.String(), "status": attack, "expires": 0, "code_digits": 6})),
		"an unknown field":          replyWith(200, marshal(t, map[string]any{attack: 1})),
		"a redirect":                replyWith(302, nil, "Location", "https://example.com/"+attack),
		"an answer that is no JSON": replyWith(200, []byte(attack)),
	} {
		v, _, _ := aVault(t, reply, vaultOpts())
		for _, call := range []func() error{
			func() error { _, err := v.Submit(context.Background(), r, sig); return err },
			func() error { _, err := v.Poll(context.Background(), id); return err },
		} {
			err := call()
			if err == nil {
				t.Fatalf("%s: no error", name)
			}
			if msg := err.Error(); strings.ContainsAny(msg, "\x1b\x07") || strings.Contains(msg, "INJECTED") || strings.Contains(msg, "owned") || strings.Contains(msg, "example.com") {
				t.Fatalf("%s: the error repeats the vault: %q", name, msg)
			}
		}
	}
}

func TestARedirectIsNeverFollowed(t *testing.T) {
	r, sig := aPairingRequest(t)
	id := KeyID(idOf(t, r))
	elsewhere := &scripted{reply: replyWith(200, marshal(t, wireWaiting(id)))}
	other := servertest.Start(t, elsewhere)
	for _, status := range []int{301, 302, 303, 307, 308} {
		v, _, _ := aVault(t, replyWith(status, nil, "Location", other.URL+"/v1/pairings"), vaultOpts())
		var se *StatusError
		if _, err := v.Submit(context.Background(), r, sig); !errors.As(err, &se) || se.Status != status {
			t.Fatalf("a %d to Submit gave %v", status, err)
		}
		if _, err := v.Poll(context.Background(), id); !errors.As(err, &se) || se.Status != status {
			t.Fatalf("a %d to Poll gave %v", status, err)
		}
	}
	if n := elsewhere.count(); n != 0 {
		t.Fatalf("a redirect was followed %d times", n)
	}
}

func TestAnAnswerThatIsLongerThanTheLimitIsNotUsedAndNotReadWhole(t *testing.T) {
	id := theID()
	good := marshal(t, wireWaiting(id))
	o := VaultOptions{Timeout: 5 * time.Second, MaxResponseBytes: len(good) + 10}

	pad := func(n int) []byte { return append(append([]byte{}, good...), bytes.Repeat([]byte(" "), n)...) }
	// Exactly the limit is read, one byte more is not.
	v, _, _ := aVault(t, replyWith(200, pad(10)), o)
	if _, err := v.Poll(context.Background(), id); err != nil {
		t.Fatalf("an answer of exactly the limit: %v", err)
	}
	v, _, _ = aVault(t, replyWith(200, pad(11)), o)
	if _, err := v.Poll(context.Background(), id); !errors.Is(err, ErrAnswerTooLong) {
		t.Fatalf("an answer one byte over the limit: %v", err)
	}
	// The same for an answer that has no length to tell by: it is cut where it passes the limit.
	var sent atomicCount
	v, _, _ = aVault(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.WriteHeader(200)
		chunk := bytes.Repeat([]byte(" "), 1024)
		for range 100_000 {
			n, err := w.Write(chunk)
			sent.add(n)
			if err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			default:
			}
		}
	}, o)
	if _, err := v.Poll(context.Background(), id); !errors.Is(err, ErrAnswerTooLong) {
		t.Fatalf("an answer with no end: %v", err)
	}
	// An error answer is bounded the same way: its words are not ours to read, and
	// its length is not ours to wait for.
	v, _, _ = aVault(t, replyWith(500, bytes.Repeat([]byte("x"), o.MaxResponseBytes+1)), o)
	if _, err := v.Poll(context.Background(), id); !errors.Is(err, ErrAnswerTooLong) {
		t.Fatalf("a long refusal: %v", err)
	}
}

type atomicCount struct {
	mu sync.Mutex
	n  int
}

func (a *atomicCount) add(n int) { a.mu.Lock(); a.n += n; a.mu.Unlock() }

func TestAVaultThatDoesNotAnswerIsGivenUpOnInTheTimeTheSettingSays(t *testing.T) {
	id := theID()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	v, _, _ := aVault(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, VaultOptions{Timeout: 300 * time.Millisecond, MaxResponseBytes: 4096})
	start := time.Now()
	_, err := v.Poll(context.Background(), id)
	var ce *ConnectionError
	if !errors.As(err, &ce) || !strings.Contains(ce.Error(), "time") {
		t.Fatalf("a vault that hangs gave %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("it took %v to give up", took)
	}
}

func TestAVaultThatAnswersSlowlyIsGivenUpOnTooEvenWhenItKeepsWriting(t *testing.T) {
	id := theID()
	v, _, _ := aVault(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.WriteHeader(200)
		for {
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}, VaultOptions{Timeout: 400 * time.Millisecond, MaxResponseBytes: 1 << 20})
	start := time.Now()
	_, err := v.Poll(context.Background(), id)
	var ce *ConnectionError
	if !errors.As(err, &ce) {
		t.Fatalf("a vault that trickles gave %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("it took %v to give up", took)
	}
}

func TestACallThatIsCancelledEndsWithTheContextsErrorAndNotAConnectionError(t *testing.T) {
	id := theID()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	v, s, _ := aVault(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, vaultOpts())
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for s.count() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	if _, err := v.Poll(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled call gave %v", err)
	}
	// And one that is cancelled before it starts does not reach the vault.
	before := s.count()
	if _, err := v.Poll(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("a call on a cancelled context gave %v", err)
	}
	if s.count() != before {
		t.Fatal("a cancelled call reached the vault")
	}
}

func TestAVaultThatIsNotThereOrIsNotTheOneWeTrustIsSaidInFixedWords(t *testing.T) {
	id := theID()
	r, sig := aPairingRequest(t)
	good := replyWith(200, marshal(t, wireWaiting(id)))

	// Another certificate than the one the client trusts: refused, in words.
	_, _, f := aVault(t, good, vaultOpts())
	wrong := servertest.Start(t, &scripted{reply: good})
	v, err := NewVault(wrong.URL, f.CertPEM, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	var ce *ConnectionError
	if _, err := v.Poll(context.Background(), id); !errors.As(err, &ce) || !strings.Contains(ce.Error(), "certificate") {
		t.Fatalf("another certificate gave %v", err)
	}
	if _, err := v.Submit(context.Background(), r, sig); !errors.As(err, &ce) {
		t.Fatalf("another certificate gave %v", err)
	}
	if strings.Contains(ce.Error(), "127.0.0.1") {
		t.Fatalf("the words repeat the address: %q", ce.Error())
	}

	// A vault that is gone.
	gone := servertest.Start(t, &scripted{reply: good})
	v, err = NewVault(gone.URL, gone.CertPEM, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	if _, err := v.Poll(context.Background(), id); !errors.As(err, &ce) {
		t.Fatalf("a vault that is gone gave %v", err)
	}
}

func TestAClientTrustsOneAddressOneCertificateAndNoProxy(t *testing.T) {
	f := servertest.Start(t, &scripted{reply: replyWith(200, nil)})
	for _, bad := range []string{
		"", "http://127.0.0.1:8443", "127.0.0.1:8443", "ftp://127.0.0.1", "https://user:pass@127.0.0.1", "https://127.0.0.1/path",
		"https://127.0.0.1?x=1", "https://127.0.0.1#x", "https://", "https://127.0.0.1:0", "https://127.0.0.1:99999",
	} {
		if _, err := NewVault(bad, f.CertPEM, vaultOpts()); err == nil {
			t.Errorf("the address %q was taken", bad)
		}
	}
	if _, err := NewVault(f.URL, []byte("not a certificate"), vaultOpts()); err == nil {
		t.Error("a certificate that is not one was taken")
	}
	if _, err := NewVault(f.URL, nil, vaultOpts()); err == nil {
		t.Error("no certificate was taken")
	}
	for _, o := range []VaultOptions{{}, {Timeout: time.Second}, {MaxResponseBytes: 10}, {Timeout: -time.Second, MaxResponseBytes: 10}} {
		if _, err := NewVault(f.URL, f.CertPEM, o); err == nil {
			t.Errorf("the limits %+v were taken", o)
		}
	}

	v, err := NewVault("HTTPS://LOCALHOST:"+strings.TrimPrefix(f.URL, "https://127.0.0.1:"), f.CertPEM, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v.Address(), "https://localhost:") {
		t.Fatalf("the address is %q", v.Address())
	}
	if !bytes.Equal(v.Certificate(), f.CertPEM) {
		t.Fatal("the certificate is not the one that was given")
	}
	// What the caller is given is a copy, and so is what it gave: the certificate the
	// client trusts is not for anybody to change afterwards.
	v.Certificate()[0] ^= 1
	if !bytes.Equal(v.Certificate(), f.CertPEM) {
		t.Fatal("the certificate can be changed from outside")
	}
	given := bytes.Clone(f.CertPEM)
	w, err := NewVault(f.URL, given, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	given[0] ^= 1
	if !bytes.Equal(w.Certificate(), f.CertPEM) {
		t.Fatal("the certificate can be changed through what was given")
	}

	tr, ok := v.client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || !tr.DisableCompression {
		t.Fatalf("the transport is %+v", v.client.Transport)
	}
	if v.client.CheckRedirect == nil || v.client.Jar != nil {
		t.Fatal("the client follows redirects or keeps cookies")
	}
}

// FuzzParseAnswer: whatever a vault writes, the answer is read as the documented form
// or refused, and what is read is within the bounds that the rest of the client relies on.
func FuzzParseAnswer(f *testing.F) {
	id := theID()
	f.Add(marshal(f, wireWaiting(id)))
	f.Add(marshal(f, wireApproved(f, id)))
	denied := wireWaiting(id)
	denied["status"] = "denied"
	f.Add(marshal(f, denied))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`null`))
	f.Add(append(marshal(f, wireWaiting(id)), []byte(" {}")...))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := parseAnswer(data, id)
		if err != nil {
			if !errors.Is(err, ErrBadAnswer) && !errors.Is(err, ErrWrongRequest) {
				t.Fatalf("an error that is none of ours: %v", err)
			}
			return
		}
		if a.ID != id || a.CodeDigits < crypto.MinPairingCodeDigits || a.CodeDigits > crypto.MaxPairingCodeDigits {
			t.Fatalf("read %+v", a)
		}
		if a.Status != Waiting && a.Status != Approved && a.Status != Denied {
			t.Fatalf("a state of %d", a.Status)
		}
		if (a.Status == Approved) != (a.Approval != nil) {
			t.Fatalf("a state of %d and an approval %v", a.Status, a.Approval)
		}
		if a.Approval != nil {
			ap := a.Approval
			if ap.ApprovedAt < 1 || len(ap.Label) == 0 || len(ap.Signature) == 0 || ap.Owner.IsZero() {
				t.Fatalf("read an approval of %+v", ap)
			}
		}
		if a.Expires.Unix() < 0 {
			t.Fatalf("read a time of %v", a.Expires)
		}
	})
}
