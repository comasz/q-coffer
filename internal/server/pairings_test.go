package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/pairing"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

const pairingsPath = "/v1/pairings"

// testLabel is what the test agents call themselves.
const testLabel = "Test Agent on example.com"

// A pairAgent is an agent that is not known to the vault: its two keys.
type pairAgent struct {
	sk *crypto.SigningKey
	id *crypto.Identity
}

func newPairAgent(t *testing.T) pairAgent {
	t.Helper()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sk.Destroy(); id.Destroy() })
	return pairAgent{sk: sk, id: id}
}

// request is a request of the agent dated offset seconds from the server's clock,
// with its signature.
func (f *signedFixture) request(t *testing.T, a pairAgent, label string, offset int64) (crypto.PairingRequest, []byte) {
	t.Helper()
	n, err := crypto.NewPairingNonce()
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.PairingRequest{Time: f.now().Unix() + offset, Nonce: n, Signing: a.sk.VerifyingKey(), Recipient: a.id.Recipient(), Label: label}
	sig, err := crypto.SignPairingRequest(a.sk, r)
	if err != nil {
		t.Fatal(err)
	}
	return r, sig
}

// modelBody writes a request as the documentation says a body is written, with no
// help from the code under test.
func modelBody(r crypto.PairingRequest, sig []byte) string {
	return fmt.Sprintf(`{"time":%d,"nonce":%q,"signing":%q,"recipient":%q,"label":%q,"signature":%q}`,
		r.Time, b64.EncodeToString(r.Nonce[:]), r.Signing.String(), r.Recipient.String(), r.Label, b64.EncodeToString(sig))
}

// post sends a body to the address that takes requests, as an agent does: with no
// signature of the kind the other addresses want.
func (f *signedFixture) post(t *testing.T, body string, contentType ...string) answer {
	t.Helper()
	extra := map[string]string{}
	if len(contentType) == 0 {
		extra["Content-Type"] = "application/json"
	}
	for _, c := range contentType {
		extra["Content-Type"] = c
	}
	return f.browse(t, browserRequest{method: "POST", path: pairingsPath, body: []byte(body), extra: extra})
}

func (f *signedFixture) poll(t *testing.T, id string) answer {
	t.Helper()
	return f.browse(t, browserRequest{method: "GET", path: pairingsPath + "/" + id})
}

// submit signs a request of a new agent and sends it, and returns what the agent
// holds and the answer.
func (f *signedFixture) submit(t *testing.T, label string) (pairAgent, crypto.PairingRequest, []byte, answer) {
	t.Helper()
	a := newPairAgent(t)
	r, sig := f.request(t, a, label, 0)
	return a, r, sig, f.post(t, modelBody(r, sig))
}

func requestID(t *testing.T, r crypto.PairingRequest) string {
	t.Helper()
	id, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	return store.ID(id).String()
}

func decodeState(t *testing.T, a answer) pairingState {
	t.Helper()
	var st pairingState
	dec := json.NewDecoder(strings.NewReader(a.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		t.Fatalf("not a state: %d %q: %v", a.status, a.body, err)
	}
	return st
}

// pairingLines are the audit entries of pairing.
func (f *signedFixture) pairingLines(t *testing.T) []crypto.AuditEntry {
	t.Helper()
	var out []crypto.AuditEntry
	for _, e := range f.entries(t) {
		if a := audit.Action(e.Action); a == audit.AgentPairingStarted || a == audit.AgentPaired {
			out = append(out, e)
		}
	}
	return out
}

func mustReplace(t *testing.T, s, old, new string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("%q occurs %d times in the model body", old, n)
	}
	return strings.Replace(s, old, new, 1)
}

func TestAnAgentsRequestIsTakenAndWrittenDown(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.Expiry = settings.Duration(7 * time.Minute) }, nil)
	_, r, sig, a := f.submit(t, testLabel)
	id := requestID(t, r)
	if a.status != http.StatusCreated {
		t.Fatalf("a new request: %d %q", a.status, a.body)
	}
	st := decodeState(t, a)
	if st.ID != id || st.Status != "waiting" || st.Expires != f.now().Add(7*time.Minute).Unix() || st.CodeDigits != 6 || st.Approval != nil {
		t.Fatalf("the answer is %+v", st)
	}
	// The answer says where the request stands and nothing of the request: not its
	// keys, its label, its signature or its code (the agent works the code out).
	var fields map[string]any
	if err := json.Unmarshal([]byte(a.body), &fields); err != nil || len(fields) != 4 {
		t.Fatalf("the answer has %v, %v", fields, err)
	}
	for _, leak := range []string{testLabel, r.Signing.String()[:40], r.Recipient.String()[:40], b64.EncodeToString(sig)[:40], b64.EncodeToString(r.Nonce[:])} {
		if strings.Contains(a.body, leak) {
			t.Fatalf("the answer repeats %q", leak)
		}
	}

	// One line in the audit log, about the request, written before it was kept.
	lines := f.pairingLines(t)
	if len(lines) != 1 {
		t.Fatalf("%d lines", len(lines))
	}
	e := lines[0]
	if audit.Action(e.Action) != audit.AgentPairingStarted || e.Result != uint8(audit.OK) || e.ActorKind != crypto.ActorAgent ||
		store.ID(e.Actor).String() != id || e.Item != ([crypto.AuditIDSize]byte{}) || e.Request != ([crypto.AuditHashSize]byte{}) || e.Host != "" || e.Command != "" {
		t.Fatalf("the line is %+v", e)
	}
	f.requireAuditChainIsGood(t)
	if n := f.srv.pairings.Len(f.now()); n != 1 {
		t.Fatalf("%d requests are kept", n)
	}
	// It needed no key: the vault has no nonce for it and knows no such agent.
	if f.nonces(t) != 0 {
		t.Fatal("an open request wrote a nonce")
	}
}

func TestTheModelOfTheBodyIsWhatTheVaultWrites(t *testing.T) {
	f := startSigned(t, nil, nil)
	a := newPairAgent(t)
	r, sig := f.request(t, a, testLabel, 0)
	got, err := encodePairingRequest(r, sig)
	if err != nil || string(got) != modelBody(r, sig) {
		t.Fatalf("the vault writes %q, %v", got, err)
	}
	// A label that holds what HTML would have escaped is written as it is.
	r2, sig2 := f.request(t, a, `A & B <c> "d" é`, 0)
	got, err = encodePairingRequest(r2, sig2)
	if err != nil || !strings.Contains(string(got), `"label":"A & B <c> \"d\" é"`) {
		t.Fatalf("the label is written as %q, %v", got, err)
	}
	if req, s, ok := decodePairingRequest(got); !ok || req != r2 || !bytes.Equal(s, sig2) {
		t.Fatal("what was written is not read back")
	}
}

func TestTheSameRequestSentTwiceIsWrittenDownOnce(t *testing.T) {
	f := startSigned(t, nil, nil)
	a, r, sig, first := f.submit(t, testLabel)
	if first.status != 201 {
		t.Fatalf("%d %q", first.status, first.body)
	}
	second := f.post(t, modelBody(r, sig))
	if second.status != http.StatusOK || decodeState(t, second) != decodeState(t, first) {
		t.Fatalf("the same request again: %d %q, and the first said %q", second.status, second.body, first.body)
	}
	// Signed again, it is still the same request (signatures differ from one signing
	// to the next, and the signature is not part of the request's id).
	again, err := crypto.SignPairingRequest(a.sk, r)
	if err != nil || bytes.Equal(again, sig) {
		t.Fatalf("the signature did not change: %v", err)
	}
	third := f.post(t, modelBody(r, again))
	if third.status != http.StatusOK || decodeState(t, third) != decodeState(t, first) {
		t.Fatalf("the same request signed again: %d %q", third.status, third.body)
	}
	if n := len(f.pairingLines(t)); n != 1 || f.srv.pairings.Len(f.now()) != 1 {
		t.Fatalf("%d lines, %d requests", n, f.srv.pairings.Len(f.now()))
	}
}

func TestARequestThatIsNotGoodIsRefusedAndLeavesNothingBehind(t *testing.T) {
	// Every body of the table is a question, and the limit counts them all.
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxNewRequests = 1000 }, nil)
	a := newPairAgent(t)
	stranger := newPairAgent(t)
	r, sig := f.request(t, a, testLabel, 0)
	good := modelBody(r, sig)
	other, otherSig := f.request(t, a, testLabel, 0)

	tamper := func(change func(*crypto.PairingRequest)) string {
		c := r
		change(&c)
		return modelBody(c, sig)
	}
	strangerSig, err := crypto.SignPairingRequest(stranger.sk, crypto.PairingRequest{Time: r.Time, Nonce: r.Nonce, Signing: stranger.sk.VerifyingKey(), Recipient: r.Recipient, Label: r.Label})
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), sig...)
	flipped[1500] ^= 1
	classic := "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3ajdvz"

	cases := map[string]string{
		"a signature of another key":     modelBody(r, strangerSig),
		"a signature of another request": modelBody(r, otherSig),
		"a bit of the signature":         modelBody(r, flipped),
		"a changed label":                tamper(func(c *crypto.PairingRequest) { c.Label = "Another Agent" }),
		"a changed time":                 tamper(func(c *crypto.PairingRequest) { c.Time++ }),
		"a changed nonce":                tamper(func(c *crypto.PairingRequest) { c.Nonce = other.Nonce }),
		"a changed recipient":            tamper(func(c *crypto.PairingRequest) { c.Recipient = stranger.id.Recipient() }),
		"a key of another agent":         tamper(func(c *crypto.PairingRequest) { c.Signing = stranger.sk.VerifyingKey() }),
		"a label with a control":         modelBody(func() crypto.PairingRequest { c := r; c.Label = "a\x07b"; return c }(), sig),
		"no body":                        "",
		"a body of nothing":              "{}",
		"null":                           "null",
		"a list":                         "[" + good + "]",
		"plain text":                     "test-value-not-a-real-secret",
		"two objects":                    good + good,
		"trailing data":                  good + " x",
		"a line break at the end":        good + "\n",
		"a space":                        strings.Replace(good, `"time":`, `"time": `, 1),
		"an unknown field":               mustReplace(t, good, `,"signature"`, `,"extra":1,"signature"`),
		"a repeated field":               mustReplace(t, good, `{"time"`, `{"time":1,"time"`),
		"another order":                  `{"nonce":` + strings.TrimPrefix(good, `{"time":`+fmt.Sprint(r.Time)+`,"nonce":`),
		"a missing field":                mustReplace(t, good, fmt.Sprintf(`"time":%d,`, r.Time), ""),
		"a time as text":                 mustReplace(t, good, fmt.Sprintf(`"time":%d`, r.Time), fmt.Sprintf(`"time":"%d"`, r.Time)),
		"a time with a fraction":         mustReplace(t, good, fmt.Sprintf(`"time":%d`, r.Time), fmt.Sprintf(`"time":%d.0`, r.Time)),
		"a time in exponent form":        mustReplace(t, good, fmt.Sprintf(`"time":%d`, r.Time), fmt.Sprintf(`"time":%de0`, r.Time)),
		"a time with a plus":             mustReplace(t, good, fmt.Sprintf(`"time":%d`, r.Time), fmt.Sprintf(`"time":+%d`, r.Time)),
		"a null label":                   mustReplace(t, good, `"label":"`+testLabel+`"`, `"label":null`),
		"an escaped letter":              mustReplace(t, good, `"label":"Test`, `"label":"\u0054est`),
		"a padded nonce":                 mustReplace(t, good, `"nonce":"`+b64.EncodeToString(r.Nonce[:])+`"`, `"nonce":"`+b64.EncodeToString(r.Nonce[:])+`=="`),
		"a nonce in the other alphabet":  mustReplace(t, good, `"nonce":"`+b64.EncodeToString(r.Nonce[:])+`"`, `"nonce":"`+strings.NewReplacer("-", "+", "_", "/").Replace(b64.EncodeToString(r.Nonce[:]))+`A"`),
		"a short nonce":                  mustReplace(t, good, `"nonce":"`+b64.EncodeToString(r.Nonce[:])+`"`, `"nonce":"`+b64.EncodeToString(r.Nonce[:8])+`"`),
		"a signature with padding":       mustReplace(t, good, b64.EncodeToString(sig)+`"`, b64.EncodeToString(sig)+`="`),
		"an empty signature":             mustReplace(t, good, b64.EncodeToString(sig)+`"`, `"`),
		"a classic recipient":            mustReplace(t, good, r.Recipient.String(), classic),
		"a recipient in capitals":        mustReplace(t, good, r.Recipient.String(), strings.ToUpper(r.Recipient.String())),
		"a cut recipient":                mustReplace(t, good, r.Recipient.String(), r.Recipient.String()[:100]),
		"a cut key":                      mustReplace(t, good, r.Signing.String(), r.Signing.String()[:100]),
		"a key in capitals":              mustReplace(t, good, r.Signing.String(), strings.ToUpper(r.Signing.String())),
		"a body that is far too long":    strings.Repeat("a", maxPairingBody+1),
	}
	before := len(f.entries(t))
	for name, body := range cases {
		a := f.post(t, body)
		if a.status != http.StatusBadRequest || !strings.Contains(a.body, msgBadPairing) {
			t.Errorf("%s: %d %q", name, a.status, a.body)
		}
		for _, leak := range []string{testLabel, "Another Agent", r.Signing.String()[:40], r.Recipient.String()[:40], "test-value-not-a-real-secret"} {
			if strings.Contains(a.body, leak) {
				t.Errorf("%s: the answer repeats %q", name, leak)
			}
		}
	}
	if n := f.srv.pairings.Len(f.now()); n != 0 {
		t.Fatalf("%d requests are kept after refusing all of those", n)
	}
	if n := len(f.entries(t)); n != before {
		t.Fatalf("%d lines were written for requests that were refused", n-before)
	}
	// The control: the one good body is taken, so none of them failed by a mistake
	// of the test's own.
	if a := f.post(t, good); a.status != 201 {
		t.Fatalf("the good body: %d %q", a.status, a.body)
	}
}

func TestARequestDatedTooFarFromTheClockIsTold(t *testing.T) {
	f := startSigned(t, nil, nil)
	for name, offset := range map[string]int64{"ahead": 3600, "behind": -3600} {
		a := newPairAgent(t)
		r, sig := f.request(t, a, testLabel, offset)
		got := f.post(t, modelBody(r, sig))
		if got.status != http.StatusBadRequest || !strings.Contains(got.body, msgStaleClock) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	// The clock is told only for a request whose signature is good: a request that
	// is forged does not learn what the vault's clock says.
	a := newPairAgent(t)
	r, _ := f.request(t, a, testLabel, 3600)
	other := newPairAgent(t)
	_, bad := f.request(t, other, testLabel, 3600)
	if got := f.post(t, modelBody(r, bad)); got.status != 400 || !strings.Contains(got.body, msgBadPairing) {
		t.Errorf("a forged request dated wrong: %d %q", got.status, got.body)
	}
	if len(f.pairingLines(t)) != 0 || f.srv.pairings.Len(f.now()) != 0 {
		t.Fatal("a request that is not dated right left something behind")
	}
}

func TestARequestThatIsTooOldToBeKeptIsTold(t *testing.T) {
	// The clock may be set to allow more than a request is kept for.
	f := startSigned(t, func(s *settings.Settings) {
		s.Requests.MaxClockSkew = settings.Duration(30 * time.Minute)
		s.Requests.NonceTTL = settings.Duration(time.Hour)
	}, nil)
	a := newPairAgent(t)
	r, sig := f.request(t, a, testLabel, -15*60)
	if got := f.post(t, modelBody(r, sig)); got.status != 400 || !strings.Contains(got.body, msgPairingOld) {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if len(f.pairingLines(t)) != 0 {
		t.Fatal("a line was written")
	}
}

func TestTheOpenAddressTakesJSONAndNothingElse(t *testing.T) {
	f := startSigned(t, nil, nil)
	a := newPairAgent(t)
	r, sig := f.request(t, a, testLabel, 0)
	body := modelBody(r, sig)
	for name, ct := range map[string]string{
		"text":               "text/plain",
		"a form":             "application/x-www-form-urlencoded",
		"multipart":          "multipart/form-data; boundary=x",
		"nothing":            "",
		"json-like":          "application/jsonx",
		"json+other":         "application/vnd.api+json",
		"a broken parameter": "application/json; charset",
	} {
		extra := map[string]string{}
		if ct != "" {
			extra["Content-Type"] = ct
		}
		got := f.browse(t, browserRequest{method: "POST", path: pairingsPath, body: []byte(body), extra: extra})
		if got.status != http.StatusUnsupportedMediaType || !strings.Contains(got.body, msgNeedsJSON) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	// Two types are not one.
	req, _ := http.NewRequest("POST", apiBase+pairingsPath, strings.NewReader(body))
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "text/plain")
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("two content types: %d", resp.StatusCode)
	}
	if f.srv.pairings.Len(f.now()) != 0 || len(f.pairingLines(t)) != 0 {
		t.Fatal("a request of the wrong type was kept")
	}
	// The parameters of a type do not matter.
	if got := f.post(t, body, "application/json; charset=utf-8"); got.status != 201 {
		t.Fatalf("with a charset: %d %q", got.status, got.body)
	}
}

func TestTheLargestGoodRequestFitsWithRoomToSpare(t *testing.T) {
	f := startSigned(t, nil, nil)
	a := newPairAgent(t)
	label := strings.Repeat("x", crypto.MaxPairingLabel)
	r, sig := f.request(t, a, label, 0)
	body := modelBody(r, sig)
	if len(body) >= maxPairingBody-4096 {
		t.Fatalf("the largest request is %d bytes, and the limit is %d", len(body), maxPairingBody)
	}
	if got := f.post(t, body); got.status != 201 {
		t.Fatalf("%d %q", got.status, got.body)
	}
}

func TestAnAgentThatAsksTooOftenIsToldWhenToTryAgain(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxNewRequests = 3 }, nil)
	// Three bodies that are no good use up the window: what is counted is that
	// somebody asked, before anything of it is looked at.
	for i := range 3 {
		if got := f.post(t, "test-value-not-a-real-secret"); got.status != 400 {
			t.Fatalf("try %d: %d %q", i, got.status, got.body)
		}
	}
	a := newPairAgent(t)
	r, sig := f.request(t, a, testLabel, 0)
	got := f.post(t, modelBody(r, sig))
	if got.status != http.StatusTooManyRequests || !strings.Contains(got.body, msgNewTooFast) || got.header.Get("Retry-After") != "60" {
		t.Fatalf("the fourth: %d %q, retry after %q", got.status, got.body, got.header.Get("Retry-After"))
	}
	if f.srv.pairings.Len(f.now()) != 0 || len(f.pairingLines(t)) != 0 {
		t.Fatal("a request past the limit was looked at")
	}
	// The limit is over when its time is, and is told as it runs out.
	f.clock.Add(45)
	if got := f.post(t, modelBody(r, sig)); got.status != 429 || got.header.Get("Retry-After") != "15" {
		t.Fatalf("after 45 seconds: %d, retry after %q", got.status, got.header.Get("Retry-After"))
	}
	f.clock.Add(15)
	r2, sig2 := f.request(t, a, testLabel, 0)
	if got := f.post(t, modelBody(r2, sig2)); got.status != 201 {
		t.Fatalf("after the window: %d %q", got.status, got.body)
	}
}

func TestAskingHowARequestStandsDoesNotUseUpTheNewOnes(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxNewRequests = 1; s.Pairing.MaxPolls = 2 }, nil)
	_, r, _, first := f.submit(t, testLabel)
	if first.status != 201 {
		t.Fatalf("%d %q", first.status, first.body)
	}
	id := requestID(t, r)
	// The new-request limit is used up, and asking still works, up to its own.
	for i := range 2 {
		if got := f.poll(t, id); got.status != 200 {
			t.Fatalf("ask %d: %d %q", i, got.status, got.body)
		}
	}
	got := f.poll(t, id)
	if got.status != http.StatusTooManyRequests || !strings.Contains(got.body, msgPollTooFast) || got.header.Get("Retry-After") != "60" {
		t.Fatalf("the third question: %d %q, retry after %q", got.status, got.body, got.header.Get("Retry-After"))
	}
	// And those that are used up by asking do not close the door on a new request.
	f.clock.Add(61)
	if got := f.poll(t, id); got.status != 200 {
		t.Fatalf("after the window: %d %q", got.status, got.body)
	}
}

func TestAFullBookRefusesTheNewAndKeepsTheOld(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxPending = 2 }, nil)
	var ids []string
	var bodies []string
	for range 2 {
		_, r, sig, a := f.submit(t, testLabel)
		if a.status != 201 {
			t.Fatalf("%d %q", a.status, a.body)
		}
		ids = append(ids, requestID(t, r))
		bodies = append(bodies, modelBody(r, sig))
	}
	lines := len(f.pairingLines(t))
	_, _, _, third := f.submit(t, testLabel)
	if third.status != http.StatusServiceUnavailable || !strings.Contains(third.body, msgPairingFull) || third.header.Get("Retry-After") == "" {
		t.Fatalf("the third: %d %q", third.status, third.body)
	}
	if len(f.pairingLines(t)) != lines {
		t.Fatal("a line was written for a request that was refused")
	}
	// Nothing that waits was pushed out, and one of them sent again is still its
	// own, though the room is full.
	for i, id := range ids {
		if got := f.poll(t, id); got.status != 200 || decodeState(t, got).Status != "waiting" {
			t.Fatalf("request %d: %d %q", i, got.status, got.body)
		}
		if again := f.post(t, bodies[i]); again.status != 200 {
			t.Fatalf("request %d sent again: %d %q", i, again.status, again.body)
		}
	}
}

func TestARequestIsNotKeptWhenTheLineCannotBeWritten(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, r1, _, a := f.submit(t, testLabel)
	if a.status != 201 {
		t.Fatalf("%d %q", a.status, a.body)
	}
	// Somebody who holds the file changes an entry: the log no longer checks out, and
	// the vault does not add to it.
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test
	if _, err := db.Exec(`UPDATE audit_entries SET result = result + 1 WHERE seq = (SELECT MAX(seq) FROM audit_entries)`); err != nil {
		t.Fatal(err)
	}
	_, r2, _, b := f.submit(t, testLabel)
	if b.status != http.StatusServiceUnavailable || !strings.Contains(b.body, msgNoAuditLog) {
		t.Fatalf("a request with a log that cannot be written: %d %q", b.status, b.body)
	}
	if got := f.poll(t, requestID(t, r2)); got.status != http.StatusNotFound {
		t.Fatalf("it was kept: %d %q", got.status, got.body)
	}
	if got := f.poll(t, requestID(t, r1)); got.status != http.StatusOK {
		t.Fatalf("the first one was lost: %d %q", got.status, got.body)
	}
	if n := f.srv.pairings.Len(f.now()); n != 1 {
		t.Fatalf("%d requests are kept", n)
	}
}

func TestWithoutAVaultOrALogPairingAnswers503(t *testing.T) {
	for name, cut := range map[string]func(*Server){
		"no audit log": func(s *Server) { s.audit = nil },
		"no vault":     func(s *Server) { s.store = nil },
	} {
		f := startSigned(t, nil, func(s *Server, _ *signedFixture) { cut(s) })
		_, _, _, a := f.submit(t, testLabel)
		p := f.poll(t, strings.Repeat("ab", 16))
		for what, got := range map[string]answer{"taking a request": a, "asking": p} {
			if got.status != http.StatusServiceUnavailable || !strings.Contains(got.body, msgPairingOff) {
				t.Errorf("%s, %s: %d %q", name, what, got.status, got.body)
			}
		}
	}
}

func TestPairingAddressesTakeOnlyTheirOwnMethods(t *testing.T) {
	f := startSigned(t, nil, nil)
	id := strings.Repeat("ab", 16)
	for _, c := range []struct {
		method, path, allow string
	}{
		{"GET", pairingsPath + "x", ""},
		{"PUT", pairingsPath, "GET, HEAD, POST"},
		{"DELETE", pairingsPath, "GET, HEAD, POST"},
		{"PATCH", pairingsPath, "GET, HEAD, POST"},
		{"GET", pairingsPath + "/" + id + "/approve", "POST"},
		{"PUT", pairingsPath + "/" + id + "/deny", "POST"},
		{"POST", pairingsPath + "/" + id, "GET, HEAD"},
		{"DELETE", pairingsPath + "/" + id, "GET, HEAD"},
	} {
		got := f.browse(t, browserRequest{method: c.method, path: c.path})
		if c.allow == "" {
			if got.status != 404 {
				t.Errorf("%s %s: %d", c.method, c.path, got.status)
			}
			continue
		}
		if got.status != http.StatusMethodNotAllowed || got.header.Get("Allow") != c.allow {
			t.Errorf("%s %s: %d, allow %q", c.method, c.path, got.status, got.header.Get("Allow"))
		}
	}
}

// approveInTheVault has the owner approve a request in the vault's file, as the
// owner's device will through the routes, and marks it approved in the book. It
// returns the owner's record as the vault keeps it.
func (f *signedFixture) approveInTheVault(t *testing.T, r crypto.PairingRequest, markInBook bool) store.TrustedAgent {
	t.Helper()
	raw, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	id := store.ID(raw)
	sealed, err := crypto.Seal([]byte("Test Agent (the owner's name for it)"), []crypto.Recipient{newTestRecipient(t), newTestRecipient(t)}, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	at := f.now()
	sig, err := crypto.SignAgentRecord(f.owner.key, crypto.AgentRecord{KeyID: raw, ApprovedAt: at.Unix(), Signing: r.Signing, Recipient: r.Recipient, Label: sealed})
	if err != nil {
		t.Fatal(err)
	}
	lim := crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4}
	if err := f.st.AddAgent(context.Background(), f.owner.key.VerifyingKey(), store.NewAgent{ID: id, Signing: r.Signing, Recipient: r.Recipient, ApprovedAt: at, Label: sealed, Signature: sig}, lim); err != nil {
		t.Fatal(err)
	}
	if markInBook {
		_, lease, err := f.srv.pairings.Claim(pairing.ID(raw), f.now())
		if err != nil {
			t.Fatal(err)
		}
		if err := f.srv.pairings.Approve(lease, f.now()); err != nil {
			t.Fatal(err)
		}
	}
	a, err := f.st.TrustedAgent(context.Background(), f.owner.key.VerifyingKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAWaitingAnAnsweredAndAnApprovedRequestAreEachToldTheirWay(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, waiting, _, _ := f.submit(t, testLabel)
	_, claimed, _, _ := f.submit(t, testLabel)
	_, denied, _, _ := f.submit(t, testLabel)
	ag, approved, _, _ := f.submit(t, testLabel)

	claimedID, _ := claimed.ID()
	if _, _, err := f.srv.pairings.Claim(pairing.ID(claimedID), f.now()); err != nil {
		t.Fatal(err)
	}
	deniedID, _ := denied.ID()
	if err := f.srv.pairings.Deny(pairing.ID(deniedID), f.now()); err != nil {
		t.Fatal(err)
	}
	record := f.approveInTheVault(t, approved, true)

	for name, c := range map[string]struct {
		r      crypto.PairingRequest
		status string
	}{"waiting": {waiting, "waiting"}, "claimed": {claimed, "waiting"}, "denied": {denied, "denied"}, "approved": {approved, "approved"}} {
		got := f.poll(t, requestID(t, c.r))
		st := decodeState(t, got)
		if got.status != 200 || st.Status != c.status || st.ID != requestID(t, c.r) || st.CodeDigits != 6 || st.Expires == 0 {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
		if (st.Approval != nil) != (c.status == "approved") {
			t.Errorf("%s: approval %+v", name, st.Approval)
		}
	}

	// What an approved agent is told is enough to check the approval, and nothing
	// but the owner's own key can make it check.
	st := decodeState(t, f.poll(t, requestID(t, approved)))
	owner, err := crypto.ParseVerifyingKeyText(st.Approval.Owner)
	if err != nil || owner != f.owner.key.VerifyingKey() {
		t.Fatalf("the owner's key is %q, %v", st.Approval.Owner, err)
	}
	label, ok := decodeB64(st.Approval.Label)
	sig, ok2 := decodeB64(st.Approval.Signature)
	if !ok || !ok2 || !bytes.Equal(label, record.Label) || !bytes.Equal(sig, record.Signature) || st.Approval.ApprovedAt != record.ApprovedAt.Unix() {
		t.Fatalf("the approval is %+v", st.Approval)
	}
	raw, _ := approved.ID()
	rec := crypto.AgentRecord{KeyID: raw, ApprovedAt: st.Approval.ApprovedAt, Signing: approved.Signing, Recipient: approved.Recipient, Label: label}
	if err := crypto.VerifyAgentRecord(owner, rec, sig); err != nil {
		t.Fatalf("the agent cannot check what it was told: %v", err)
	}
	// And the agent's key is now one that the vault takes: its id is the id of the
	// request, which the agent knew before it was approved.
	who := f.send(t, f.sign(t, signer{id: store.ID(raw), kind: store.KeyAgent, key: ag.sk}, "GET", whoami, nil, 0))
	var wb whoamiBody
	if who.status != 200 || json.Unmarshal([]byte(who.body), &wb) != nil || wb.Kind != "agent" || wb.Key != requestID(t, approved) {
		t.Fatalf("the agent signs in as %d %q", who.status, who.body)
	}
}

func TestAnApprovedAgentIsStillToldItIsApprovedWhenTheBookHasForgottenIt(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, r, _, _ := f.submit(t, testLabel)
	record := f.approveInTheVault(t, r, true)
	f.clock.Add(int64(time.Hour / time.Second)) // long after the book let the answer go
	got := f.poll(t, requestID(t, r))
	st := decodeState(t, got)
	if got.status != 200 || st.Status != "approved" || st.Expires != 0 || st.Approval == nil || st.Approval.ApprovedAt != record.ApprovedAt.Unix() {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if n := f.srv.pairings.Len(f.now()); n != 0 {
		t.Fatalf("the book still keeps %d", n)
	}
	// A request that nobody approved and the book has forgotten is gone.
	_, gone, _, _ := f.submit(t, testLabel)
	f.clock.Add(int64(time.Hour / time.Second))
	if got := f.poll(t, requestID(t, gone)); got.status != 404 || !strings.Contains(got.body, msgNoSuchPairing) {
		t.Fatalf("a forgotten request: %d %q", got.status, got.body)
	}
}

func TestOnlyAnAgentTheOwnerApprovedIsEverToldItIsApproved(t *testing.T) {
	f := startSigned(t, nil, nil)
	const wantNotFound = msgNoSuchPairing
	// The keys of the vault that are not approved agents: the owner's, a device's,
	// and an agent key that somebody put in the file with no record of the owner's.
	for name, id := range map[string]store.ID{"the owner": f.owner.id, "a device": f.device.id, "an unsigned agent": f.agent.id, "the recovery entry": f.recovery} {
		got := f.poll(t, id.String())
		if got.status != http.StatusNotFound || !strings.Contains(got.body, wantNotFound) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	// An agent whose record was signed by somebody who is not the owner.
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test
	stranger := newPairAgent(t)
	r, _ := f.request(t, stranger, testLabel, 0)
	raw, _ := r.ID()
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{newTestRecipient(t)}, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	forged, err := crypto.SignAgentRecord(stranger.sk, crypto.AgentRecord{KeyID: raw, ApprovedAt: f.now().Unix(), Signing: r.Signing, Recipient: r.Recipient, Label: sealed})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO public_keys (id, kind, verifying_key, recipient, created_at) VALUES (?, ?, ?, ?, ?)`,
		raw[:], int(store.KeyAgent), r.Signing.Bytes(), []byte(r.Recipient.String()), f.now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO agent_records (key_id, approved_at, label, signature) VALUES (?, ?, ?, ?)`, raw[:], f.now().Unix(), sealed, forged); err != nil {
		t.Fatal(err)
	}
	if got := f.poll(t, store.ID(raw).String()); got.status != http.StatusNotFound || !strings.Contains(got.body, wantNotFound) {
		t.Fatalf("an agent that the owner did not sign: %d %q", got.status, got.body)
	}
}

func TestIdsThatAreNotIdsAreTheSameNotFound(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, r, _, _ := f.submit(t, testLabel)
	good := requestID(t, r)
	first := f.poll(t, strings.Repeat("ab", 16))
	if first.status != 404 {
		t.Fatalf("%d %q", first.status, first.body)
	}
	for name, id := range map[string]string{
		"not kept":     strings.Repeat("cd", 16),
		"zero":         strings.Repeat("00", 16),
		"capitals":     strings.ToUpper(good),
		"too short":    good[:30],
		"too long":     good + "00",
		"not hex":      strings.Repeat("zz", 16),
		"with a dot":   good[:31] + ".",
		"an encoded /": "..%2f" + good[:27],
	} {
		got := f.poll(t, id)
		if got.status != 404 || got.body != first.body {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
}

func TestNothingOfARequestIsLogged(t *testing.T) {
	f := startSigned(t, nil, nil)
	a := newPairAgent(t)
	label := "test-agent-label-not-for-the-log"
	r, sig := f.request(t, a, label, 0)
	if got := f.post(t, modelBody(r, sig)); got.status != 201 {
		t.Fatalf("%d %q", got.status, got.body)
	}
	f.post(t, modelBody(r, append([]byte(nil), sig[:len(sig)-1]...))) // one that is refused
	f.poll(t, requestID(t, r))
	logs := f.logs.String()
	b64sig := b64.EncodeToString(sig)
	for name, text := range map[string]string{
		"the label": label, "the key": r.Signing.String()[:60], "the recipient": r.Recipient.String()[:60],
		"the signature": b64sig[:60], "the nonce": b64.EncodeToString(r.Nonce[:]),
	} {
		if strings.Contains(logs, text) {
			t.Errorf("the log holds %s", name)
		}
	}
	// And nor does a line of the audit log: an entry has room for ids, a time and
	// the numbers of what happened, and for a host and a program, which are empty.
	for _, e := range f.pairingLines(t) {
		if e.Host != "" || e.Command != "" {
			t.Errorf("the entry holds a host or a program: %+v", e)
		}
	}
}

func TestOnlyTheRefusalsThatAreKnownAreToldApart(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		msg    string
	}{
		{crypto.ErrPairingStale, 400, msgStaleClock},
		{pairing.ErrExpired, 400, msgPairingOld},
		{pairing.ErrCodeTaken, 409, msgPairingCode},
		{pairing.ErrFull, 503, msgPairingFull},
		{crypto.ErrBadSignature, 400, msgBadPairing},
		{crypto.ErrBadPairingRequest, 400, msgBadPairing},
		{crypto.ErrNoKey, 400, msgBadPairing},
		{fmt.Errorf("wrapped: %w", pairing.ErrFull), 503, msgPairingFull},
	} {
		if status, msg, why := refusal(c.err); status != c.status || msg != c.msg || why == "" {
			t.Errorf("%v: %d %q %q", c.err, status, msg, why)
		}
	}
}

func TestTheCodeAnAgentWorksOutIsTheOneTheOwnerWillSee(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.CodeDigits = 9 }, nil)
	_, r, _, a := f.submit(t, testLabel)
	st := decodeState(t, a)
	if st.CodeDigits != 9 {
		t.Fatalf("the vault says %d digits", st.CodeDigits)
	}
	raw, _ := r.ID()
	e, err := f.srv.pairings.Get(pairing.ID(raw), f.now())
	if err != nil {
		t.Fatal(err)
	}
	mine, err := crypto.PairingCode(r, st.CodeDigits)
	if err != nil || mine != e.Code || len(mine) != 9 {
		t.Fatalf("the agent works out %q, the book holds %q, %v", mine, e.Code, err)
	}
}

// Requests made at once are each taken or refused as their own, and the count of
// the lines and of the requests kept agree.
func TestRequestsThatArriveTogetherAreEachCountedOnce(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxPending = 5; s.Pairing.MaxNewRequests = 1000 }, nil)
	const n = 20
	type sent struct {
		r    crypto.PairingRequest
		body string
	}
	var all []sent
	for range n {
		a := newPairAgent(t)
		r, sig := f.request(t, a, testLabel, 0)
		all = append(all, sent{r, modelBody(r, sig)})
	}
	var created, refused atomic.Int64
	var wg sync.WaitGroup
	for _, s := range all {
		for range 2 { // each one is sent twice, at once
			wg.Go(func() {
				resp, err := f.hybridPost(s.body)
				if err != nil {
					t.Error(err)
					return
				}
				switch resp {
				case http.StatusCreated:
					created.Add(1)
				case http.StatusServiceUnavailable:
					refused.Add(1)
				case http.StatusOK:
				default:
					t.Errorf("status %d", resp)
				}
			})
		}
	}
	wg.Wait()
	if created.Load() != 5 {
		t.Fatalf("%d requests were created in a book of 5", created.Load())
	}
	if kept, lines := f.srv.pairings.Len(f.now()), len(f.pairingLines(t)); kept != 5 || lines != 5 {
		t.Fatalf("%d kept, %d lines", kept, lines)
	}
	f.requireAuditChainIsGood(t)
}

// hybridPost sends a body to the open address from a goroutine that is not the
// test's, and gives the status.
func (f *signedFixture) hybridPost(body string) (int, error) {
	req, err := http.NewRequest("POST", apiBase+pairingsPath, strings.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.hybridClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}

func TestTheOwnerKeyThatSignedTheApprovalIsTheOneTheAgentIsTold(t *testing.T) {
	f := startSigned(t, nil, nil)
	// The vault's list has a second owner entry (the vault cannot tell which of them
	// signed an agent, and does not guess: it takes the one the signature checks with).
	second := newSigner(t, f.st, 0x11, store.KeyOwner)
	_, r, _, _ := f.submit(t, testLabel)
	raw, _ := r.ID()
	sealed, err := crypto.Seal([]byte("test-agent-name-sealed"), []crypto.Recipient{newTestRecipient(t)}, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	at := f.now()
	sig, err := crypto.SignAgentRecord(second.key, crypto.AgentRecord{KeyID: raw, ApprovedAt: at.Unix(), Signing: r.Signing, Recipient: r.Recipient, Label: sealed})
	if err != nil {
		t.Fatal(err)
	}
	lim := crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4}
	if err := f.st.AddAgent(context.Background(), second.key.VerifyingKey(), store.NewAgent{ID: store.ID(raw), Signing: r.Signing, Recipient: r.Recipient, ApprovedAt: at, Label: sealed, Signature: sig}, lim); err != nil {
		t.Fatal(err)
	}
	f.clock.Add(int64(time.Hour / time.Second)) // the book has let the request go, as after a restart
	got := f.poll(t, store.ID(raw).String())
	st := decodeState(t, got)
	if got.status != 200 || st.Approval == nil || st.Approval.Owner != second.key.VerifyingKey().String() {
		t.Fatalf("%d %q", got.status, got.body)
	}
}

func TestARequestTheBookCallsApprovedButTheVaultDoesNotHoldIsAnError(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, r, _, _ := f.submit(t, testLabel)
	raw, _ := r.ID()
	_, lease, err := f.srv.pairings.Claim(pairing.ID(raw), f.now())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.pairings.Approve(lease, f.now()); err != nil {
		t.Fatal(err)
	}
	// The approval is made in the vault before the book is told, so this cannot
	// happen: if it does, the agent is not told that it was approved.
	got := f.poll(t, store.ID(raw).String())
	if got.status != http.StatusInternalServerError || !strings.Contains(got.body, msgInternalError) || strings.Contains(got.body, "approved") {
		t.Fatalf("%d %q", got.status, got.body)
	}
}

func TestTheTimeToWaitIsToldInWholeSecondsAndRoundedUp(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		want string
	}{
		{1, "1"}, {time.Millisecond, "1"}, {time.Second, "1"}, {time.Second + 1, "2"},
		{1500 * time.Millisecond, "2"}, {59*time.Second + 500*time.Millisecond, "60"}, {time.Hour, "3600"},
	} {
		w := httptest.NewRecorder()
		tooFast(w, c.left, msgNewTooFast)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != c.want || !strings.Contains(w.Body.String(), msgNewTooFast) {
			t.Errorf("%v left: %d, retry after %q, %q", c.left, w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
}
