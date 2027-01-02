package agentclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/server/servertest"
)

// A clock that moves only when the command waits, so that the waiting is seen and
// costs nothing.
type clock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.waits = append(c.waits, d)
	return nil
}

func (c *clock) waited() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.waits)
}

// harness is an agent, its folder, an owner with a key of their own and a vault that
// answers as each test says. The request the agent made is known to the test, so that
// it can answer about it.
type harness struct {
	t       *testing.T
	clk     *clock
	store   *Store
	agent   *keys.Agent
	owner   *crypto.SigningKey
	script  *scripted
	vault   *Vault
	sealed  []byte
	offers  []Offer
	req     crypto.PairingRequest
	id      [crypto.PairingIDSize]byte
	pending Request
}

const theLabel = "Claude Code on a test laptop"

func newSigningKey(t testing.TB) *crypto.SigningKey {
	t.Helper()
	k, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k
}

func newHarness(t *testing.T, reply func(h *harness, w http.ResponseWriter, r *http.Request, n int)) *harness {
	t.Helper()
	a, err := keys.NewAgent()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Destroy)
	h := &harness{t: t, clk: &clock{now: time.Now()}, agent: a, owner: newSigningKey(t), store: newStore(t)}
	h.script = &scripted{reply: func(w http.ResponseWriter, r *http.Request, n int) { reply(h, w, r, n) }}
	f := servertest.Start(t, h.script)
	h.vault, err = NewVault(f.URL, f.CertPEM, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.vault.Close)
	var rcpts []crypto.Recipient
	for range 2 {
		id, err := crypto.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(id.Destroy)
		rcpts = append(rcpts, id.Recipient())
	}
	h.sealed, err = crypto.Seal([]byte(theLabel), rcpts, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// use makes the request the test knows about the one the agent made and wrote down.
func (h *harness) use(r Request) {
	h.t.Helper()
	h.pending = r
	h.req = crypto.PairingRequest{Time: r.Time, Nonce: r.Nonce, Signing: h.agent.VerifyingKey(), Recipient: h.agent.Recipient(), Label: r.Label}
	id, err := h.req.ID()
	if err != nil {
		h.t.Fatal(err)
	}
	h.id = id
}

// seed writes down a request made just now, as an earlier run that stopped left it.
func (h *harness) seed(label string) {
	h.t.Helper()
	nonce, err := crypto.NewPairingNonce()
	if err != nil {
		h.t.Fatal(err)
	}
	r := Request{Time: h.clk.Now().Unix(), Nonce: nonce, Label: label}
	if err := h.store.SavePending(r); err != nil {
		h.t.Fatal(err)
	}
	h.use(r)
}

func (h *harness) config() Config {
	return Config{
		Vault: h.vault, Keys: h.agent, Store: h.store, Label: theLabel,
		OwnerFingerprint: keys.ShortFingerprint(h.owner.VerifyingKey().Fingerprint()),
		PollInterval:     2 * time.Second, PollMaxInterval: 4 * time.Second, MaxWait: 10 * time.Minute,
		Show: func(o Offer) { h.offers = append(h.offers, o) },
		Now:  h.clk.Now, Wait: h.clk.Wait,
	}
}

func (h *harness) pair(mod ...func(*Config)) (Paired, error) {
	h.t.Helper()
	return h.pairCtx(context.Background(), mod...)
}

func (h *harness) pairCtx(ctx context.Context, mod ...func(*Config)) (Paired, error) {
	h.t.Helper()
	c := h.config()
	for _, m := range mod {
		m(&c)
	}
	return Pair(ctx, c)
}

func (h *harness) waiting() map[string]any {
	m := wireWaiting(KeyID(h.id))
	m["expires"] = h.clk.Now().Add(10 * time.Minute).Unix()
	return m
}

// record is the owner's record of this agent, as it should be signed.
func (h *harness) record() crypto.AgentRecord {
	return crypto.AgentRecord{
		KeyID: h.id, ApprovedAt: h.clk.Now().Unix(), Signing: h.req.Signing, Recipient: h.req.Recipient, Label: h.sealed,
	}
}

// approved is the answer to a request that the owner approved by signing rec with signer.
func (h *harness) approved(signer *crypto.SigningKey, rec crypto.AgentRecord) map[string]any {
	h.t.Helper()
	sig, err := crypto.SignAgentRecord(signer, rec)
	if err != nil {
		h.t.Fatal(err)
	}
	m := h.waiting()
	m["status"] = "approved"
	m["approval"] = map[string]any{
		"approved_at": rec.ApprovedAt,
		"label":       base64.RawURLEncoding.EncodeToString(rec.Label),
		"signature":   base64.RawURLEncoding.EncodeToString(sig),
		"owner":       signer.VerifyingKey().String(),
	}
	return m
}

func (h *harness) good() map[string]any { return h.approved(h.owner, h.record()) }

func send(t *testing.T, w http.ResponseWriter, status int, body any, headers ...string) {
	t.Helper()
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Set(headers[i], headers[i+1])
	}
	w.WriteHeader(status)
	b, err := json.Marshal(body)
	if err != nil {
		t.Error(err)
		return
	}
	_, _ = w.Write(b)
}

// answersWith answers the questions about the request, in turn, with what answer(n)
// says (n counts from 1); the last answer is given again and again.
func answersWith(answer func(h *harness, n int) (int, any, []string)) func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
	return func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
		status, body, headers := answer(h, n)
		send(h.t, w, status, body, headers...)
	}
}

// inOrder answers the n-th question with the n-th of the answers, and the last one after.
func inOrder(answers ...func(h *harness) (int, any)) func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
	return answersWith(func(h *harness, n int) (int, any, []string) {
		status, body := answers[min(n, len(answers))-1](h)
		return status, body, nil
	})
}

func isWaiting(h *harness) (int, any) { return 200, h.waiting() }
func isGood(h *harness) (int, any)    { return 200, h.good() }

func (h *harness) mustStayUnpaired() {
	h.t.Helper()
	if _, ok, err := h.store.Paired(); ok || err != nil {
		h.t.Fatalf("the agent is paired: %v, %v", ok, err)
	}
}

func (h *harness) mustKeepTheRequest() {
	h.t.Helper()
	got, ok, err := h.store.Pending()
	if err != nil || !ok || got != h.pending {
		h.t.Fatalf("the request is not kept: %+v, %v, %v", got, ok, err)
	}
}

func (h *harness) mustForgetTheRequest() {
	h.t.Helper()
	if _, ok, err := h.store.Pending(); ok || err != nil {
		h.t.Fatalf("the request is kept: %v, %v", ok, err)
	}
}

func TestTheAgentIsPairedWhenTheOwnersApprovalChecksOut(t *testing.T) {
	h := newHarness(t, inOrder(isWaiting, isWaiting, isWaiting, isWaiting, isWaiting, isGood))
	h.seed(theLabel)
	got, err := h.pair()
	if err != nil {
		t.Fatal(err)
	}
	want := Paired{KeyID: KeyID(h.id), ApprovedAt: h.clk.Now().Unix(), Owner: h.owner.VerifyingKey(), Address: h.vault.Address(), Certificate: h.vault.Certificate()}
	if got.KeyID != want.KeyID || got.ApprovedAt != want.ApprovedAt || got.Owner != want.Owner || got.Address != want.Address || !bytes.Equal(got.Certificate, want.Certificate) {
		t.Fatalf("paired with %+v, not %+v", got, want)
	}
	kept, ok, err := h.store.Paired()
	if err != nil || !ok || kept.KeyID != got.KeyID || kept.Owner != got.Owner || kept.Address != got.Address || !bytes.Equal(kept.Certificate, got.Certificate) || kept.ApprovedAt != got.ApprovedAt {
		t.Fatalf("what was kept is %+v, %v, %v", kept, ok, err)
	}
	h.mustForgetTheRequest()

	// The wait starts short, grows by half each time, and stops growing.
	if w := h.clk.waited(); !slices.Equal(w, []time.Duration{2 * time.Second, 3 * time.Second, 4 * time.Second, 4 * time.Second, 4 * time.Second}) {
		t.Fatalf("the waits were %v", w)
	}
	if n := h.script.count(); n != 6 {
		t.Fatalf("the vault was asked %d times", n)
	}
	for _, c := range h.script.calls {
		if c.method != "GET" || c.path != "/v1/pairings/"+KeyID(h.id).String() {
			t.Fatalf("the vault was sent %+v", c)
		}
	}
}

func TestTheOwnerIsShownTheCodeAndTheFingerprintOnceAndNotWhatTheVaultSays(t *testing.T) {
	h := newHarness(t, inOrder(isWaiting, isWaiting, isWaiting, isGood))
	h.seed(theLabel)
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	if len(h.offers) != 1 {
		t.Fatalf("the offer was shown %d times", len(h.offers))
	}
	code, err := crypto.PairingCode(h.req, 6)
	if err != nil {
		t.Fatal(err)
	}
	o := h.offers[0]
	if o.Code != code || len(o.Code) != 6 || o.ID != KeyID(h.id) || !o.Resumed || o.Label != theLabel {
		t.Fatalf("the offer is %+v", o)
	}
	fp := h.agent.VerifyingKey().Fingerprint()
	if o.Fingerprint != fp[0:4]+" "+fp[4:8]+" "+fp[8:12]+" "+fp[12:16] {
		t.Fatalf("the fingerprint shown is %q, not that of the agent's key %q", o.Fingerprint, fp[:16])
	}

	// The number of digits is the vault's word, the code is the agent's own work: the
	// same request has a different code of another length, and all of them are its.
	h = newHarness(t, answersWith(func(h *harness, n int) (int, any, []string) {
		m := h.waiting()
		m["code_digits"] = 9
		if n > 1 {
			return 200, h.good(), nil
		}
		return 200, m, nil
	}))
	h.seed(theLabel)
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	code9, _ := crypto.PairingCode(h.req, 9)
	if h.offers[0].Code != code9 || len(code9) != 9 {
		t.Fatalf("the code of nine digits is %q", h.offers[0].Code)
	}
}

func TestNothingIsShownForARequestThatIsAnsweredAlready(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	h.seed(theLabel)
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	if len(h.offers) != 0 || len(h.clk.waited()) != 0 {
		t.Fatalf("an approved request was shown %v and waited for %v", h.offers, h.clk.waited())
	}
	h = newHarness(t, inOrder(func(h *harness) (int, any) {
		m := h.waiting()
		m["status"] = "denied"
		return 200, m
	}))
	h.seed(theLabel)
	if _, err := h.pair(); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if len(h.offers) != 0 {
		t.Fatalf("a denied request was shown %v", h.offers)
	}
}

func TestAnApprovalBySomeoneElseIsNotBelievedWhateverItSays(t *testing.T) {
	stranger := newSigningKey(t)
	// A vault that names a key of its own and signs everything right with it, for this
	// agent and this request, is still not the owner.
	h := newHarness(t, inOrder(isWaiting, func(h *harness) (int, any) { return 200, h.approved(stranger, h.record()) }))
	h.seed(theLabel)
	if _, err := h.pair(); !errors.Is(err, ErrOwnerKey) {
		t.Fatal(err)
	}
	h.mustStayUnpaired()
	h.mustKeepTheRequest()
	// And once more, with the owner's key named and another key's signature: that is not the owner's either.
	h = newHarness(t, inOrder(isWaiting, func(h *harness) (int, any) {
		m := h.approved(stranger, h.record())
		m["approval"].(map[string]any)["owner"] = h.owner.VerifyingKey().String()
		return 200, m
	}))
	h.seed(theLabel)
	if _, err := h.pair(); !errors.Is(err, ErrBadApproval) {
		t.Fatal(err)
	}
	h.mustStayUnpaired()
	h.mustKeepTheRequest()
}

func TestTheOwnersFingerprintIsComparedWithAllOfItsDigitsThatItWasGiven(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	h.seed(theLabel)
	full := h.owner.VerifyingKey().Fingerprint()
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == '0' {
			b[i] = '1'
		} else {
			b[i] = '0'
		}
		return string(b)
	}
	for name, fp := range map[string]string{
		"the first digit":       flip(full[:16], 0),
		"the last short digit":  flip(full[:16], 15),
		"the last of the full":  flip(full, 127),
		"the 17th of the full":  flip(full, 16),
		"the first of the full": flip(full, 0),
	} {
		_, err := h.pair(func(c *Config) { c.OwnerFingerprint = fp })
		if !errors.Is(err, ErrOwnerKey) {
			t.Errorf("%s: %v", name, err)
		}
		h.mustStayUnpaired()
		h.mustKeepTheRequest()
	}
	// Every way of writing the right one is taken, and then the agent is paired.
	for name, spell := range map[string]func(full string) string{
		"in full":                func(f string) string { return f },
		"in full in capitals":    strings.ToUpper,
		"short":                  func(f string) string { return f[:16] },
		"short in capitals":      func(f string) string { return strings.ToUpper(f[:16]) },
		"in groups":              keys.ShortFingerprint,
		"in groups with padding": func(f string) string { return "  " + keys.ShortFingerprint(f) + " " },
	} {
		h := newHarness(t, inOrder(isGood))
		h.seed(theLabel)
		fp := spell(h.owner.VerifyingKey().Fingerprint())
		if _, err := h.pair(func(c *Config) { c.OwnerFingerprint = fp }); err != nil {
			t.Errorf("%s (%q): %v", name, fp, err)
		}
	}
}

func TestAnApprovalThatDoesNotCheckOutForThisAgentIsNotBelieved(t *testing.T) {
	otherRequest := func(h *harness) crypto.PairingRequest {
		r := h.req
		r.Nonce[0] ^= 1
		return r
	}
	otherAgent, err := keys.NewAgent()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherAgent.Destroy)

	for name, answer := range map[string]func(h *harness) map[string]any{
		"a record of another request's id": func(h *harness) map[string]any {
			rec := h.record()
			rec.KeyID, _ = otherRequest(h).ID()
			return h.approved(h.owner, rec)
		},
		"a record of another signing key": func(h *harness) map[string]any {
			rec := h.record()
			rec.Signing = otherAgent.VerifyingKey()
			return h.approved(h.owner, rec)
		},
		"a record of another recipient": func(h *harness) map[string]any {
			rec := h.record()
			rec.Recipient = otherAgent.Recipient()
			return h.approved(h.owner, rec)
		},
		"a signature with a bit changed": func(h *harness) map[string]any {
			m := h.good()
			ap := m["approval"].(map[string]any)
			sig, _ := base64.RawURLEncoding.DecodeString(ap["signature"].(string))
			sig[len(sig)/2] ^= 1
			ap["signature"] = base64.RawURLEncoding.EncodeToString(sig)
			return m
		},
		"a signature that is cut short": func(h *harness) map[string]any {
			m := h.good()
			ap := m["approval"].(map[string]any)
			sig, _ := base64.RawURLEncoding.DecodeString(ap["signature"].(string))
			ap["signature"] = base64.RawURLEncoding.EncodeToString(sig[:len(sig)-1])
			return m
		},
		"a label that was not the one signed": func(h *harness) map[string]any {
			m := h.good()
			ap := m["approval"].(map[string]any)
			label, _ := base64.RawURLEncoding.DecodeString(ap["label"].(string))
			label[len(label)-1] ^= 1
			ap["label"] = base64.RawURLEncoding.EncodeToString(label)
			return m
		},
		"a time that was not the one signed": func(h *harness) map[string]any {
			m := h.good()
			m["approval"].(map[string]any)["approved_at"] = h.clk.Now().Unix() + 1
			return m
		},
		"a request signature in the place of the record's": func(h *harness) map[string]any {
			// What the agent itself signed is a signature by the agent's key, which is not the owner's.
			sig, err := crypto.SignPairingRequest(h.agent.Signing, h.req)
			if err != nil {
				t.Fatal(err)
			}
			m := h.good()
			m["approval"].(map[string]any)["signature"] = base64.RawURLEncoding.EncodeToString(sig)
			return m
		},
	} {
		h := newHarness(t, inOrder(isWaiting, func(h *harness) (int, any) { return 200, answer(h) }))
		h.seed(theLabel)
		if _, err := h.pair(); !errors.Is(err, ErrBadApproval) {
			t.Errorf("%s: %v", name, err)
		}
		h.mustStayUnpaired()
		h.mustKeepTheRequest()
	}
}

func TestAnApprovalIsDatedNearTheRequestAndNearNow(t *testing.T) {
	const skew = int64(approvalSkew / time.Second)
	for _, c := range []struct {
		name string
		at   func(h *harness) int64
		ok   bool
	}{
		{"now", func(h *harness) int64 { return h.clk.Now().Unix() }, true},
		{"the latest of the future", func(h *harness) int64 { return h.clk.Now().Unix() + skew }, true},
		{"too far ahead", func(h *harness) int64 { return h.clk.Now().Unix() + skew + 1 }, false},
		{"just when the request was made", func(h *harness) int64 { return h.req.Time }, true},
		{"the earliest before the request", func(h *harness) int64 { return h.req.Time - skew }, true},
		{"too far before the request", func(h *harness) int64 { return h.req.Time - skew - 1 }, false},
		{"long ago", func(h *harness) int64 { return 1 }, false},
		{"far ahead", func(h *harness) int64 { return 1 << 40 }, false},
	} {
		h := newHarness(t, inOrder(func(h *harness) (int, any) {
			rec := h.record()
			rec.ApprovedAt = c.at(h)
			return 200, h.approved(h.owner, rec)
		}))
		h.seed(theLabel)
		_, err := h.pair()
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, ErrBadApproval)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok {
			h.mustStayUnpaired()
			h.mustKeepTheRequest()
		}
	}
}

func TestADeniedRequestIsForgottenAndTheNextRunAsksAnew(t *testing.T) {
	denied := func(h *harness) (int, any) {
		m := h.waiting()
		m["status"] = "denied"
		return 200, m
	}
	h := newHarness(t, inOrder(isWaiting, denied))
	h.seed(theLabel)
	if _, err := h.pair(); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	h.mustForgetTheRequest()
	h.mustStayUnpaired()
	if n := h.script.count(); n != 2 {
		t.Fatalf("the vault was asked %d times", n)
	}
}

func TestARequestTheVaultForgotIsSaidSoAndForgotten(t *testing.T) {
	gone := answersWith(func(h *harness, n int) (int, any, []string) {
		return 404, map[string]string{"error": "\x1b[31mno such"}, nil
	})
	h := newHarness(t, func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
		if n <= 2 {
			send(t, w, 200, h.waiting())
			return
		}
		gone(h, w, r, n)
	})
	h.seed(theLabel)
	_, err := h.pair()
	if !errors.Is(err, ErrExpired) || strings.ContainsAny(err.Error(), "\x1b") {
		t.Fatal(err)
	}
	h.mustForgetTheRequest()
	h.mustStayUnpaired()
}

func TestAnAnswerThatIsNotAboutThisRequestStopsThePairingAndKeepsTheRequest(t *testing.T) {
	for name, body := range map[string]func(h *harness) any{
		"another id": func(h *harness) any {
			m := h.waiting()
			m["id"] = strings.Repeat("ab", 16)
			return m
		},
		"an unknown field": func(h *harness) any {
			m := h.waiting()
			m["extra"] = true
			return m
		},
		"no JSON": func(h *harness) any { return "waiting" },
	} {
		h := newHarness(t, inOrder(isWaiting, func(h *harness) (int, any) { return 200, body(h) }))
		h.seed(theLabel)
		_, err := h.pair()
		if !errors.Is(err, ErrWrongRequest) && !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s: %v", name, err)
		}
		h.mustStayUnpaired()
		h.mustKeepTheRequest()
		if n := h.script.count(); n != 2 {
			t.Errorf("%s: the vault was asked %d times, when it should not be asked again", name, n)
		}
	}
}

func TestNobodyAnsweringIsWaitedForExactlyAsLongAsTheSettingSays(t *testing.T) {
	h := newHarness(t, inOrder(isWaiting))
	h.seed(theLabel)
	_, err := h.pair(func(c *Config) { c.MaxWait = 30 * time.Second })
	if !errors.Is(err, ErrWaitedTooLong) {
		t.Fatal(err)
	}
	var total time.Duration
	for _, w := range h.clk.waited() {
		total += w
	}
	if total != 30*time.Second {
		t.Fatalf("it waited %v in all: %v", total, h.clk.waited())
	}
	// 2, 3, 4, 4, 4, 4, 4, 4 and what is left: 2+3+4*6 = 29, and 1 more.
	if w := h.clk.waited(); w[len(w)-1] != time.Second || len(w) != 9 {
		t.Fatalf("the waits were %v", w)
	}
	h.mustKeepTheRequest()
	h.mustStayUnpaired()

	// An answer that comes on the last poll is still taken: waiting is over when the
	// time is, not before.
	var start time.Time
	h = newHarness(t, func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
		if h.clk.Now().Sub(start) >= 30*time.Second {
			send(t, w, 200, h.good())
			return
		}
		send(t, w, 200, h.waiting())
	})
	start = h.clk.Now()
	h.seed(theLabel)
	if _, err := h.pair(func(c *Config) { c.MaxWait = 30 * time.Second }); err != nil {
		t.Fatal(err)
	}
}

// theBodyOfARequest reads what the agent sent, as the documentation describes it and
// without the code under test, and checks the signature on it.
func theBodyOfARequest(t *testing.T, h *harness, body []byte) Request {
	t.Helper()
	var in map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil || len(in) != 6 {
		t.Fatalf("the body is %q: %v", body, err)
	}
	at, err := in["time"].(json.Number).Int64()
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(in["nonce"].(string))
	if err != nil || len(nonce) != crypto.PairingNonceSize {
		t.Fatalf("the nonce is %q", in["nonce"])
	}
	sig, err := base64.RawURLEncoding.DecodeString(in["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	r := Request{Time: at, Label: in["label"].(string)}
	copy(r.Nonce[:], nonce)
	req := crypto.PairingRequest{Time: r.Time, Nonce: r.Nonce, Label: r.Label}
	if req.Signing, err = crypto.ParseVerifyingKeyText(in["signing"].(string)); err != nil {
		t.Fatal(err)
	}
	if req.Recipient, err = crypto.ParseRecipient(in["recipient"].(string)); err != nil {
		t.Fatal(err)
	}
	if req.Signing != h.agent.VerifyingKey() || req.Recipient.String() != h.agent.Recipient().String() {
		t.Fatal("the request names keys that are not the agent's")
	}
	if err := crypto.VerifyPairingRequest(req, sig, h.clk.Now(), time.Minute); err != nil {
		t.Fatalf("the agent's signature does not check: %v", err)
	}
	h.use(r)
	return r
}

func TestANewRequestIsWrittenDownBeforeItIsSentAndIsWhatTheVaultGets(t *testing.T) {
	var atPost Request
	var hadAtPost bool
	h := newHarness(t, nil)
	started := h.clk.Now().Unix()
	// The request is known only once the vault has seen it: answer it with what it says,
	// and look at what the agent has written down by the time the vault hears of it.
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			body := h.script.first().body
			theBodyOfARequest(t, h, body)
			at, ok, _ := h.store.Pending()
			atPost, hadAtPost = at, ok
			send(t, w, 201, h.waiting())
			return
		}
		send(t, w, 200, h.good())
	}
	got, err := h.pair()
	if err != nil {
		t.Fatal(err)
	}
	if !hadAtPost || atPost != h.pending || atPost.Label != theLabel {
		t.Fatalf("the agent had written down %+v (%v) when the vault was sent %+v", atPost, hadAtPost, h.pending)
	}
	if first := h.script.first(); first.method != "POST" || first.path != "/v1/pairings" {
		t.Fatalf("%+v", first)
	}
	if len(h.offers) != 1 || h.offers[0].Resumed {
		t.Fatalf("the offer is %+v", h.offers)
	}
	if got.KeyID != KeyID(h.id) {
		t.Fatalf("the agent's key entry is %v, not the request's id", got.KeyID)
	}
	h.mustForgetTheRequest()
	if n := h.script.count(); n != 2 {
		t.Fatalf("the vault was called %d times", n)
	}
	if req := h.script.calls[1]; req.method != "GET" || req.path != "/v1/pairings/"+KeyID(h.id).String() {
		t.Fatalf("%+v", req)
	}
	if h.req.Time != started {
		t.Fatalf("the request is dated %d, and it was made at %d", h.req.Time, started)
	}
}

func TestARequestThatNeverReachedTheVaultIsAskedAnewAndOnlyThen(t *testing.T) {
	// The first run: the vault fails to take the request. The request stays written down.
	fail := true
	h := newHarness(t, func(h *harness, w http.ResponseWriter, r *http.Request, n int) {
		switch {
		case fail:
			send(t, w, 503, map[string]string{"error": "full"}, "Retry-After", "60")
		case r.Method == http.MethodGet:
			send(t, w, 404, map[string]string{"error": "no such request"})
		default:
			theBodyOfARequest(t, h, h.script.calls[n-1].body)
			send(t, w, 201, h.waiting())
		}
	})
	_, err := h.pair()
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 503 || se.RetryAfter != time.Minute {
		t.Fatal(err)
	}
	first, ok, err := h.store.Pending()
	if err != nil || !ok {
		t.Fatalf("the request was not kept: %v", err)
	}
	h.mustStayUnpaired()

	// The next run asks the vault about it, is told it does not know it, and makes another.
	fail = false
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		switch {
		case r.Method == http.MethodGet && n == 2:
			send(t, w, 404, map[string]string{"error": "no such request"})
		case r.Method == http.MethodPost:
			theBodyOfARequest(t, h, h.script.calls[n-1].body)
			send(t, w, 201, h.waiting())
		default:
			send(t, w, 200, h.good())
		}
	}
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	if h.pending == first || h.pending.Nonce == first.Nonce {
		t.Fatalf("the second request is the first: %+v", h.pending)
	}
	if h.script.calls[1].method != "GET" || h.script.calls[2].method != "POST" {
		t.Fatalf("the calls were %+v", h.script.calls)
	}
	if len(h.offers) != 1 || h.offers[0].Resumed {
		t.Fatalf("the offer is %+v", h.offers)
	}
}

func TestARequestWrittenDownUnderAnotherNameIsGivenUpForTheNameAsked(t *testing.T) {
	h := newHarness(t, nil)
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		if r.Method != http.MethodPost {
			t.Errorf("the vault was asked %s %s", r.Method, r.URL.Path)
			send(t, w, 500, nil)
			return
		}
		req := theBodyOfARequest(t, h, h.script.calls[n-1].body)
		if req.Label != theLabel {
			t.Errorf("the vault was sent the label %q", req.Label)
		}
		send(t, w, 201, h.good())
	}
	h.seed("An older name")
	old := h.pending
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	if h.pending == old || h.script.count() != 1 {
		t.Fatalf("the old request was used: %d calls", h.script.count())
	}
	h.mustForgetTheRequest()
}

func TestAnAgentThatIsPairedAlreadyIsNotPairedAgainAndLeavesNoRequest(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	h.seed(theLabel)
	if err := h.store.SavePaired(aPaired(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pair(); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatal(err)
	}
	h.mustForgetTheRequest()
	if h.script.count() != 0 || len(h.offers) != 0 {
		t.Fatal("the vault was asked")
	}
	kept, _, _ := h.store.Paired()
	if kept.Owner != aPairedOwnerBefore(t, h) {
		t.Fatal("what the agent was paired with was changed")
	}
}

func aPairedOwnerBefore(t *testing.T, h *harness) crypto.VerifyingKey {
	t.Helper()
	p, _, err := h.store.Paired()
	if err != nil {
		t.Fatal(err)
	}
	return p.Owner
}

func TestWhatIsWrongWithWhatThePersonTypedIsSaidBeforeAnythingIsTouched(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	long := strings.Repeat("a", crypto.MaxPairingLabel+1)
	for name, label := range map[string]string{"empty": "", "too long": long, "control": "a\x1b[31mb", "newline": "a\nb", "blank": "   "} {
		if _, err := h.pair(func(c *Config) { c.Label = label }); !errors.Is(err, ErrBadLabel) {
			t.Errorf("the label %s: %v", name, err)
		}
	}
	for name, fp := range map[string]string{
		"empty": "", "short": "abcd efgh", "too few": "0123 4567 89ab cde", "too many": "0123 4567 89ab cdef 0", "not hex": "0123 4567 89ab cdeg",
		"tabs": "0123\t4567\t89ab\tcdef", "between": strings.Repeat("0", 64), "dashes": "0123-4567-89ab-cdef", "full with a letter too many": strings.Repeat("a", 129),
	} {
		if _, err := h.pair(func(c *Config) { c.OwnerFingerprint = fp }); !errors.Is(err, ErrBadFingerprint) {
			t.Errorf("the fingerprint %s: %v", name, err)
		}
	}
	if h.script.count() != 0 {
		t.Fatal("the vault was asked")
	}
	if names := dirNames(t, h.store.dir); len(names) != 0 {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestAnOwnersFingerprintIsReadAsTheKitWritesIt(t *testing.T) {
	for in, want := range map[string]string{
		"0123456789abcdef":                        "0123456789abcdef",
		"0123 4567 89AB CDEF":                     "0123456789abcdef",
		"  0123 4567  89ab cdef  ":                "0123456789abcdef",
		strings.Repeat("Ab", 64):                  strings.Repeat("ab", 64),
		strings.Repeat("0123 4567 89ab cdef ", 8): strings.Repeat("0123456789abcdef", 8),
	} {
		got, err := ParseOwnerFingerprint(in)
		if err != nil || got != want {
			t.Errorf("%q is read as %q, %v", in, got, err)
		}
	}
}

func TestADamagedRequestFileStopsThePairingBeforeTheVaultIsAsked(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	path := filepath.Join(h.store.dir, RequestFile)
	if err := os.WriteFile(path, []byte("not a request"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.pair()
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "not a request" { //nolint:gosec // a path made in this test
		t.Fatal("the damaged file was replaced")
	}
	if h.script.count() != 0 {
		t.Fatal("the vault was asked")
	}
}

func TestTheAskedForPauseAndTheLongestWaitAreChecked(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	for name, mod := range map[string]func(*Config){
		"no vault":              func(c *Config) { c.Vault = nil },
		"no keys":               func(c *Config) { c.Keys = nil },
		"no folder":             func(c *Config) { c.Store = nil },
		"no way to show":        func(c *Config) { c.Show = nil },
		"no interval":           func(c *Config) { c.PollInterval = 0 },
		"a longest under least": func(c *Config) { c.PollMaxInterval = c.PollInterval - 1 },
		"no wait":               func(c *Config) { c.MaxWait = 0 },
		"a negative wait":       func(c *Config) { c.MaxWait = -time.Second },
	} {
		if _, err := h.pair(mod); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if h.script.count() != 0 {
		t.Fatal("the vault was asked")
	}
}

func TestAnAskedToSlowDownIsObeyedAndIsNotAFailure(t *testing.T) {
	for name, c := range map[string]struct {
		header string
		wait   time.Duration
	}{
		"7 seconds":        {"7", 7 * time.Second},
		"none":             {"", 0},
		"nonsense":         {"tomorrow", 0},
		"an hour":          {"3600", maxRetryWait},
		"a day and more":   {"999999", maxRetryWait},
		"exactly a minute": {"60", time.Minute},
	} {
		h := newHarness(t, nil)
		h.seed(theLabel)
		// The answer to the first question is a waiting one, so that the next is asked.
		h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
			switch {
			case n == 1:
				send(t, w, 200, h.waiting())
			case n <= 6:
				send(t, w, 429, map[string]string{"error": "slow down"}, "Retry-After", c.header)
			default:
				send(t, w, 200, h.good())
			}
		}
		// Five refusals in a row are more than the failures that end the pairing.
		if _, err := h.pair(func(c *Config) { c.PollMaxInterval = 2 * time.Second }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		waits := h.clk.waited()
		if c.wait == 0 && len(waits) != 6 {
			t.Errorf("%s: the waits were %v", name, waits)
		}
		if c.wait != 0 {
			extra := 0
			for _, w := range waits {
				if w == c.wait {
					extra++
				}
			}
			if extra != 5 {
				t.Errorf("%s: it waited %v 5 times, not %d: %v", name, c.wait, extra, waits)
			}
		}
	}
}

func TestAVaultThatFailsAFewTimesIsWaitedOutAndOneThatKeepsFailingIsNot(t *testing.T) {
	ok := func(w http.ResponseWriter, h *harness) { send(t, w, 200, h.waiting()) }
	bad := func(w http.ResponseWriter) { send(t, w, 500, map[string]string{"error": "boom"}) }
	// A vault that answers with what is no answer. (One that just hangs up on a
	// connection that was used before is asked again by the HTTP library on its own, which
	// would make the count of calls the library's and not ours.)
	gone := func(w http.ResponseWriter) {
		hj, _ := w.(http.Hijacker)
		conn, _, err := hj.Hijack()
		if err == nil {
			_, _ = conn.Write([]byte("this is not an answer\r\n\r\n"))
			_ = conn.Close()
		}
	}

	// Two failures, a good answer, two failures, and then the approval: no end.
	for name, fail := range map[string]func(w http.ResponseWriter){"a 500": bad, "a dropped connection": gone} {
		h := newHarness(t, nil)
		h.seed(theLabel)
		h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
			switch n {
			case 1:
				ok(w, h)
			case 2, 3, 5, 6:
				fail(w)
			case 4:
				ok(w, h)
			default:
				send(t, w, 200, h.good())
			}
		}
		if _, err := h.pair(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// Three in a row end it, with the error of the last, and the request is kept.
	h := newHarness(t, nil)
	h.seed(theLabel)
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			ok(w, h)
			return
		}
		bad(w)
	}
	_, err := h.pair()
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 500 || h.script.count() != 4 {
		t.Fatalf("%v after %d calls", err, h.script.count())
	}
	h.mustKeepTheRequest()
	h.mustStayUnpaired()

	h = newHarness(t, nil)
	h.seed(theLabel)
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			ok(w, h)
			return
		}
		gone(w)
	}
	_, err = h.pair()
	var ce *ConnectionError
	if !errors.As(err, &ce) || h.script.count() != 4 {
		t.Fatalf("%v after %d calls", err, h.script.count())
	}

	// An answer that is not a failure of the vault ends it at once.
	for _, status := range []int{400, 401, 403, 405, 413, 415, 418} {
		h := newHarness(t, nil)
		h.seed(theLabel)
		h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
			if n == 1 {
				ok(w, h)
				return
			}
			send(t, w, status, map[string]string{"error": "no"})
		}
		_, err := h.pair()
		if !errors.As(err, &se) || se.Status != status || h.script.count() != 2 {
			t.Errorf("%d: %v after %d calls", status, err, h.script.count())
		}
		h.mustKeepTheRequest()
	}
}

func TestStoppingTheCommandEndsItAtOnceAndLeavesTheRequestToBeWaitedForAgain(t *testing.T) {
	h := newHarness(t, inOrder(isWaiting))
	h.seed(theLabel)
	ctx, cancel := context.WithCancel(context.Background())
	stop := func(c *Config) {
		c.Wait = func(ctx context.Context, d time.Duration) error {
			cancel()
			return h.clk.Wait(ctx, d)
		}
	}
	if _, err := h.pairCtx(ctx, stop); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	h.mustKeepTheRequest()
	h.mustStayUnpaired()
	if len(h.offers) != 1 {
		t.Fatalf("the offer was shown %d times", len(h.offers))
	}
	// Stopped before it starts: the vault is not asked, and nothing is written.
	n := h.script.count()
	if _, err := h.pairCtx(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if h.script.count() != n {
		t.Fatal("a stopped command asked the vault")
	}
	h.mustKeepTheRequest()
	// The next run goes on with the same request, and the owner is shown it again.
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) { send(t, w, 200, h.good()) }
	if _, err := h.pair(); err != nil {
		t.Fatal(err)
	}
	if len(h.offers) != 1 {
		t.Fatalf("the offer was shown %d times in all: an approved request is not shown", len(h.offers))
	}
}

func TestWhatIsKeptWhenThePairingIsKeptCannotBeHalfDone(t *testing.T) {
	// The paired file cannot be written: nothing is paired and the request stays.
	h := newHarness(t, inOrder(isGood))
	h.seed(theLabel)
	old := files
	t.Cleanup(func() { files = old })
	boom := errors.New("no room left")
	files = privatefs.Ops{Link: func(from, to string) error {
		if filepath.Base(to) == PairedFile {
			return boom
		}
		return os.Link(from, to)
	}}
	if _, err := h.pair(); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	files = old
	h.mustStayUnpaired()
	h.mustKeepTheRequest()

	// The paired file is kept and the request cannot be forgotten: paired, and it is said.
	oldSync := syncFolder
	t.Cleanup(func() { syncFolder = oldSync })
	syncFolder = func(string) error { return boom }
	got, err := h.pair()
	if !errors.Is(err, boom) || got.KeyID != KeyID(h.id) {
		t.Fatalf("%+v, %v", got, err)
	}
	if kept, ok, _ := h.store.Paired(); !ok || kept.KeyID != KeyID(h.id) {
		t.Fatal("the agent is not paired")
	}
	syncFolder = oldSync
	// The request that was left behind is forgotten by the next run, which says the agent is paired.
	if _, err := h.pair(); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatal(err)
	}
	h.mustForgetTheRequest()

	// A denial that cannot be forgotten says so along with the denial.
	h = newHarness(t, inOrder(func(h *harness) (int, any) {
		m := h.waiting()
		m["status"] = "denied"
		return 200, m
	}))
	h.seed(theLabel)
	syncFolder = func(string) error { return boom }
	if _, err := h.pair(); !errors.Is(err, ErrDenied) || !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

func TestAPairedFileThatIsDamagedStopsThePairingAndLeavesTheRequestAlone(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	h.seed(theLabel)
	path := filepath.Join(h.store.dir, PairedFile)
	if err := os.WriteFile(path, []byte("not what an agent was paired with"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.pair()
	if err == nil || errors.Is(err, ErrAlreadyPaired) || !strings.Contains(err.Error(), path) {
		t.Fatalf("%v", err)
	}
	h.mustKeepTheRequest()
	if h.script.count() != 0 {
		t.Fatal("the vault was asked")
	}
}

func TestARequestTheVaultCannotBeAskedAboutEndsTheRunAndIsKept(t *testing.T) {
	for name, reply := range map[string]func(w http.ResponseWriter, r *http.Request, n int){
		"a failure of the vault": func(w http.ResponseWriter, _ *http.Request, _ int) {
			send(t, w, 500, map[string]string{"error": "boom"})
		},
		"no answer": func(w http.ResponseWriter, _ *http.Request, _ int) {
			hj, _ := w.(http.Hijacker)
			if conn, _, err := hj.Hijack(); err == nil {
				_, _ = conn.Write([]byte("this is not an answer\r\n\r\n"))
				_ = conn.Close()
			}
		},
	} {
		h := newHarness(t, nil)
		h.seed(theLabel)
		h.script.reply = reply
		if _, err := h.pair(); err == nil || errors.Is(err, ErrExpired) {
			t.Errorf("%s: %v", name, err)
		}
		h.mustKeepTheRequest()
		if h.script.count() != 1 {
			t.Errorf("%s: the vault was called %d times, and must not be sent a new request", name, h.script.count())
		}
		if h.script.first().method != "GET" {
			t.Errorf("%s: the first call was %s", name, h.script.first().method)
		}
	}
}

func TestARequestThatCannotBeWrittenDownIsNotSent(t *testing.T) {
	h := newHarness(t, inOrder(isGood))
	old := files
	t.Cleanup(func() { files = old })
	boom := errors.New("no room left")
	files = privatefs.Ops{Link: func(string, string) error { return boom }}
	if _, err := h.pair(); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if h.script.count() != 0 {
		t.Fatal("a request that was not written down was sent")
	}
	if names := dirNames(t, h.store.dir); len(names) != 0 {
		t.Fatalf("the folder holds %v", names)
	}
}

func TestAnAnswerWithADigitCountNoCodeHasIsNotShown(t *testing.T) {
	// The answer is read with bounds, so this cannot come from a vault; the flow still does not go on.
	h := newHarness(t, inOrder(isWaiting))
	h.seed(theLabel)
	c := h.config()
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	p := &pairing{Config: c, want: "0123456789abcdef", start: h.clk.Now(), req: h.req, id: h.id}
	_, err := p.await(context.Background(), Answer{ID: h.id, Status: Waiting, CodeDigits: 99}, false)
	if !errors.Is(err, crypto.ErrBadCodeLength) || len(h.offers) != 0 {
		t.Fatalf("%v, %v", err, h.offers)
	}
}

func TestAClockThatFailsEndsTheWaitWhereverItFails(t *testing.T) {
	boom := errors.New("the clock broke")
	for k := 1; k <= 2; k++ {
		h := newHarness(t, nil)
		h.seed(theLabel)
		h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
			if n == 1 {
				send(t, w, 200, h.waiting())
				return
			}
			send(t, w, 429, map[string]string{"error": "slow down"}, "Retry-After", "7")
		}
		calls := 0
		_, err := h.pair(func(c *Config) {
			c.Wait = func(ctx context.Context, d time.Duration) error {
				if calls++; calls == k {
					return boom
				}
				return h.clk.Wait(ctx, d)
			}
		})
		if !errors.Is(err, boom) {
			t.Errorf("a wait that fails as number %d: %v", k, err)
		}
		h.mustKeepTheRequest()
	}
}

func TestAskedToWaitLongerThanTheCommandWaitsItWaitsOnlyUntilItsEnd(t *testing.T) {
	h := newHarness(t, nil)
	h.seed(theLabel)
	h.script.reply = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			send(t, w, 200, h.waiting())
			return
		}
		send(t, w, 429, map[string]string{"error": "slow down"}, "Retry-After", "60")
	}
	_, err := h.pair(func(c *Config) { c.MaxWait = 5 * time.Second })
	if !errors.Is(err, ErrWaitedTooLong) {
		t.Fatal(err)
	}
	var total time.Duration
	for _, w := range h.clk.waited() {
		total += w
	}
	if total != 5*time.Second {
		t.Fatalf("it waited %v in all: %v", total, h.clk.waited())
	}
}

func TestTheRealWaitEndsWhenItsTimeIsUpOrTheCommandIsStopped(t *testing.T) {
	if err := sleep(context.Background(), 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	start := time.Now()
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("a wait that is stopped gave %v", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("it took %v to stop", took)
	}
	// A wait that was stopped before it began does not wait.
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}
