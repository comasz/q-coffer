package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/server/servertest"
)

// These tests pair an agent with the real vault, and the owner's device is the test,
// which does what the owner's commands will do: read what waits and approve or deny it
// with the owner's key.

type runResult struct {
	paired Paired
	err    error
}

type realAgent struct {
	t      *testing.T
	vault  *servertest.Vault
	keys   *keys.Agent
	store  *Store
	client *Vault
	offers chan Offer
}

func newRealAgent(t *testing.T, v *servertest.Vault) *realAgent {
	t.Helper()
	a, err := keys.NewAgent()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Destroy)
	c, err := NewVault(v.URL, v.CertPEM, vaultOpts())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &realAgent{t: t, vault: v, keys: a, store: newStore(t), client: c, offers: make(chan Offer, 4)}
}

// run pairs the agent in the background, checking the owner's key by pin.
func (a *realAgent) run(ctx context.Context, pin string) <-chan runResult {
	out := make(chan runResult, 1)
	go func() {
		p, err := Pair(ctx, Config{
			Vault: a.client, Keys: a.keys, Store: a.store, Label: theLabel, OwnerFingerprint: pin,
			PollInterval: 20 * time.Millisecond, PollMaxInterval: 50 * time.Millisecond, MaxWait: 30 * time.Second,
			Show: func(o Offer) { a.offers <- o },
		})
		out <- runResult{p, err}
	}()
	return out
}

func (a *realAgent) ownerPin() string {
	return keys.ShortFingerprint(a.vault.Owner.VerifyingKey().Fingerprint())
}

func (a *realAgent) offer() Offer {
	a.t.Helper()
	select {
	case o := <-a.offers:
		return o
	case <-time.After(30 * time.Second):
		a.t.Fatal("the agent showed nothing")
		return Offer{}
	}
}

func (a *realAgent) result(c <-chan runResult) runResult {
	a.t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(30 * time.Second):
		a.t.Fatal("the pairing did not end")
		return runResult{}
	}
}

// request is what the owner's device holds once it has read the request: the same
// request, which it works out the code and the id of for itself.
func (a *realAgent) request() crypto.PairingRequest {
	a.t.Helper()
	r, ok, err := a.store.Pending()
	if err != nil || !ok {
		a.t.Fatalf("no request is written down: %v", err)
	}
	return crypto.PairingRequest{Time: r.Time, Nonce: r.Nonce, Signing: a.keys.VerifyingKey(), Recipient: a.keys.Recipient(), Label: r.Label}
}

type listed struct {
	CodeDigits int `json:"code_digits"`
	Pairings   []struct {
		ID      string `json:"id"`
		Request struct {
			Time  int64  `json:"time"`
			Label string `json:"label"`
		} `json:"request"`
	} `json:"pairings"`
}

func TestAnAgentIsPairedWithTheRealVaultWhenTheOwnerApproves(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newRealAgent(t, v)
	done := a.run(context.Background(), a.ownerPin())

	o := a.offer()
	// What the owner's device lists is the request the agent made, with the code the
	// agent shows worked out from it again.
	status, body := v.Send(t, http.MethodGet, "/v1/pairings", nil)
	var got listed
	if err := json.Unmarshal([]byte(body), &got); err != nil || status != 200 || len(got.Pairings) != 1 {
		t.Fatalf("the owner reads %d %q: %v", status, body, err)
	}
	if got.Pairings[0].ID != o.ID.String() || got.Pairings[0].Request.Label != theLabel || got.CodeDigits != 6 {
		t.Fatalf("the owner reads %+v, the agent shows %+v", got, o)
	}
	req := a.request()
	if code, err := crypto.PairingCode(req, got.CodeDigits); err != nil || code != o.Code {
		t.Fatalf("the owner's code is %q, the agent's %q: %v", code, o.Code, err)
	}
	if o.Fingerprint != keys.ShortFingerprint(req.Signing.Fingerprint()) || o.Resumed {
		t.Fatalf("the offer is %+v", o)
	}
	if st := v.Approve(t, req, theLabel); st != 200 {
		t.Fatalf("the vault answered the approval with %d", st)
	}

	r := a.result(done)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.paired.Owner != v.Owner.VerifyingKey() || r.paired.KeyID != o.ID || r.paired.Address != v.URL || string(r.paired.Certificate) != string(v.CertPEM) {
		t.Fatalf("the agent was paired with %+v", r.paired)
	}
	kept, ok, err := a.store.Paired()
	if err != nil || !ok || kept.KeyID != o.ID {
		t.Fatalf("%+v %v %v", kept, ok, err)
	}
	if _, ok, _ := a.store.Pending(); ok {
		t.Fatal("the request is kept")
	}

	// The vault holds the agent under the id the agent was told, with the keys it has.
	agents, problems, err := v.Store.TrustedAgents(context.Background(), v.Owner.VerifyingKey())
	if err != nil || len(problems) != 0 || len(agents) != 1 {
		t.Fatalf("%+v %+v %v", agents, problems, err)
	}
	if KeyID(agents[0].ID) != o.ID || agents[0].Signing != a.keys.VerifyingKey() || agents[0].Recipient.String() != a.keys.Recipient().String() {
		t.Fatalf("the vault holds %+v", agents[0])
	}
	// And the agent is not paired twice.
	if _, err := Pair(context.Background(), Config{
		Vault: a.client, Keys: a.keys, Store: a.store, Label: theLabel, OwnerFingerprint: a.ownerPin(),
		PollInterval: time.Second, PollMaxInterval: time.Second, MaxWait: time.Minute, Show: func(Offer) {},
	}); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatal(err)
	}
}

func TestTheOwnerDenyingIsEndedInTheAgentWithNoKeptRequest(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newRealAgent(t, v)
	done := a.run(context.Background(), a.ownerPin())
	a.offer()
	if st := v.Deny(t, a.request()); st != 200 {
		t.Fatalf("the vault answered the denial with %d", st)
	}
	if r := a.result(done); !errors.Is(r.err, ErrDenied) {
		t.Fatal(r.err)
	}
	if _, ok, _ := a.store.Pending(); ok {
		t.Fatal("the request is kept")
	}
	if _, ok, _ := a.store.Paired(); ok {
		t.Fatal("the agent is paired")
	}
	if agents, _, _ := v.Store.TrustedAgents(context.Background(), v.Owner.VerifyingKey()); len(agents) != 0 {
		t.Fatal("the vault holds an agent")
	}
	// A new run makes a new request, with another id: what was denied stays denied.
	done = a.run(context.Background(), a.ownerPin())
	o := a.offer()
	if st := v.Approve(t, a.request(), theLabel); st != 200 {
		t.Fatalf("%d", st)
	}
	if r := a.result(done); r.err != nil || r.paired.KeyID != o.ID {
		t.Fatalf("%+v", r)
	}
}

func TestAWrongFingerprintPairsNothingAndTheRightOneIsTakenOnTheNextRun(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newRealAgent(t, v)
	wrong := keys.ShortFingerprint(newOwnerKey(t).Fingerprint())
	if strings.EqualFold(wrong, a.ownerPin()) {
		t.Fatal("the two keys have one fingerprint")
	}
	done := a.run(context.Background(), wrong)
	o := a.offer()
	// The owner approves, as they do: it is the agent that is not sure who it spoke to.
	if st := v.Approve(t, a.request(), theLabel); st != 200 {
		t.Fatalf("%d", st)
	}
	if r := a.result(done); !errors.Is(r.err, ErrOwnerKey) {
		t.Fatal(r.err)
	}
	if _, ok, _ := a.store.Paired(); ok {
		t.Fatal("the agent is paired with a key it was not told")
	}
	if _, ok, _ := a.store.Pending(); !ok {
		t.Fatal("the request is forgotten")
	}

	// Asked again with the right fingerprint, the agent goes on with the same request,
	// which is answered, and is paired.
	done = a.run(context.Background(), a.ownerPin())
	r := a.result(done)
	if r.err != nil || r.paired.KeyID != o.ID {
		t.Fatalf("%+v", r)
	}
	select {
	case again := <-a.offers:
		t.Fatalf("an approved request was shown: %+v", again)
	default:
	}
}

func TestARunThatIsStoppedIsTakenUpAgainWithTheSameRequestAndCode(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newRealAgent(t, v)
	ctx, stop := context.WithCancel(context.Background())
	done := a.run(ctx, a.ownerPin())
	first := a.offer()
	stop()
	if r := a.result(done); !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}

	done = a.run(context.Background(), a.ownerPin())
	second := a.offer()
	if !second.Resumed || second.Code != first.Code || second.ID != first.ID || second.Fingerprint != first.Fingerprint {
		t.Fatalf("the first offer was %+v, the second %+v", first, second)
	}
	// The vault holds one request, not two.
	status, body := v.Send(t, http.MethodGet, "/v1/pairings", nil)
	var got listed
	if err := json.Unmarshal([]byte(body), &got); err != nil || status != 200 || len(got.Pairings) != 1 {
		t.Fatalf("the owner reads %d %q: %v", status, body, err)
	}
	if st := v.Approve(t, a.request(), theLabel); st != 200 {
		t.Fatalf("%d", st)
	}
	if r := a.result(done); r.err != nil || r.paired.KeyID != first.ID {
		t.Fatalf("%+v", r)
	}
}

func TestARecordTheVaultRefusesIsNeverAnApprovalTheAgentSees(t *testing.T) {
	v := servertest.StartVault(t, nil)
	a := newRealAgent(t, v)
	done := a.run(context.Background(), a.ownerPin())
	a.offer()
	// A key that is not the owner's signs the approval: the vault does not keep the
	// agent, and the request goes on waiting.
	stranger := newSigningKey(t)
	if st := v.ApproveAs(t, a.request(), theLabel, stranger, time.Now().Unix()); st == 200 {
		t.Fatal("the vault took an approval by a key that is not the owner's")
	}
	select {
	case r := <-done:
		t.Fatalf("the pairing ended: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if st := v.Approve(t, a.request(), theLabel); st != 200 {
		t.Fatalf("%d", st)
	}
	if r := a.result(done); r.err != nil {
		t.Fatal(r.err)
	}
}
