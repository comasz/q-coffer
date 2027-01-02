package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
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

// ownerDevice is what the owner's device holds that an approval needs: the
// recipients it seals an agent's name to (its own and the recovery key).
type ownerDevice struct {
	rcpts []crypto.Recipient
	key   *crypto.SigningKey
}

func (f *signedFixture) ownersDevice(t *testing.T) ownerDevice {
	t.Helper()
	return ownerDevice{rcpts: []crypto.Recipient{newTestRecipient(t), newTestRecipient(t)}, key: f.owner.key}
}

// approvalFor is the body the owner's device sends to approve the request: it
// seals the name, signs the record of the request's own keys and id, and writes
// them as the documentation says, with no help from the code under test.
func (d ownerDevice) approvalFor(t *testing.T, r crypto.PairingRequest, name string, at int64) string {
	t.Helper()
	sealed, sig := d.seal(t, r, name, at, d.key)
	return approvalModel(at, sealed, sig)
}

func (d ownerDevice) seal(t *testing.T, r crypto.PairingRequest, name string, at int64, signer *crypto.SigningKey) (sealed, sig []byte) {
	t.Helper()
	raw, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err = crypto.Seal([]byte(name), d.rcpts, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	sig, err = crypto.SignAgentRecord(signer, crypto.AgentRecord{KeyID: raw, ApprovedAt: at, Signing: r.Signing, Recipient: r.Recipient, Label: sealed})
	if err != nil {
		t.Fatal(err)
	}
	return sealed, sig
}

func approvalModel(at int64, sealed, sig []byte) string {
	return fmt.Sprintf(`{"approved_at":%d,"label":%q,"signature":%q}`, at, b64.EncodeToString(sealed), b64.EncodeToString(sig))
}

func (f *signedFixture) approve(t *testing.T, id, body string) answer {
	t.Helper()
	return f.ownerSends(t, "POST", pairingsPath+"/"+id+"/approve", []byte(body))
}

func (f *signedFixture) deny(t *testing.T, id string) answer {
	t.Helper()
	return f.ownerSends(t, "POST", pairingsPath+"/"+id+"/deny", nil)
}

func (f *signedFixture) pending(t *testing.T) pendingList {
	t.Helper()
	a := f.ownerSends(t, "GET", pairingsPath, nil)
	var got pendingList
	dec := json.NewDecoder(strings.NewReader(a.body))
	dec.DisallowUnknownFields()
	if a.status != 200 || dec.Decode(&got) != nil {
		t.Fatalf("the list: %d %q", a.status, a.body)
	}
	return got
}

func (f *signedFixture) agentsInTheVault(t *testing.T) ([]store.TrustedAgent, []store.AgentProblem) {
	t.Helper()
	agents, problems, err := f.st.TrustedAgents(context.Background(), f.owner.key.VerifyingKey())
	if err != nil {
		t.Fatal(err)
	}
	return agents, problems
}

// kept is the number of agent entries in the vault, with or without a record.
func (f *signedFixture) keptAgentKeys(t *testing.T) int {
	t.Helper()
	keys, err := f.st.PublicKeys(context.Background(), store.KeyAgent)
	if err != nil {
		t.Fatal(err)
	}
	return len(keys)
}

// theFixtureAgent is the agent key the fixture was made with: one entry of the
// kind agent, with no record of the owner's, as a key put in the file looks.
const theFixtureAgents = 1

func TestTheOwnerReadsTheRequestsThatWaitAndChecksThemHerself(t *testing.T) {
	f := startSigned(t, nil, nil)
	if got := f.pending(t); len(got.Pairings) != 0 || got.CodeDigits != 6 {
		t.Fatalf("an empty vault lists %+v", got)
	}
	// Nothing waiting is an empty list, never null: a reader that loops over it, or
	// takes its length, must not have to tell the two apart.
	if a := f.ownerSends(t, "GET", pairingsPath, nil); a.body != `{"code_digits":6,"pairings":[]}`+"\n" {
		t.Fatalf("an empty vault answers %q", a.body)
	}
	_, r1, sig1, _ := f.submit(t, testLabel)
	f.clock.Add(5)
	_, r2, _, _ := f.submit(t, "Second Agent")
	f.clock.Add(5)
	_, r3, _, _ := f.submit(t, "Third Agent")
	_, r4, _, _ := f.submit(t, "Fourth Agent") // this one is claimed by somebody
	_, r5, _, _ := f.submit(t, "Fifth Agent")  // and this one is answered
	raw4, _ := r4.ID()
	if _, _, err := f.srv.pairings.Claim(pairing.ID(raw4), f.now()); err != nil {
		t.Fatal(err)
	}
	raw5, _ := r5.ID()
	if err := f.srv.pairings.Deny(pairing.ID(raw5), f.now()); err != nil {
		t.Fatal(err)
	}

	list := f.pending(t)
	if len(list.Pairings) != 3 {
		t.Fatalf("%d requests are listed: %+v", len(list.Pairings), list)
	}
	for i, want := range []crypto.PairingRequest{r1, r2, r3} {
		p := list.Pairings[i]
		// What the owner's device does with each: read the request in the form the
		// agent sent it, check the agent's signature, and work out the id itself.
		b := p.Request
		model := fmt.Sprintf(`{"time":%d,"nonce":%q,"signing":%q,"recipient":%q,"label":%q,"signature":%q}`,
			b.Time, b.Nonce, b.Signing, b.Recipient, b.Label, b.Signature)
		got, sig, ok := decodePairingRequest([]byte(model))
		if !ok || got != want || len(sig) == 0 {
			t.Fatalf("request %d is not what the agent sent", i)
		}
		if err := crypto.VerifyPairingRequest(got, sig, f.now(), time.Minute); err != nil {
			t.Fatalf("request %d does not check: %v", i, err)
		}
		if id := requestID(t, got); id != p.ID {
			t.Fatalf("request %d: the vault says %s, the request is %s", i, p.ID, id)
		}
	}
	// The oldest first, with the times the vault took and forgets them.
	now := f.now().Unix()
	if list.Pairings[0].Received != now-10 || list.Pairings[1].Received != now-5 || list.Pairings[2].Received != now ||
		list.Pairings[0].Expires != now-10+600 {
		t.Fatalf("the times are %+v", list.Pairings)
	}
	if !bytes.Equal(decodeSig(t, list.Pairings[0].Request.Signature), sig1) {
		t.Fatal("the first request does not carry the agent's own signature")
	}
	for _, p := range list.Pairings {
		if p.ID == requestID(t, r4) || p.ID == requestID(t, r5) {
			t.Fatalf("a request that is being answered, or was, is listed: %+v", p)
		}
	}
}

func decodeSig(t *testing.T, s string) []byte {
	t.Helper()
	b, ok := decodeB64(s)
	if !ok {
		t.Fatalf("not base64: %q", s)
	}
	return b
}

func TestOnlyTheOwnersSignatureAnswersAPairingRequest(t *testing.T) {
	f := startSigned(t, nil, nil)
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	d := f.ownersDevice(t)
	at := f.now().Unix()
	approval := d.approvalFor(t, r, "test-agent-name", at)

	addresses := []struct {
		name, method, path string
		body               []byte
	}{
		{"the list", "GET", pairingsPath, nil},
		{"an approval", "POST", pairingsPath + "/" + id + "/approve", []byte(approval)},
		{"a denial", "POST", pairingsPath + "/" + id + "/deny", nil},
	}
	for _, addr := range addresses {
		for name, c := range map[string]struct {
			send func() answer
			want int
		}{
			// A key that is not the owner's is known and not allowed; no signature at all,
			// and a login, are not known.
			"an agent": {func() answer { return f.send(t, f.sign(t, f.agent, addr.method, apiBase+addr.path, addr.body, 0)) }, http.StatusForbidden},
			"a device": {func() answer { return f.send(t, f.sign(t, f.device, addr.method, apiBase+addr.path, addr.body, 0)) }, http.StatusForbidden},
			"nobody": {func() answer {
				return f.browse(t, browserRequest{method: addr.method, path: addr.path, body: addr.body, extra: map[string]string{"Content-Type": "application/json"}})
			}, http.StatusUnauthorized},
			"a login": {func() answer {
				return f.browse(t, browserRequest{method: addr.method, path: addr.path, body: addr.body, origin: appOrigin, cookie: strings.Repeat("A", 43)})
			}, http.StatusUnauthorized},
		} {
			if got := c.send(); got.status != c.want {
				t.Errorf("%s by %s: %d %q", addr.name, name, got.status, got.body)
			}
		}
	}
	// Nothing was answered, claimed or written.
	if st := decodeState(t, f.poll(t, id)); st.Status != "waiting" {
		t.Fatalf("the request is %+v", st)
	}
	if n := len(f.pending(t).Pairings); n != 1 {
		t.Fatalf("%d are listed", n)
	}
	if lines := f.pairingLines(t); len(lines) != 1 {
		t.Fatalf("%d lines: the refusals wrote some", len(lines))
	}
	if _, problems := f.agentsInTheVault(t); len(problems) != theFixtureAgents || f.keptAgentKeys(t) != theFixtureAgents {
		t.Fatalf("the vault holds %d agent keys", f.keptAgentKeys(t))
	}
}

func TestTheOwnerApprovesAnAgentAndItIsReadyToSignIn(t *testing.T) {
	f := startSigned(t, nil, nil)
	agent, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	raw, _ := r.ID()
	d := f.ownersDevice(t)
	at := f.now().Unix()
	sealed, sig := d.seal(t, r, "Claude Code on a test computer", at, d.key)

	got := f.approve(t, id, approvalModel(at, sealed, sig))
	st := decodeState(t, got)
	if got.status != 200 || st.ID != id || st.Status != "approved" || st.Approval != nil {
		t.Fatalf("%d %q", got.status, got.body)
	}

	// The vault keeps it, and it checks with the owner's key on the way out.
	agents, problems := f.agentsInTheVault(t)
	var kept *store.TrustedAgent
	for i := range agents {
		if agents[i].ID == store.ID(raw) {
			kept = &agents[i]
		}
	}
	if kept == nil || kept.Signing != r.Signing || kept.Recipient != r.Recipient || kept.ApprovedAt.Unix() != at || !bytes.Equal(kept.Label, sealed) || !bytes.Equal(kept.Signature, sig) {
		t.Fatalf("the vault holds %+v (and %d agents it does not trust)", agents, len(problems))
	}
	// The name is sealed: the vault cannot read it, and the owner's device can.
	if bytes.Contains(kept.Label, []byte("Claude")) {
		t.Fatal("the name is in the clear")
	}

	// It is no longer waiting, and the agent is told, with what it checks it with.
	if n := len(f.pending(t).Pairings); n != 0 {
		t.Fatalf("%d are listed", n)
	}
	ask := f.poll(t, id)
	ps := decodeState(t, ask)
	if ask.status != 200 || ps.Status != "approved" || ps.Approval == nil || ps.Approval.Owner != f.owner.key.VerifyingKey().String() {
		t.Fatalf("%d %q", ask.status, ask.body)
	}
	label, _ := decodeB64(ps.Approval.Label)
	psig, _ := decodeB64(ps.Approval.Signature)
	rec := crypto.AgentRecord{KeyID: raw, ApprovedAt: ps.Approval.ApprovedAt, Signing: r.Signing, Recipient: r.Recipient, Label: label}
	if err := crypto.VerifyAgentRecord(f.owner.key.VerifyingKey(), rec, psig); err != nil {
		t.Fatalf("what the agent was told does not check: %v", err)
	}
	// And the agent signs in with its key, under the id it knew before.
	who := f.send(t, f.sign(t, signer{id: store.ID(raw), kind: store.KeyAgent, key: agent.sk}, "GET", whoami, nil, 0))
	var wb whoamiBody
	if who.status != 200 || json.Unmarshal([]byte(who.body), &wb) != nil || wb.Kind != "agent" || wb.Key != id {
		t.Fatalf("%d %q", who.status, who.body)
	}

	// The two lines: the request came, and the owner approved it, as the owner's key,
	// naming the agent's key entry and the owner's own signed request.
	lines := f.pairingLines(t)
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	e := lines[1]
	if audit.Action(e.Action) != audit.AgentPaired || e.Result != uint8(audit.OK) || e.ActorKind != crypto.ActorOwner || store.ID(e.Actor) != f.owner.id ||
		store.ID(e.Item).String() != id || e.Request == ([crypto.AuditHashSize]byte{}) || e.Host != "" || e.Command != "" {
		t.Fatalf("the line is %+v", e)
	}
	f.requireAuditChainIsGood(t)

	// A request is answered once.
	if again := f.approve(t, id, approvalModel(at, sealed, sig)); again.status != http.StatusConflict || !strings.Contains(again.body, msgPairingAnswered) {
		t.Fatalf("approved again: %d %q", again.status, again.body)
	}
	if again := f.deny(t, id); again.status != http.StatusConflict {
		t.Fatalf("denied after approval: %d %q", again.status, again.body)
	}
	if len(f.pairingLines(t)) != 2 {
		t.Fatal("a request that was answered was answered again in the log")
	}
}

func TestAnApprovalThatIsNotTheOwnersIsRefusedAndTheRequestStaysWaiting(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	stranger := newPairAgent(t)
	other := newPairAgent(t)
	second := newSigner(t, f.st, 0x11, store.KeyOwner) // another owner entry: not the key that asks
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	at := f.now().Unix()
	raw, _ := r.ID()

	signed := func(rec crypto.AgentRecord, key *crypto.SigningKey, label []byte) string {
		sig, err := crypto.SignAgentRecord(key, rec)
		if err != nil {
			t.Fatal(err)
		}
		return approvalModel(rec.ApprovedAt, label, sig)
	}
	sealed, _ := d.seal(t, r, "test-agent-name", at, d.key)
	good := crypto.AgentRecord{KeyID: raw, ApprovedAt: at, Signing: r.Signing, Recipient: r.Recipient, Label: sealed}
	otherRequest, _ := f.request(t, other, testLabel, 0)
	// The vault holds a name to the limit that a name of a secret is held to, and
	// that limit leaves room for the recipients it allows: pad by the whole of it.
	set := settings.Default().Limits
	nameLimit := crypto.Limits{MaxPlaintext: set.MaxMetadataBytes, MaxRecipients: set.MaxRecipients}
	padded := int(nameLimit.MaxSealedSize())
	tooBig, err := crypto.Seal(make([]byte, padded), d.rcpts, crypto.Limits{MaxPlaintext: padded, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	exactly, err := crypto.Seal(make([]byte, set.MaxMetadataBytes), d.rcpts, crypto.Limits{MaxPlaintext: set.MaxMetadataBytes, MaxRecipients: 4})
	if err != nil || len(exactly) > padded {
		t.Fatalf("a name at the limit does not fit: %d > %d, %v", len(exactly), padded, err)
	}

	with := func(change func(*crypto.AgentRecord)) crypto.AgentRecord { c := good; change(&c); return c }
	goodSig, err := crypto.SignAgentRecord(d.key, good)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"the signature of a stranger":              signed(good, stranger.sk, sealed),
		"the signature of another owner entry":     signed(good, second.key, sealed),
		"a record for another agent's signing key": signed(with(func(c *crypto.AgentRecord) { c.Signing = other.sk.VerifyingKey() }), d.key, sealed),
		"a record for another agent's recipient":   signed(with(func(c *crypto.AgentRecord) { c.Recipient = other.id.Recipient() }), d.key, sealed),
		"a record for another entry":               signed(with(func(c *crypto.AgentRecord) { c.KeyID = [16]byte{9, 9, 9} }), d.key, sealed),
		"a record for another request's keys":      signed(crypto.AgentRecord{KeyID: raw, ApprovedAt: at, Signing: otherRequest.Signing, Recipient: otherRequest.Recipient, Label: sealed}, d.key, sealed),
		"a record of another time": func() string {
			// Signed for one second and sent with another: the time is part of the record.
			sig, err := crypto.SignAgentRecord(d.key, with(func(c *crypto.AgentRecord) { c.ApprovedAt = at + 1 }))
			if err != nil {
				t.Fatal(err)
			}
			return approvalModel(at, sealed, sig)
		}(),
		"a label that is not the one signed": signed(good, d.key, append(append([]byte(nil), sealed...), 0)),
		"a label in the clear":               approvalModel(at, []byte("test-value-not-a-real-secret"), goodSig),
		"a label that is too large":          signed(with(func(c *crypto.AgentRecord) { c.Label = tooBig }), d.key, tooBig),
	}
	for name, body := range cases {
		linesBefore := len(f.pairingLines(t))
		got := f.approve(t, id, body)
		if got.status != http.StatusBadRequest || !strings.Contains(got.body, msgNotApproval) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
		// Whatever was refused, the request is where it was, and can be answered.
		if st := decodeState(t, f.poll(t, id)); st.Status != "waiting" {
			t.Errorf("%s: the request is %+v", name, st)
		}
		if n := len(f.pending(t).Pairings); n != 1 {
			t.Errorf("%s: %d are listed", name, n)
		}
		if f.keptAgentKeys(t) != theFixtureAgents {
			t.Errorf("%s: an agent was kept", name)
		}
		// The line that said it was approved is followed by the one that says it was not.
		lines := f.pairingLines(t)
		if n := len(lines); n != linesBefore+2 || lines[n-2].Result != uint8(audit.OK) || lines[n-1].Result != uint8(audit.Failed) {
			t.Errorf("%s: %d lines were written: %+v", name, n-linesBefore, lines[linesBefore:])
		}
	}
	// The control: the right record is taken, after all those.
	if got := f.approve(t, id, signed(good, d.key, sealed)); got.status != 200 {
		t.Fatalf("the good approval: %d %q", got.status, got.body)
	}
}

func TestAnAgentNameAtTheLimitIsTaken(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r, _, _ := f.submit(t, testLabel)
	at := f.now().Unix()
	// The longest name the vault's limits allow, sealed to two recipients: the size
	// that the limits leave room for is set by the settings, not by a number of the
	// handler's own.
	set := settings.Default().Limits
	raw, _ := r.ID()
	longest, err := crypto.Seal(make([]byte, set.MaxMetadataBytes), d.rcpts, crypto.Limits{MaxPlaintext: set.MaxMetadataBytes, MaxRecipients: 4})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignAgentRecord(d.key, crypto.AgentRecord{KeyID: raw, ApprovedAt: at, Signing: r.Signing, Recipient: r.Recipient, Label: longest})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.approve(t, requestID(t, r), approvalModel(at, longest, sig)); got.status != 200 {
		t.Fatalf("a name at the limit: %d %q", got.status, got.body)
	}
	if a, _ := f.agentsInTheVault(t); len(a) != 1 || !bytes.Equal(a[0].Label, longest) {
		t.Fatalf("the vault holds %d agents", len(a))
	}
}

func TestAnApprovalThatIsNotInItsFormIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	at := f.now().Unix()
	sealed, sig := d.seal(t, r, "test-agent-name", at, d.key)
	good := approvalModel(at, sealed, sig)
	lines := len(f.entries(t))
	// A character of the other base64 alphabet, in place of the first one.
	text := b64.EncodeToString(sealed)
	std := "+" + text[1:]

	cases := map[string]string{
		"nothing":                       "",
		"an empty object":               "{}",
		"plain text":                    "test-value-not-a-real-secret",
		"a space":                       strings.Replace(good, `"label":`, `"label": `, 1),
		"a line break":                  good + "\n",
		"a second object":               good + good,
		"an id of its own":              mustReplace(t, good, `{"approved_at"`, `{"key_id":"00112233445566778899aabbccddeeff","approved_at"`),
		"keys of its own":               mustReplace(t, good, `,"signature"`, fmt.Sprintf(`,"signing":%q,"signature"`, r.Signing.String())),
		"another order":                 fmt.Sprintf(`{"label":%q,"approved_at":%d,"signature":%q}`, b64.EncodeToString(sealed), at, b64.EncodeToString(sig)),
		"a repeated field":              mustReplace(t, good, `{"approved_at"`, `{"approved_at":1,"approved_at"`),
		"a time as text":                mustReplace(t, good, fmt.Sprintf(`"approved_at":%d`, at), fmt.Sprintf(`"approved_at":"%d"`, at)),
		"a time with a fraction":        mustReplace(t, good, fmt.Sprintf(`"approved_at":%d`, at), fmt.Sprintf(`"approved_at":%d.5`, at)),
		"no label":                      fmt.Sprintf(`{"approved_at":%d,"label":"","signature":%q}`, at, b64.EncodeToString(sig)),
		"no signature":                  fmt.Sprintf(`{"approved_at":%d,"label":%q,"signature":""}`, at, b64.EncodeToString(sealed)),
		"a padded label":                mustReplace(t, good, b64.EncodeToString(sealed)+`"`, b64.EncodeToString(sealed)+`="`),
		"a label in the other alphabet": mustReplace(t, good, `"label":"`+text+`"`, `"label":"`+std+`"`),
	}
	for name, body := range cases {
		got := f.approve(t, id, body)
		if got.status != http.StatusBadRequest || !strings.Contains(got.body, msgBadApproval) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	if n := len(f.entries(t)); n != lines {
		t.Fatalf("%d lines were written for bodies that are not in their form", n-lines)
	}
	if st := decodeState(t, f.poll(t, id)); st.Status != "waiting" {
		t.Fatalf("the request is %+v", st)
	}
	// Not claimed either: it can be claimed by the owner right away.
	if got := f.approve(t, id, good); got.status != 200 {
		t.Fatalf("the good approval: %d %q", got.status, got.body)
	}
}

func TestAnApprovalDatedAwayFromTheClockIsRefused(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	now := f.now().Unix()
	for name, at := range map[string]int64{
		"an hour ago": now - 3600, "an hour ahead": now + 3600, "just past the skew behind": now - 61, "just past the skew ahead": now + 61,
		"the start of time": 1, "far ahead": 1 << 60, "the largest number": 1<<63 - 1,
	} {
		if got := f.approve(t, id, d.approvalFor(t, r, "test-agent-name", at)); got.status != http.StatusBadRequest || !strings.Contains(got.body, msgApprovalTime) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	// The edges are inside (a request is answered once, so each has its own).
	for name, at := range map[string]int64{"the edge behind": now - 60, "the edge ahead": now + 60} {
		_, edge, _, _ := f.submit(t, testLabel)
		if got := f.approve(t, requestID(t, edge), d.approvalFor(t, edge, "test-agent-name", at)); got.status != 200 {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
}

func TestARequestThatIsNotThereOrNotWaitingCannotBeApproved(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	good := d.approvalFor(t, r, "test-agent-name", f.now().Unix())
	lines := len(f.entries(t))

	for name, path := range map[string]string{
		"an id that is not kept": strings.Repeat("ab", 16), "not an id": "zzz", "the zero id": strings.Repeat("00", 16), "capitals": strings.ToUpper(id),
	} {
		got := f.ownerSends(t, "POST", pairingsPath+"/"+path+"/approve", []byte(good))
		if got.status != http.StatusNotFound || !strings.Contains(got.body, msgNoSuchPairing) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	// One that somebody is answering, and one that was denied.
	raw, _ := r.ID()
	_, lease, err := f.srv.pairings.Claim(pairing.ID(raw), f.now())
	if err != nil {
		t.Fatal(err)
	}
	if got := f.approve(t, id, good); got.status != http.StatusConflict || !strings.Contains(got.body, msgPairingAnswered) {
		t.Errorf("a request being answered: %d %q", got.status, got.body)
	}
	if got := f.deny(t, id); got.status != http.StatusConflict {
		t.Errorf("a request being answered, denied: %d %q", got.status, got.body)
	}
	if err := f.srv.pairings.Release(lease, f.now()); err != nil {
		t.Fatal(err)
	}
	if got := f.deny(t, id); got.status != 200 {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if got := f.approve(t, id, good); got.status != http.StatusConflict {
		t.Errorf("a request that was denied: %d %q", got.status, got.body)
	}
	if n := len(f.entries(t)); n != lines+1 { // the denial's own line
		t.Errorf("%d lines were written", n-lines)
	}
	if f.keptAgentKeys(t) != theFixtureAgents {
		t.Error("an agent was kept")
	}
}

func TestTheOwnerDeniesARequestAndItsPlaceIsFree(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxPending = 1 }, nil)
	_, r, sig, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	// The one place is taken.
	if _, _, _, a := f.submit(t, "Another Agent"); a.status != http.StatusServiceUnavailable {
		t.Fatalf("a second request with no room: %d %q", a.status, a.body)
	}

	got := f.deny(t, id)
	st := decodeState(t, got)
	if got.status != 200 || st.ID != id || st.Status != "denied" || st.Approval != nil {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if ps := decodeState(t, f.poll(t, id)); ps.Status != "denied" {
		t.Fatalf("the agent is told %+v", ps)
	}
	if n := len(f.pending(t).Pairings); n != 0 {
		t.Fatalf("%d are listed", n)
	}
	lines := f.pairingLines(t)
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	if e := lines[1]; audit.Action(e.Action) != audit.AgentPaired || e.Result != uint8(audit.Denied) || e.ActorKind != crypto.ActorOwner ||
		store.ID(e.Actor) != f.owner.id || store.ID(e.Item).String() != id || e.Request == ([crypto.AuditHashSize]byte{}) {
		t.Fatalf("the line is %+v", e)
	}
	f.requireAuditChainIsGood(t)
	if f.keptAgentKeys(t) != theFixtureAgents {
		t.Fatal("an agent was kept")
	}

	// It took no place once it was answered, so the next request is kept...
	_, _, _, next := f.submit(t, "Another Agent")
	if next.status != http.StatusCreated {
		t.Fatalf("a request after the denial: %d %q", next.status, next.body)
	}
	// ...and the one that was denied, sent again as it was, is still denied.
	again := f.post(t, modelBody(r, sig))
	if again.status != 200 || decodeState(t, again).Status != "denied" {
		t.Fatalf("a denied request sent again: %d %q", again.status, again.body)
	}
	// It is answered once.
	if second := f.deny(t, id); second.status != http.StatusConflict {
		t.Fatalf("denied twice: %d %q", second.status, second.body)
	}
	if got := f.ownerSends(t, "POST", pairingsPath+"/"+strings.Repeat("ab", 16)+"/deny", nil); got.status != 404 {
		t.Fatalf("a request that is not kept: %d %q", got.status, got.body)
	}
	if got := f.ownerSends(t, "POST", pairingsPath+"/"+requestID(t, r)+"/deny", []byte("{}")); got.status != 400 || !strings.Contains(got.body, msgTakesNoBody) {
		t.Fatalf("a body: %d %q", got.status, got.body)
	}
}

func TestNothingIsAnsweredWhenTheLineCannotBeWritten(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r1, _, _ := f.submit(t, testLabel)
	_, r2, _, _ := f.submit(t, "Another Agent")
	id1, id2 := requestID(t, r1), requestID(t, r2)
	// Somebody who holds the file changes an entry: the log no longer checks out.
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test
	if _, err := db.Exec(`UPDATE audit_entries SET result = result + 1 WHERE seq = (SELECT MAX(seq) FROM audit_entries)`); err != nil {
		t.Fatal(err)
	}
	if got := f.approve(t, id1, d.approvalFor(t, r1, "test-agent-name", f.now().Unix())); got.status != http.StatusServiceUnavailable || !strings.Contains(got.body, msgNoAuditLog) {
		t.Fatalf("an approval with a log that cannot be written: %d %q", got.status, got.body)
	}
	if got := f.deny(t, id2); got.status != http.StatusServiceUnavailable || !strings.Contains(got.body, msgNoAuditLog) {
		t.Fatalf("a denial with a log that cannot be written: %d %q", got.status, got.body)
	}
	// Both are where they were, and not stuck: the claim was given back.
	for _, id := range []string{id1, id2} {
		if st := decodeState(t, f.poll(t, id)); st.Status != "waiting" {
			t.Fatalf("a request is %+v", st)
		}
	}
	if n := len(f.pending(t).Pairings); n != 2 {
		t.Fatalf("%d are listed", n)
	}
	if f.keptAgentKeys(t) != theFixtureAgents {
		t.Fatal("an agent was kept without its line")
	}
}

func TestAnAgentThatIsKeptAlreadyCannotBeApprovedAgainUnderAnotherRequest(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	a, r1, _, _ := f.submit(t, testLabel)
	if got := f.approve(t, requestID(t, r1), d.approvalFor(t, r1, "test-agent-name", f.now().Unix())); got.status != 200 {
		t.Fatalf("%d %q", got.status, got.body)
	}
	// The same agent asks again with a new nonce: a request of its own, the same keys.
	r2, sig2 := f.request(t, a, testLabel, 0)
	if got := f.post(t, modelBody(r2, sig2)); got.status != 201 {
		t.Fatalf("%d %q", got.status, got.body)
	}
	got := f.approve(t, requestID(t, r2), d.approvalFor(t, r2, "test-agent-name", f.now().Unix()))
	if got.status != http.StatusConflict || !strings.Contains(got.body, msgAgentKnown) {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if st := decodeState(t, f.poll(t, requestID(t, r2))); st.Status != "waiting" {
		t.Fatalf("the second request is %+v", st)
	}
	if agents, _ := f.agentsInTheVault(t); len(agents) != 1 {
		t.Fatalf("%d agents", len(agents))
	}
	// The owner's way out is to deny it.
	if got := f.deny(t, requestID(t, r2)); got.status != 200 {
		t.Fatalf("%d %q", got.status, got.body)
	}
}

// An entry that holds the id of the request with other keys is somebody else's: the
// vault's "it exists" is not taken for the owner's approval of this request.
func TestAnEntryThatHoldsTheRequestsIdWithOtherKeysIsNotTakenForItsApproval(t *testing.T) {
	for name, keep := range map[string]func(r crypto.PairingRequest, o pairAgent) (crypto.VerifyingKey, crypto.Recipient){
		"both keys are another's": func(_ crypto.PairingRequest, o pairAgent) (crypto.VerifyingKey, crypto.Recipient) {
			return o.sk.VerifyingKey(), o.id.Recipient()
		},
		"the signing key is the same": func(r crypto.PairingRequest, o pairAgent) (crypto.VerifyingKey, crypto.Recipient) {
			return r.Signing, o.id.Recipient()
		},
		"the recipient key is the same": func(r crypto.PairingRequest, o pairAgent) (crypto.VerifyingKey, crypto.Recipient) {
			return o.sk.VerifyingKey(), r.Recipient
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := startSigned(t, nil, nil)
			d := f.ownersDevice(t)
			_, r, _, _ := f.submit(t, testLabel)
			raw, _ := r.ID()
			other := newPairAgent(t)
			signing, recipient := keep(r, other)
			sealed, _ := d.seal(t, r, "test-agent-name", f.now().Unix(), d.key)
			at := f.now()
			sig, err := crypto.SignAgentRecord(d.key, crypto.AgentRecord{KeyID: raw, ApprovedAt: at.Unix(), Signing: signing, Recipient: recipient, Label: sealed})
			if err != nil {
				t.Fatal(err)
			}
			na := store.NewAgent{ID: store.ID(raw), Signing: signing, Recipient: recipient, ApprovedAt: at, Label: sealed, Signature: sig}
			lim := crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4}
			if err := f.st.AddAgent(context.Background(), d.key.VerifyingKey(), na, lim); err != nil {
				t.Fatal(err)
			}
			got := f.approve(t, requestID(t, r), d.approvalFor(t, r, "test-agent-name", f.now().Unix()))
			if got.status != http.StatusConflict || !strings.Contains(got.body, msgAgentKnown) {
				t.Fatalf("%d %q", got.status, got.body)
			}
			if st := decodeState(t, f.poll(t, requestID(t, r))); st.Status != "waiting" {
				t.Fatalf("the request is %+v", st)
			}
			agents, _ := f.agentsInTheVault(t)
			if len(agents) != 1 || agents[0].Signing != signing || agents[0].Recipient != recipient {
				t.Fatalf("the vault holds %+v", agents)
			}
		})
	}
}

func TestAnApprovalThatAlreadyHappenedIsNotLostWhenTheBookMissedIt(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	_, r, _, _ := f.submit(t, testLabel)
	id := requestID(t, r)
	raw, _ := r.ID()
	at := f.now().Unix()
	// The agent is in the vault: an approval whose claim ran out before the book was
	// told. The owner approves again.
	f.approveInTheVault(t, r, false)
	got := f.approve(t, id, d.approvalFor(t, r, "test-agent-name", at))
	if got.status != 200 || decodeState(t, got).Status != "approved" {
		t.Fatalf("%d %q", got.status, got.body)
	}
	if e, err := f.srv.pairings.Get(pairing.ID(raw), f.now()); err != nil || e.Status != pairing.Approved {
		t.Fatalf("the book says %+v, %v", e, err)
	}
	if agents, _ := f.agentsInTheVault(t); len(agents) != 1 {
		t.Fatalf("%d agents", len(agents))
	}
}

// Requests that answer one request at once: one of them gets it. Approvals and
// denials race, each signed as its own, and the vault ends in a state that agrees
// with what the agent is told.
func TestAnswersThatArriveTogetherGiveTheRequestOneAnswer(t *testing.T) {
	f := startSigned(t, func(s *settings.Settings) { s.Pairing.MaxNewRequests = 1000 }, nil)
	d := f.ownersDevice(t)
	for round := range 6 {
		_, r, _, a := f.submit(t, testLabel)
		if a.status != 201 {
			t.Fatalf("%d %q", a.status, a.body)
		}
		id := requestID(t, r)
		at := f.now().Unix()
		var approvals, denials, refusals atomic.Int64
		var wg sync.WaitGroup
		for range 3 {
			body := d.approvalFor(t, r, "test-agent-name", at)
			req := f.sign(t, f.owner, "POST", apiBase+pairingsPath+"/"+id+"/approve", []byte(body), 0)
			wg.Go(func() { count(t, f, req, &approvals, &refusals) })
			del := f.sign(t, f.owner, "POST", apiBase+pairingsPath+"/"+id+"/deny", nil, 0)
			wg.Go(func() { count(t, f, del, &denials, &refusals) })
		}
		wg.Wait()
		if approvals.Load()+denials.Load() != 1 || refusals.Load() != 5 {
			t.Fatalf("round %d: %d approvals, %d denials, %d refusals", round, approvals.Load(), denials.Load(), refusals.Load())
		}
		st := decodeState(t, f.poll(t, id))
		want := "denied"
		if approvals.Load() == 1 {
			want = "approved"
		}
		if st.Status != want {
			t.Fatalf("round %d: the agent is told %q, the owner's answer was %q", round, st.Status, want)
		}
		raw, _ := r.ID()
		_, err := f.st.TrustedAgent(context.Background(), f.owner.key.VerifyingKey(), store.ID(raw))
		if (err == nil) != (want == "approved") {
			t.Fatalf("round %d: the vault says %v and the agent was told %q", round, err, want)
		}
	}
	f.requireAuditChainIsGood(t)
}

func count(t *testing.T, f *signedFixture, r *signedRequest, won, refused *atomic.Int64) {
	a, err := f.sendE(r)
	if err != nil {
		t.Error(err)
		return
	}
	switch a.status {
	case 200:
		won.Add(1)
	case http.StatusConflict:
		refused.Add(1)
	default:
		t.Errorf("status %d %q", a.status, a.body)
	}
}

func TestNothingOfAnApprovalIsLogged(t *testing.T) {
	f := startSigned(t, nil, nil)
	d := f.ownersDevice(t)
	label := "test-agent-label-not-for-the-log"
	_, r, _, _ := f.submit(t, label)
	f.approve(t, requestID(t, r), d.approvalFor(t, r, "test-agent-name-not-for-the-log", f.now().Unix()))
	logs := f.logs.String()
	for name, text := range map[string]string{"the label": label, "the name": "test-agent-name-not-for-the-log", "the key": r.Signing.String()[:60]} {
		if strings.Contains(logs, text) {
			t.Errorf("the log holds %s", name)
		}
	}
	for _, e := range f.pairingLines(t) {
		if e.Host != "" || e.Command != "" {
			t.Errorf("%+v", e)
		}
	}
}

func TestTheRefusalsOfAnApprovalAreToldApart(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		msg    string
	}{
		{store.ErrUnsigned, 400, msgNotApproval},
		{store.ErrBadSignature, 400, msgNotApproval},
		{fmt.Errorf("%w (%w)", store.ErrBadSignature, crypto.ErrBadSignature), 400, msgNotApproval},
		{store.ErrInvalid, 400, msgNotApproval},
		{store.ErrExists, 409, msgAgentKnown},
		{store.ErrCorrupt, 500, msgInternalError},
		{context.Canceled, 500, msgInternalError},
	} {
		if status, msg := approvalRefusal(c.err); status != c.status || msg != c.msg {
			t.Errorf("%v: %d %q", c.err, status, msg)
		}
	}
}
