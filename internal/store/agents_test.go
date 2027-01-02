package store

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// labelLimits are the limits the sealed name of an agent is held to in these tests.
var labelLimits = crypto.Limits{MaxPlaintext: 200, MaxRecipients: 4}

// agentTime is when the first test agent was approved.
var agentTime = time.Unix(1_700_000_100, 0).UTC()

// agentKit is an agent that was approved by the owner of a set-up vault: the
// agent's own keys, and everything the owner's device hands to the store.
type agentKit struct {
	agent NewAgent
	// id holds the agent's private key, so that a test can also play the agent.
	identity *crypto.Identity
	signing  *crypto.SigningKey
}

// sealLabel seals a fake agent name to the owner and the recovery key, as the
// owner's device does.
func (g *glass) sealLabel(t *testing.T, text string) []byte {
	t.Helper()
	sealed, err := crypto.Seal([]byte(text), []crypto.Recipient{g.owner.Recipient(), g.recovery.Recipient()}, labelLimits)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// approve makes an agent with keys of its own and has the owner sign it.
func (g *glass) approve(t *testing.T, id byte, label string, at time.Time) agentKit {
	t.Helper()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	ident, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sk.Destroy(); ident.Destroy() })
	a := NewAgent{ID: testID(id), Signing: sk.VerifyingKey(), Recipient: ident.Recipient(), ApprovedAt: at, Label: g.sealLabel(t, label)}
	g.sign(t, &a)
	return agentKit{agent: a, identity: ident, signing: sk}
}

// sign signs the agent's record with the owner's key and stores the signature in
// a. A test that changes a field signs it again with this.
func (g *glass) sign(t *testing.T, a *NewAgent) {
	t.Helper()
	a.Signature = g.signAs(t, g.signing, *a)
}

func (g *glass) signAs(t *testing.T, key *crypto.SigningKey, a NewAgent) []byte {
	t.Helper()
	sig, err := crypto.SignAgentRecord(key, a.record())
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (g *glass) addAgent(t *testing.T, s *Store, a NewAgent) error {
	t.Helper()
	return s.AddAgent(context.Background(), g.su.OwnerSigning, a, labelLimits)
}

func (g *glass) mustAddAgent(t *testing.T, s *Store, a NewAgent) {
	t.Helper()
	if err := g.addAgent(t, s, a); err != nil {
		t.Fatal(err)
	}
}

func (g *glass) trustedAgent(s *Store, id ID) (TrustedAgent, error) {
	return s.TrustedAgent(context.Background(), g.su.OwnerSigning, id)
}

// noAgent fails if the vault holds any agent key or any record of one: what a
// refused approval must leave behind.
func noAgent(t *testing.T, s *Store, what string) {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM public_keys WHERE kind = ?`, int(KeyAgent)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if r := tableCount(t, s, "agent_records"); n != 0 || r != 0 {
		t.Fatalf("%s: %d agent keys and %d agent records were stored", what, n, r)
	}
}

func TestAnApprovedAgentIsKeptAndComesBackChecked(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, kit.agent)

	got, err := g.trustedAgent(s, kit.agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != kit.agent.ID || got.Signing != kit.agent.Signing || got.Recipient != kit.agent.Recipient || !got.ApprovedAt.Equal(agentTime) || !bytes.Equal(got.Label, kit.agent.Label) {
		t.Fatalf("what came back is not what went in: %+v", got)
	}
	// The label opens with the owner's key and with the recovery key, and is the
	// name that was sealed.
	for _, id := range []*crypto.Identity{g.owner, g.recovery} {
		plain, err := crypto.Open(got.Label, id, labelLimits)
		if err != nil || string(plain) != "test-agent-name-one" {
			t.Fatalf("the label does not open: %q, %v", plain, err)
		}
	}
	// And the agent's two keys are in the list of keys too, as an agent's.
	key, err := s.PublicKey(context.Background(), kit.agent.ID)
	if err != nil || key.Kind != KeyAgent || key.Signing != kit.agent.Signing || key.Recipient != kit.agent.Recipient || !key.AddedAt.Equal(agentTime) {
		t.Fatalf("the entry in the list of keys is %+v, %v", key, err)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(problems) != 0 || len(agents) != 1 || agents[0].ID != kit.agent.ID {
		t.Fatalf("the list is %v, %v, %v", agents, problems, err)
	}
	// Both reads hand back the owner's signature as it was stored, and it checks
	// again on its own, from what came back and the owner's key: that is what an
	// agent that is told it was approved does with it.
	for name, a := range map[string]TrustedAgent{"one": got, "the list": agents[0]} {
		if !bytes.Equal(a.Signature, kit.agent.Signature) {
			t.Errorf("%s: the signature that came back is not the one that went in", name)
		}
		rec := crypto.AgentRecord{KeyID: a.ID, ApprovedAt: a.ApprovedAt.Unix(), Signing: a.Signing, Recipient: a.Recipient, Label: a.Label}
		if err := crypto.VerifyAgentRecord(g.su.OwnerSigning, rec, a.Signature); err != nil {
			t.Errorf("%s: the signature that came back does not check: %v", name, err)
		}
	}
}

func TestASignatureThatWasChangedInTheFileIsRefusedNotHandedBack(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 41, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, kit.agent)
	bad := append([]byte(nil), kit.agent.Signature...)
	bad[1000] ^= 0xff
	if _, err := s.db.Exec(`UPDATE agent_records SET signature = ? WHERE key_id = ?`, bad, kit.agent.ID[:]); err != nil {
		t.Fatal(err)
	}
	if a, err := g.trustedAgent(s, kit.agent.ID); !errors.Is(err, ErrBadSignature) || len(a.Signature) != 0 {
		t.Fatalf("a damaged signature was returned: %v, %d bytes", err, len(a.Signature))
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(agents) != 0 || len(problems) != 1 || !errors.Is(problems[0].Err, ErrBadSignature) {
		t.Fatalf("the list is %v, %v, %v", agents, problems, err)
	}
}

func TestAnAgentTheOwnerDidNotApproveIsRefusedAndNothingIsKept(t *testing.T) {
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)

	cases := map[string]struct {
		change func(g *glass, a *NewAgent)
		want   error
	}{
		"no entry id":            {func(g *glass, a *NewAgent) { a.ID = ID{} }, ErrInvalid},
		"no signing key":         {func(g *glass, a *NewAgent) { a.Signing = crypto.VerifyingKey{} }, ErrInvalid},
		"no recipient":           {func(g *glass, a *NewAgent) { a.Recipient = crypto.Recipient{} }, ErrInvalid},
		"no time":                {func(g *glass, a *NewAgent) { a.ApprovedAt = time.Time{} }, ErrInvalid},
		"a time before 1970":     {func(g *glass, a *NewAgent) { a.ApprovedAt = time.Unix(-5, 0) }, ErrInvalid},
		"the very start of 1970": {func(g *glass, a *NewAgent) { a.ApprovedAt = time.Unix(0, 0) }, ErrInvalid},
		"no label":               {func(g *glass, a *NewAgent) { a.Label = nil }, ErrInvalid},
		"a label in the clear": {func(g *glass, a *NewAgent) {
			a.Label = []byte("test-agent-name-in-the-clear")
		}, ErrInvalid},
		"a label that is too large": {func(g *glass, a *NewAgent) {
			big := crypto.Limits{MaxPlaintext: 1 << 20, MaxRecipients: 4}
			sealed, err := crypto.Seal(make([]byte, 256<<10), []crypto.Recipient{g.owner.Recipient(), g.recovery.Recipient()}, big)
			if err != nil {
				t.Fatal(err)
			}
			a.Label = sealed
		}, ErrInvalid},
		"the owner's own signing key": {func(g *glass, a *NewAgent) { a.Signing = g.su.OwnerSigning }, ErrInvalid},
		"no signature":                {func(g *glass, a *NewAgent) { a.Signature = nil }, ErrUnsigned},
		"an empty signature":          {func(g *glass, a *NewAgent) { a.Signature = []byte{} }, ErrUnsigned},
		"signed by another key":       {func(g *glass, a *NewAgent) { a.Signature = g.signAs(t, stranger, *a) }, ErrBadSignature},
		"signed by the agent itself": {func(g *glass, a *NewAgent) {
			sk, err := crypto.NewSigningKey()
			if err != nil {
				t.Fatal(err)
			}
			defer sk.Destroy()
			a.Signing = sk.VerifyingKey()
			a.Signature = g.signAs(t, sk, *a)
		}, ErrBadSignature},
		"signed for another entry": {func(g *glass, a *NewAgent) { s := *a; s.ID = testID(99); a.Signature = g.signAs(t, g.signing, s) }, ErrBadSignature},
		"signed for another time": {func(g *glass, a *NewAgent) {
			s := *a
			s.ApprovedAt = s.ApprovedAt.Add(time.Second)
			a.Signature = g.signAs(t, g.signing, s)
		}, ErrBadSignature},
		"signed for another label": {func(g *glass, a *NewAgent) {
			s := *a
			s.Label = g.sealLabel(t, "test-other")
			a.Signature = g.signAs(t, g.signing, s)
		}, ErrBadSignature},
		"signed for another recipient": {func(g *glass, a *NewAgent) {
			s := *a
			s.Recipient = anotherRecipient(t)
			a.Signature = g.signAs(t, g.signing, s)
		}, ErrBadSignature},
		"signed for another signing key": {func(g *glass, a *NewAgent) {
			sk, err := crypto.NewSigningKey()
			if err != nil {
				t.Fatal(err)
			}
			defer sk.Destroy()
			s := *a
			s.Signing = sk.VerifyingKey()
			a.Signature = g.signAs(t, g.signing, s)
		}, ErrBadSignature},
		"a signature cut short":      {func(g *glass, a *NewAgent) { a.Signature = a.Signature[:len(a.Signature)-1] }, ErrBadSignature},
		"a signature bit changed":    {func(g *glass, a *NewAgent) { a.Signature = flip(a.Signature, 1000) }, ErrBadSignature},
		"a signature header changed": {func(g *glass, a *NewAgent) { a.Signature = flip(a.Signature, 0) }, ErrBadSignature},
		"a signature for something else": {func(g *glass, a *NewAgent) {
			a.Signature = mustSignText(t, g.signing, "test-message-not-a-real-record")
		}, ErrBadSignature},
		"the time changed after signing":      {func(g *glass, a *NewAgent) { a.ApprovedAt = a.ApprovedAt.Add(time.Hour) }, ErrBadSignature},
		"the label changed after signing":     {func(g *glass, a *NewAgent) { a.Label = g.sealLabel(t, "test-agent-name-two") }, ErrBadSignature},
		"the recipient changed after signing": {func(g *glass, a *NewAgent) { a.Recipient = anotherRecipient(t) }, ErrBadSignature},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s, g := readyVault(t)
			kit := g.approve(t, 40, "test-agent-name-one", agentTime)
			a := kit.agent
			c.change(g, &a)
			err := g.addAgent(t, s, a)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			noAgent(t, s, name)
		})
	}

	// And the owner's key that the caller supplies must exist at all.
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	if err := s.AddAgent(context.Background(), crypto.VerifyingKey{}, kit.agent, labelLimits); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no owner key: got %v", err)
	}
	// Another owner's key does not check the signature, so a vault that was given
	// the wrong owner key refuses the owner's own agent.
	if err := s.AddAgent(context.Background(), stranger.VerifyingKey(), kit.agent, labelLimits); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("another owner's key: got %v", err)
	}
	noAgent(t, s, "a wrong owner key")
}

func TestAnAgentThatIsStoredAlreadyIsRefusedWhole(t *testing.T) {
	s, g := readyVault(t)
	first := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, first.agent)
	keys, records := tableCount(t, s, "public_keys"), tableCount(t, s, "agent_records")

	twin := func(change func(a *NewAgent)) NewAgent {
		other := g.approve(t, 41, "test-agent-name-two", agentTime.Add(time.Minute))
		a := other.agent
		change(&a)
		g.sign(t, &a)
		return a
	}
	for name, a := range map[string]NewAgent{
		"the same entry id":         twin(func(a *NewAgent) { a.ID = first.agent.ID }),
		"the same signing key":      twin(func(a *NewAgent) { a.Signing = first.agent.Signing }),
		"the same recipient":        twin(func(a *NewAgent) { a.Recipient = first.agent.Recipient }),
		"the recovery key":          twin(func(a *NewAgent) { a.Recipient = g.su.RecoveryRecipient }),
		"the owner's entry id":      twin(func(a *NewAgent) { a.ID = g.su.OwnerID }),
		"the owner's own recipient": twin(func(a *NewAgent) { a.Recipient = g.su.OwnerRecipient }),
	} {
		if err := g.addAgent(t, s, a); !errors.Is(err, ErrExists) {
			t.Errorf("%s: got %v, want ErrExists", name, err)
		}
		if k, r := tableCount(t, s, "public_keys"), tableCount(t, s, "agent_records"); k != keys || r != records {
			t.Fatalf("%s: the vault now holds %d keys and %d records, it held %d and %d", name, k, r, keys, records)
		}
	}
	// The same agent approved twice is refused too, and the first is untouched.
	if err := g.addAgent(t, s, first.agent); !errors.Is(err, ErrExists) {
		t.Fatalf("the same agent twice: got %v", err)
	}
	if got, err := g.trustedAgent(s, first.agent.ID); err != nil || !bytes.Equal(got.Label, first.agent.Label) {
		t.Fatalf("the first agent changed: %v", err)
	}
}

// A key and its record are one transaction: if the record cannot be written, the
// key is not left in the list as an agent nobody approved.
func TestAnAgentAndItsRecordAreKeptTogether(t *testing.T) {
	s, g := readyVault(t)
	tamper(t, s, `CREATE TRIGGER no_records BEFORE INSERT ON agent_records BEGIN SELECT RAISE(ABORT, 'no'); END`)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	if err := g.addAgent(t, s, kit.agent); err == nil {
		t.Fatal("the record could not be written, and the agent was kept")
	}
	noAgent(t, s, "a record that could not be written")
}

func TestACancelledApprovalKeepsNothing(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.AddAgent(ctx, g.su.OwnerSigning, kit.agent, labelLimits); err == nil {
		t.Fatal("a cancelled context was not noticed")
	}
	noAgent(t, s, "a cancelled approval")
}

func TestTwoWritersApprovingOneAgentHaveOneWinner(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	const writers = 8
	results := make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = g.addAgent(t, s, kit.agent)
		}()
	}
	wg.Wait()
	wins := 0
	for _, err := range results {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, ErrExists):
			t.Errorf("a loser got %v, want ErrExists", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d writers won, want 1", wins)
	}
	if n := tableCount(t, s, "agent_records"); n != 1 {
		t.Fatalf("%d records", n)
	}
}

func TestOnlyAnAgentIsAnAgent(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, kit.agent)
	for name, id := range map[string]ID{
		"the owner":           g.su.OwnerID,
		"the recovery key":    g.su.RecoveryID,
		"the break-glass key": g.su.BreakGlassID,
		"an id nobody has":    testID(200),
		"an id of all zeros":  {},
	} {
		if _, err := g.trustedAgent(s, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", name, err)
		}
	}
	if _, err := s.TrustedAgent(context.Background(), crypto.VerifyingKey{}, kit.agent.ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("no owner key: got %v", err)
	}
	if _, _, err := s.TrustedAgents(context.Background(), crypto.VerifyingKey{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no owner key, listing: got %v", err)
	}
	// The owner's own entry, or the recovery key, is not listed as an agent either.
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(agents) != 1 || len(problems) != 0 {
		t.Fatalf("the list holds %d agents and %d problems (%v), want 1 and 0", len(agents), len(problems), err)
	}
}

// What the server can do with the file: it can add a key of its own as an agent,
// and nothing vouches for it.
func TestAnAgentKeyThatSomebodyAddedToTheFileIsNotTrusted(t *testing.T) {
	s, g := readyVault(t)
	real := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, real.agent)

	vk, rc, _ := newTestKeys(t)
	planted := testID(66)
	if err := s.AddPublicKey(context.Background(), PublicKey{ID: planted, Kind: KeyAgent, Signing: vk, Recipient: rc, AddedAt: agentTime}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.trustedAgent(s, planted); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("a planted agent key: got %v, want ErrUnsigned", err)
	}
	// The real agent is still good, and the list shows both: the planted key as a
	// problem and not as nothing.
	if _, err := g.trustedAgent(s, real.agent.ID); err != nil {
		t.Fatal(err)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(agents) != 1 || agents[0].ID != real.agent.ID {
		t.Fatalf("the agents are %v (%v)", agents, err)
	}
	if len(problems) != 1 || problems[0].ID != planted || !errors.Is(problems[0].Err, ErrUnsigned) {
		t.Fatalf("the problems are %+v", problems)
	}
}

// The server's plainest attacks on an approved agent, each refused when read.
func TestWhatSomebodyWithTheFileChangesInAnApprovedAgentIsRefused(t *testing.T) {
	attackerRecipient := anotherRecipient(t)
	attackerVK, _, _ := newTestKeys(t)
	stranger, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Destroy)

	type attack struct {
		sql  string
		args func(id, other ID, g *glass) []any
		want error
	}
	attacks := map[string]attack{
		"the recipient swapped for the attacker's": {
			`UPDATE public_keys SET recipient = ? WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{[]byte(attackerRecipient.String()), id[:]} }, ErrBadSignature,
		},
		"the verifying key swapped": {
			`UPDATE public_keys SET verifying_key = ? WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{attackerVK.Bytes(), id[:]} }, ErrBadSignature,
		},
		"the time moved": {
			`UPDATE agent_records SET approved_at = approved_at + 1 WHERE key_id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrBadSignature,
		},
		"the label of another agent": {
			`UPDATE agent_records SET label = (SELECT label FROM agent_records WHERE key_id = ?) WHERE key_id = ?`,
			func(id, other ID, _ *glass) []any { return []any{other[:], id[:]} }, ErrBadSignature,
		},
		"the signature of another agent": {
			`UPDATE agent_records SET signature = (SELECT signature FROM agent_records WHERE key_id = ?) WHERE key_id = ?`,
			func(id, other ID, _ *glass) []any { return []any{other[:], id[:]} }, ErrBadSignature,
		},
		"a signature of a stranger": {
			`UPDATE agent_records SET signature = ? WHERE key_id = ?`,
			func(id, _ ID, g *glass) []any {
				a := NewAgent{ID: id, Signing: attackerVK, Recipient: attackerRecipient, ApprovedAt: agentTime, Label: g.sealLabel(t, "x")}
				return []any{g.signAs(t, stranger, a), id[:]}
			}, ErrBadSignature,
		},
		"a signature of three bytes": {
			`UPDATE agent_records SET signature = x'010101' WHERE key_id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrBadSignature,
		},
		"a verifying key that is not one": {
			`UPDATE public_keys SET verifying_key = x'0102030405' WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrCorrupt,
		},
		"a recipient that is not one": {
			`UPDATE public_keys SET recipient = x'6e6f74206120726563697069656e74' WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrCorrupt,
		},
		"a label that is not sealed": {
			`UPDATE agent_records SET label = x'0102030405' WHERE key_id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrCorrupt,
		},
		"the entry made a recovery key": {
			`UPDATE public_keys SET kind = ? WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{int(KeyRecovery), id[:]} }, ErrCorrupt,
		},
		"the signing key removed": {
			`UPDATE public_keys SET verifying_key = NULL WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrCorrupt,
		},
		"the recipient removed": {
			`UPDATE public_keys SET recipient = NULL WHERE id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrCorrupt,
		},
		"the record removed": {
			`DELETE FROM agent_records WHERE key_id = ?`,
			func(id, _ ID, _ *glass) []any { return []any{id[:]} }, ErrUnsigned,
		},
	}
	for name, a := range attacks {
		t.Run(name, func(t *testing.T) {
			s, g := readyVault(t)
			one := g.approve(t, 40, "test-agent-name-one", agentTime)
			two := g.approve(t, 41, "test-agent-name-two", agentTime.Add(time.Minute))
			g.mustAddAgent(t, s, one.agent)
			g.mustAddAgent(t, s, two.agent)
			tamper(t, s, a.sql, a.args(one.agent.ID, two.agent.ID, g)...)

			if _, err := g.trustedAgent(s, one.agent.ID); !errors.Is(err, a.want) {
				t.Fatalf("the agent that was changed: got %v, want %v", err, a.want)
			}
			// The listing says the same, and the other agent is untouched and listed.
			agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != 1 || problems[0].ID != one.agent.ID || !errors.Is(problems[0].Err, a.want) {
				t.Fatalf("the problems are %+v, want one for the changed agent: %v", problems, a.want)
			}
			if len(agents) != 1 || agents[0].ID != two.agent.ID {
				t.Fatalf("the agents are %v, want only the second", agents)
			}
			if _, err := g.trustedAgent(s, two.agent.ID); err != nil {
				t.Fatalf("the other agent: %v", err)
			}
		})
	}
}

// The time the owner signed is the time an agent was approved. The entry in the
// list of keys has a time of its own, which nothing signs, so it says nothing: it
// can be moved without the agent being any less trusted, and it is not what is
// reported as the time of the approval.
func TestTheTimeOfAnApprovalIsTheOwnersAndNotTheEntrys(t *testing.T) {
	s, g := readyVault(t)
	one := g.approve(t, 40, "test-agent-name-one", agentTime)
	two := g.approve(t, 41, "test-agent-name-two", agentTime.Add(time.Hour))
	g.mustAddAgent(t, s, one.agent)
	g.mustAddAgent(t, s, two.agent)
	// Moved far enough to swap the order of the two, and to put one of them in the
	// future.
	tamper(t, s, `UPDATE public_keys SET created_at = ? WHERE id = ?`, agentTime.Add(48*time.Hour).Unix(), one.agent.ID[:])
	tamper(t, s, `UPDATE public_keys SET created_at = ? WHERE id = ?`, agentTime.Add(-48*time.Hour).Unix(), two.agent.ID[:])
	got, err := g.trustedAgent(s, one.agent.ID)
	if err != nil || !got.ApprovedAt.Equal(agentTime) {
		t.Fatalf("the agent: %v, approved at %v, want %v", err, got.ApprovedAt, agentTime)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(problems) != 0 || len(agents) != 2 {
		t.Fatalf("the list: %v, %v, %v", agents, problems, err)
	}
	if agents[0].ID != one.agent.ID || !agents[0].ApprovedAt.Equal(agentTime) ||
		agents[1].ID != two.agent.ID || !agents[1].ApprovedAt.Equal(agentTime.Add(time.Hour)) {
		t.Fatalf("the list is not in the order the owner approved them: %+v", agents)
	}
}

// A record of an entry that has no id at all is not a whole record, whatever the
// owner's signature on it: it is read as damage and not as a bad signature.
func TestARecordOfAnEntryWithNoIdIsNotWhole(t *testing.T) {
	s, g := readyVault(t)
	one := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, one.agent)
	vk, rc, _ := newTestKeys(t)
	tamper(t, s, `INSERT INTO public_keys (id, kind, verifying_key, recipient, created_at) VALUES (zeroblob(16), ?, ?, ?, ?)`,
		int(KeyAgent), vk.Bytes(), []byte(rc.String()), agentTime.Unix())
	tamper(t, s, `INSERT INTO agent_records (key_id, approved_at, label, signature)
		SELECT zeroblob(16), approved_at, label, signature FROM agent_records WHERE key_id = ?`, one.agent.ID[:])
	if _, err := g.trustedAgent(s, ID{}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(agents) != 1 || len(problems) != 1 || problems[0].ID != (ID{}) || !errors.Is(problems[0].Err, ErrCorrupt) {
		t.Fatalf("the list: %v, %+v, %v", agents, problems, err)
	}
}

// A record moved to another entry is the record of nothing: the entry that lost it
// is unsigned, and the one that got it does not match.
func TestARecordMovedToAnotherAgentIsRefused(t *testing.T) {
	s, g := readyVault(t)
	one := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, one.agent)
	vk, rc, _ := newTestKeys(t)
	planted := testID(66)
	if err := s.AddPublicKey(context.Background(), PublicKey{ID: planted, Kind: KeyAgent, Signing: vk, Recipient: rc, AddedAt: agentTime}); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `UPDATE agent_records SET key_id = ? WHERE key_id = ?`, planted[:], one.agent.ID[:])
	if _, err := g.trustedAgent(s, planted); !errors.Is(err, ErrBadSignature) {
		t.Errorf("the entry that got the record: got %v", err)
	}
	if _, err := g.trustedAgent(s, one.agent.ID); !errors.Is(err, ErrUnsigned) {
		t.Errorf("the entry that lost it: got %v", err)
	}
}

// A different owner's key reads nothing: it is the key, not the vault, that says
// who approved.
func TestAnotherOwnersKeyTrustsNoAgent(t *testing.T) {
	s, g := readyVault(t)
	kit := g.approve(t, 40, "test-agent-name-one", agentTime)
	g.mustAddAgent(t, s, kit.agent)
	other, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Destroy)
	if _, err := s.TrustedAgent(context.Background(), other.VerifyingKey(), kit.agent.ID); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), other.VerifyingKey())
	if err != nil || len(agents) != 0 || len(problems) != 1 || !errors.Is(problems[0].Err, ErrBadSignature) {
		t.Fatalf("the agents are %v, the problems %+v, %v", agents, problems, err)
	}
}

func TestTheAgentsAreListedOldestFirst(t *testing.T) {
	s, g := readyVault(t)
	// Added in one order, approved in another; the ids sort in yet another.
	late := g.approve(t, 10, "test-agent-late", agentTime.Add(2*time.Hour))
	early := g.approve(t, 90, "test-agent-early", agentTime)
	mid := g.approve(t, 50, "test-agent-mid", agentTime.Add(time.Hour))
	tie := g.approve(t, 20, "test-agent-tie", agentTime.Add(time.Hour))
	for _, k := range []agentKit{late, early, mid, tie} {
		g.mustAddAgent(t, s, k.agent)
	}
	agents, problems, err := s.TrustedAgents(context.Background(), g.su.OwnerSigning)
	if err != nil || len(problems) != 0 {
		t.Fatal(err, problems)
	}
	var got []ID
	for _, a := range agents {
		got = append(got, a.ID)
	}
	want := []ID{early.agent.ID, tie.agent.ID, mid.agent.ID, late.agent.ID}
	if len(got) != len(want) {
		t.Fatalf("got %d agents, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("the order is wrong at %d: %v", i, got)
		}
	}
}

func TestAnAgentRecordNamesNoOneInTheClear(t *testing.T) {
	s, path := openTemp(t)
	g := newGlass(t, 1, 2, 3)
	if err := s.Initialize(context.Background(), g.su, shareLimits); err != nil {
		t.Fatal(err)
	}
	kit := g.approve(t, 40, "test-agent-name-in-the-clear-check", agentTime)
	g.mustAddAgent(t, s, kit.agent)
	raw := rawFile(t, s, path)
	for _, needle := range []string{"test-agent-name-in-the-clear-check", "test-agent-name-in-the"} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Fatalf("the vault file holds %q in the clear", needle)
		}
	}
	if len(raw) == 0 {
		t.Fatal("the test looked at nothing")
	}
}
