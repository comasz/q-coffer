package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"
)

// agentErrors are all the errors the agent record functions can return. They are
// constants, so none of them can hold any of the data.
var agentErrors = []error{
	ErrBadAgentRecord, ErrNoKey, ErrNotSealed, ErrUnsupportedFormat,
	ErrMalformedSignature, ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

// agentFixture is the owner's signing key, an agent's two public keys, the owner's
// recipient that labels are sealed to, and a record that is signed correctly.
type agentFixture struct {
	owner  *SigningKey
	agent  *SigningKey
	sealTo Recipient
	other  Recipient
	record AgentRecord
	sig    []byte
}

func (f agentFixture) sealed(tb testing.TB, text string) []byte {
	tb.Helper()
	return mustSeal(tb, []byte(text), f.sealTo)
}

func newAgentFixture(tb testing.TB) agentFixture {
	tb.Helper()
	owner, agent := newTestSigningKey(tb), newTestSigningKey(tb)
	tb.Cleanup(owner.Destroy)
	tb.Cleanup(agent.Destroy)
	ownerID, agentID, otherID := newTestIdentity(tb), newTestIdentity(tb), newTestIdentity(tb)
	tb.Cleanup(ownerID.Destroy)
	tb.Cleanup(agentID.Destroy)
	tb.Cleanup(otherID.Destroy)
	f := agentFixture{owner: owner, agent: agent, sealTo: ownerID.Recipient(), other: otherID.Recipient()}
	f.record = AgentRecord{
		KeyID:      [AgentKeyIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		ApprovedAt: 1_700_000_100,
		Signing:    agent.VerifyingKey(),
		Recipient:  agentID.Recipient(),
		Label:      f.sealed(tb, "test-agent-not-a-real-name"),
	}
	sig, err := SignAgentRecord(owner, f.record)
	if err != nil {
		tb.Fatalf("SignAgentRecord: %v", err)
	}
	f.sig = sig
	return f
}

func withAgent(r AgentRecord, change func(*AgentRecord)) AgentRecord {
	change(&r)
	return r
}

// modelAgentRecord writes the signed bytes of a record the way the spec says,
// without using the code under test.
func modelAgentRecord(r AgentRecord) []byte {
	b := []byte{1, 8}
	b = append(b, r.KeyID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.ApprovedAt)) //nolint:gosec // positive in every use
	agent, err := AgentKeyHash(r.Signing)
	if err != nil {
		panic(err)
	}
	b = append(b, agent[:]...)
	recipient := sha512.Sum512([]byte(r.Recipient.String()))
	b = append(b, recipient[:]...)
	label := sha512.Sum512(r.Label)
	return append(b, label[:]...)
}

func TestAgentRecordSignsAndVerifies(t *testing.T) {
	f := newAgentFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyAgentRecord(f.owner.VerifyingKey(), f.record, f.sig); err != nil {
		t.Fatal(err)
	}
	again, err := SignAgentRecord(f.owner, f.record)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyAgentRecord(f.owner.VerifyingKey(), f.record, again); err != nil {
		t.Fatal(err)
	}
}

func TestAgentRecordBytesAreTheSpecifiedLayout(t *testing.T) {
	f := newAgentFixture(t)
	got, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelAgentRecord(f.record); !bytes.Equal(got, want) {
		t.Fatalf("the record is not laid out as the spec says:\n got %x\nwant %x", got, want)
	}
	if len(got) != 218 || agentRecordLen != 218 {
		t.Fatalf("a record is %d bytes (constant %d), want 218", len(got), agentRecordLen)
	}
	if err := Verify(f.owner.VerifyingKey(), PurposePairing, got, f.sig); err != nil {
		t.Fatalf("the signature is not over the specified bytes: %v", err)
	}
	// The hash of the agent's key is the one a grant names the agent by.
	hash, err := AgentKeyHash(f.record.Signing)
	if err != nil || !bytes.Equal(got[26:90], hash[:]) {
		t.Fatal("the key in the record is not named as a grant names it")
	}
	recipient := sha512.Sum512([]byte(f.record.Recipient.String()))
	label := sha512.Sum512(f.record.Label)
	if !bytes.Equal(got[90:154], recipient[:]) || !bytes.Equal(got[154:], label[:]) {
		t.Fatal("the hashes in the record are not the SHA-512 hashes of the recipient's text and the sealed label")
	}
}

func TestTwoDifferentAgentRecordsNeverShareBytes(t *testing.T) {
	f := newAgentFixture(t)
	base := f.record
	otherKey := newTestSigningKey(t)
	defer otherKey.Destroy()

	variants := map[string]AgentRecord{
		"the original":          base,
		"id, first byte":        withAgent(base, func(r *AgentRecord) { r.KeyID[0] ^= 1 }),
		"id, last byte":         withAgent(base, func(r *AgentRecord) { r.KeyID[15] ^= 1 }),
		"time up":               withAgent(base, func(r *AgentRecord) { r.ApprovedAt++ }),
		"time 256 more":         withAgent(base, func(r *AgentRecord) { r.ApprovedAt += 256 }),
		"time high bit":         withAgent(base, func(r *AgentRecord) { r.ApprovedAt |= 1 << 62 }),
		"the other signing key": withAgent(base, func(r *AgentRecord) { r.Signing = otherKey.VerifyingKey() }),
		"the other recipient":   withAgent(base, func(r *AgentRecord) { r.Recipient = f.other }),
		"another label":         withAgent(base, func(r *AgentRecord) { r.Label = f.sealed(t, "test-agent-not-a-real-name") }),
		"a label changed in one bit": withAgent(base, func(r *AgentRecord) {
			r.Label = bytes.Clone(r.Label)
			r.Label[len(r.Label)-1] ^= 1
		}),
		"the id moved into the time": withAgent(base, func(r *AgentRecord) {
			r.ApprovedAt, r.KeyID = 0x0102030405060708, [16]byte{9, 10, 11, 12, 13, 14, 15, 16}
		}),
	}
	seen := map[string]string{}
	for name, r := range variants {
		b, err := r.encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(b) != agentRecordLen {
			t.Fatalf("%s: %d bytes", name, len(b))
		}
		if other, dup := seen[string(b)]; dup {
			t.Fatalf("%q and %q have the same signed bytes", name, other)
		}
		seen[string(b)] = name
		if name == "the original" {
			continue
		}
		if err := VerifyAgentRecord(f.owner.VerifyingKey(), r, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: the original's signature gave %v, want a bad signature", name, err)
		}
	}
}

// The attacker's plainest forms: the vault is given another key for the same
// entry, with the owner's old signature, or with a signature of the attacker's
// own; or the owner's record is given another agent's label.
func TestOnlyTheOwnersSignatureOnTheSameAgentRecordChecksOut(t *testing.T) {
	f := newAgentFixture(t)
	owner := f.owner.VerifyingKey()
	swapped := withAgent(f.record, func(r *AgentRecord) { r.Recipient = f.other })

	if err := VerifyAgentRecord(owner, swapped, f.sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a swapped recipient under the owner's signature: got %v", err)
	}
	attacker := newTestSigningKey(t)
	defer attacker.Destroy()
	forged, err := SignAgentRecord(attacker, swapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgentRecord(owner, swapped, forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a record signed by another key: got %v", err)
	}
	// The control: the same record checks out with the attacker's own key, which is
	// why the owner's key must come from where it is trusted, never from the vault.
	if err := VerifyAgentRecord(attacker.VerifyingKey(), swapped, forged); err != nil {
		t.Fatalf("the control failed: %v", err)
	}
	if err := VerifyAgentRecord(VerifyingKey{}, f.record, f.sig); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no owner key: got %v", err)
	}
	// The agent's own key does not make its own approval.
	self, err := SignAgentRecord(f.agent, f.record)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgentRecord(owner, f.record, self); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("an agent approving itself: got %v", err)
	}
}

// A request and a record are signed for the same purpose, and must still never
// stand in for each other, whoever signs.
func TestAPairingRequestIsNeverAnAgentRecordAndTheOtherWayRound(t *testing.T) {
	f := newAgentFixture(t)
	agentID := newTestIdentity(t)
	defer agentID.Destroy()
	request := PairingRequest{
		Time: 1_700_000_000, Nonce: [PairingNonceSize]byte{9, 9, 9},
		Signing: f.agent.VerifyingKey(), Recipient: agentID.Recipient(), Label: "Claude Code",
	}
	reqBytes, err := request.encode()
	if err != nil {
		t.Fatal(err)
	}
	recBytes, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	if reqBytes[1] == recBytes[1] {
		t.Fatalf("a request and a record have the same kind byte %d", reqBytes[1])
	}
	// The owner's signature over the agent record is no pairing request signature
	// and the other way round, even when one key signs both.
	both := newTestSigningKey(t)
	defer both.Destroy()
	asRequest := withPairing(request, func(r *PairingRequest) { r.Signing = both.VerifyingKey() })
	requestSig, err := SignPairingRequest(both, asRequest)
	if err != nil {
		t.Fatal(err)
	}
	recordSig, err := SignAgentRecord(both, f.record)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgentRecord(both.VerifyingKey(), f.record, requestSig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a request's signature as the record's: got %v", err)
	}
	if err := VerifyPairingRequest(asRequest, recordSig, time.Unix(asRequest.Time, 0), pairingSkew); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a record's signature as the request's: got %v", err)
	}
}

func TestAnAgentSignatureIsOnlyForAgentRecords(t *testing.T) {
	f := newAgentFixture(t)
	pub := f.owner.VerifyingKey()
	msg, err := f.record.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range allPurposes {
		if purpose == PurposePairing {
			continue
		}
		wrong := mustSign(t, f.owner, purpose, msg)
		if err := VerifyAgentRecord(pub, f.record, wrong); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %s signature over the record bytes: got %v", purpose, err)
		}
		if err := Verify(pub, purpose, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("the pairing signature checked as a %s signature: got %v", purpose, err)
		}
	}
}

func TestSigningAnAgentRecordRefusesWhatItMust(t *testing.T) {
	f := newAgentFixture(t)
	destroyed := newTestSigningKey(t)
	destroyed.Destroy()
	recipientAge := mustAgeFile(t, f.record.Label)

	cases := map[string]struct {
		key  *SigningKey
		rec  AgentRecord
		want error
	}{
		"no entry":                    {f.owner, withAgent(f.record, func(r *AgentRecord) { r.KeyID = [16]byte{} }), ErrBadAgentRecord},
		"time 0":                      {f.owner, withAgent(f.record, func(r *AgentRecord) { r.ApprovedAt = 0 }), ErrBadAgentRecord},
		"a negative time":             {f.owner, withAgent(f.record, func(r *AgentRecord) { r.ApprovedAt = -1 }), ErrBadAgentRecord},
		"no signing key":              {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Signing = VerifyingKey{} }), ErrBadAgentRecord},
		"no recipient":                {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Recipient = Recipient{} }), ErrBadAgentRecord},
		"no label":                    {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Label = nil }), ErrBadAgentRecord},
		"an empty label":              {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Label = []byte{} }), ErrBadAgentRecord},
		"a label that is plain":       {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Label = []byte("test-agent-not-a-real-name") }), ErrUnsupportedFormat},
		"a label that is a bare age":  {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Label = recipientAge }), ErrUnsupportedFormat},
		"a label that is a signature": {f.owner, withAgent(f.record, func(r *AgentRecord) { r.Label = f.sig }), ErrNotSealed},
		"an empty record":             {f.owner, AgentRecord{}, ErrBadAgentRecord},
		"a nil signing key":           {nil, f.record, ErrNoKey},
		"a zero signing key":          {new(SigningKey), f.record, ErrNoKey},
		"a destroyed key":             {destroyed, f.record, ErrNoKey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sig, err := SignAgentRecord(c.key, c.rec)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if sig != nil {
				t.Fatal("a signature was returned although signing was refused")
			}
			requireOneOf(t, err, agentErrors)
		})
	}
}

func TestTheEdgesOfAnAgentRecordAreAllowed(t *testing.T) {
	f := newAgentFixture(t)
	for name, r := range map[string]AgentRecord{
		"the first second":   withAgent(f.record, func(r *AgentRecord) { r.ApprovedAt = 1 }),
		"the last second":    withAgent(f.record, func(r *AgentRecord) { r.ApprovedAt = math.MaxInt64 }),
		"only the last byte": withAgent(f.record, func(r *AgentRecord) { r.KeyID = [16]byte{15: 1} }),
	} {
		sig, err := SignAgentRecord(f.owner, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := VerifyAgentRecord(f.owner.VerifyingKey(), r, sig); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A record that is not complete is refused for that, before anybody looks at the
// signature, so a half-read row is never reported as a forged one.
func TestVerifyingAnIncompleteAgentRecordIsRefusedAsIncomplete(t *testing.T) {
	f := newAgentFixture(t)
	pub := f.owner.VerifyingKey()
	for name, r := range map[string]AgentRecord{
		"empty":        {},
		"no entry":     withAgent(f.record, func(r *AgentRecord) { r.KeyID = [16]byte{} }),
		"time 0":       withAgent(f.record, func(r *AgentRecord) { r.ApprovedAt = 0 }),
		"no signing":   withAgent(f.record, func(r *AgentRecord) { r.Signing = VerifyingKey{} }),
		"no recipient": withAgent(f.record, func(r *AgentRecord) { r.Recipient = Recipient{} }),
		"no label":     withAgent(f.record, func(r *AgentRecord) { r.Label = nil }),
	} {
		for _, sig := range [][]byte{f.sig, nil} {
			if err := VerifyAgentRecord(pub, r, sig); err != ErrBadAgentRecord { //nolint:errorlint // the constant itself must come back
				t.Errorf("%s: got %v, want an incomplete record", name, err)
			}
		}
	}
	// A complete record with no signature is a missing signature, not an
	// incomplete record.
	if err := VerifyAgentRecord(pub, f.record, nil); !errors.Is(err, ErrMalformedSignature) {
		t.Errorf("no signature: got %v", err)
	}
	// A label that is not shaped like a sealed message is not looked at when
	// checking: the changed bytes are simply not what was signed.
	plain := withAgent(f.record, func(r *AgentRecord) { r.Label = []byte("not sealed at all") })
	if err := VerifyAgentRecord(pub, plain, f.sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a label that is not sealed: got %v", err)
	}
}

func TestVerifyAgentRecordDoesNotChangeWhatItIsGiven(t *testing.T) {
	f := newAgentFixture(t)
	sig, label := bytes.Clone(f.sig), bytes.Clone(f.record.Label)
	_ = VerifyAgentRecord(f.owner.VerifyingKey(), f.record, f.sig)
	if !bytes.Equal(sig, f.sig) || !bytes.Equal(label, f.record.Label) {
		t.Fatal("an argument was changed")
	}
}

func FuzzVerifyAgentRecord(f *testing.F) {
	fx := newAgentFixture(f)
	pub := fx.owner.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	r := fx.record
	add := func(id []byte, at int64, text string, label, sig []byte) { f.Add(id, at, text, label, sig) }
	add(r.KeyID[:], r.ApprovedAt, r.Recipient.String(), r.Label, fx.sig)
	add(r.KeyID[:], r.ApprovedAt+1, r.Recipient.String(), r.Label, fx.sig)
	add(r.KeyID[:], r.ApprovedAt, fx.other.String(), r.Label, fx.sig)
	add(r.KeyID[:], r.ApprovedAt, r.Recipient.String(), fx.sealed(f, "other"), fx.sig)
	add(r.KeyID[:], r.ApprovedAt, r.Recipient.String(), r.Label, fx.sig[:len(fx.sig)-1])
	add(make([]byte, 16), r.ApprovedAt, r.Recipient.String(), r.Label, fx.sig)
	add(r.KeyID[:], 0, r.Recipient.String(), r.Label, fx.sig)
	add(r.KeyID[:], r.ApprovedAt, "", r.Label, fx.sig)
	add(r.KeyID[:], r.ApprovedAt, r.Recipient.String(), nil, fx.sig)
	add(nil, 0, "", nil, nil)

	f.Fuzz(func(t *testing.T, id []byte, at int64, text string, label, sig []byte) {
		rec := AgentRecord{ApprovedAt: at, Signing: fx.record.Signing, Label: label}
		copy(rec.KeyID[:], id)
		if parsed, err := ParseRecipient(text); err == nil {
			rec.Recipient = parsed
		}
		err := VerifyAgentRecord(pub, rec, sig)

		// The model: the fields are complete, and the signature is a good ML-DSA-65
		// signature over the bytes the spec lays out.
		wantAccept := rec.KeyID != [16]byte{} && at >= 1 && !rec.Recipient.IsZero() && len(label) > 0 &&
			len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelAgentRecord(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/pairing"}) == nil
		if (err == nil) != wantAccept {
			t.Fatalf("VerifyAgentRecord gave %v, but the model says accepted=%v", err, wantAccept)
		}
		if err != nil {
			requireOneOf(t, err, agentErrors)
		}
		if err == nil && (rec.KeyID != fx.record.KeyID || rec.ApprovedAt != fx.record.ApprovedAt ||
			rec.Recipient != fx.record.Recipient || !bytes.Equal(rec.Label, fx.record.Label)) {
			t.Fatal("a record that was never signed was accepted")
		}
	})
}
