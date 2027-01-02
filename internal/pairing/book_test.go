package pairing

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

const (
	testTTL  = 10 * time.Minute
	testSkew = time.Minute
	label    = "Test Agent on example.com"
)

var t0 = time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

// agent is one agent's two keys, which sign as many requests as a test needs.
type agent struct {
	sk *crypto.SigningKey
	rc crypto.Recipient
}

func newAgent(tb testing.TB) agent {
	tb.Helper()
	sk, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(sk.Destroy)
	id, err := crypto.NewIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(id.Destroy)
	return agent{sk: sk, rc: id.Recipient()}
}

// request makes a request dated at, with a fresh nonce unless one is given.
func (a agent) request(tb testing.TB, at time.Time, nonce *[crypto.PairingNonceSize]byte) crypto.PairingRequest {
	tb.Helper()
	r := crypto.PairingRequest{Time: at.Unix(), Signing: a.sk.VerifyingKey(), Recipient: a.rc, Label: label}
	if nonce != nil {
		r.Nonce = *nonce
		return r
	}
	n, err := crypto.NewPairingNonce()
	if err != nil {
		tb.Fatal(err)
	}
	r.Nonce = n
	return r
}

func (a agent) sign(tb testing.TB, r crypto.PairingRequest) []byte {
	tb.Helper()
	sig, err := crypto.SignPairingRequest(a.sk, r)
	if err != nil {
		tb.Fatal(err)
	}
	return sig
}

// submit makes, signs and submits a request dated at, at the time at.
func (a agent) submit(tb testing.TB, b *Book, at time.Time) Entry {
	tb.Helper()
	r := a.request(tb, at, nil)
	e, err := b.Submit(r, a.sign(tb, r), at)
	if err != nil {
		tb.Fatal(err)
	}
	return e
}

// claim claims the request and returns the lease, failing the test if it cannot.
func claim(tb testing.TB, b *Book, id ID, at time.Time) Lease {
	tb.Helper()
	_, l, err := b.Claim(id, at)
	if err != nil {
		tb.Fatal(err)
	}
	return l
}

// newBook makes a book with codes of 12 digits, which two requests in one test
// will not share by chance; tests of the code itself say how many digits they want.
func newBook(tb testing.TB, max int) *Book { return newBookDigits(tb, max, 12) }

func newBookDigits(tb testing.TB, max, digits int) *Book {
	tb.Helper()
	b, err := New(max, testTTL, testSkew, digits)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// copyOfEntries is a copy of what the book holds, so that several questions can be
// asked of the same state, each of a book of its own.
func (b *Book) copyOfEntries() map[ID]*entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[ID]*entry, len(b.entries))
	for id, e := range b.entries {
		c := *e
		out[id] = &c
	}
	return out
}

func TestARequestIsKeptWithItsCodeAndItsOwnSignature(t *testing.T) {
	b := newBookDigits(t, 8, 6)
	a := newAgent(t)
	r := a.request(t, t0, nil)
	sig := a.sign(t, r)
	e, err := b.Submit(r, sig, t0.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	wantID, _ := r.ID()
	wantCode, _ := crypto.PairingCode(r, 6)
	if e.ID != ID(wantID) || e.Code != wantCode || len(e.Code) != 6 {
		t.Fatalf("the id or the code is not the one the request has: %s %q", e.ID, e.Code)
	}
	if e.Request != r || !bytes.Equal(e.Signature, sig) || e.Status != Waiting {
		t.Fatalf("the request was not kept as it came: %+v", e)
	}
	if !e.Received.Equal(t0.Add(2*time.Second)) || !e.Expires.Equal(t0.Add(2*time.Second+testTTL)) {
		t.Fatalf("received %v, expires %v", e.Received, e.Expires)
	}
	if got, err := b.Get(e.ID, t0.Add(time.Minute)); err != nil || got.Code != e.Code || got.Status != Waiting {
		t.Fatalf("the request is not there to read: %+v, %v", got, err)
	}
	if p := b.Pending(t0.Add(time.Minute)); len(p) != 1 || p[0].ID != e.ID {
		t.Fatalf("the owner's list: %+v", p)
	}
}

func TestWhatTheBookHandsOutIsACopy(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	// What goes in is copied too: the caller's slice is the caller's.
	r := a.request(t, t0, nil)
	sent := a.sign(t, r)
	e, err := b.Submit(r, sent, t0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sent {
		sent[i] ^= 0xff
	}
	if kept, err := b.Get(e.ID, t0); err != nil || crypto.VerifyPairingRequest(kept.Request, kept.Signature, t0, testSkew) != nil {
		t.Fatalf("a change to the slice that was sent reached the book: %v", err)
	}
	for i := range e.Signature {
		e.Signature[i] ^= 0xff
	}
	got, err := b.Get(e.ID, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyPairingRequest(got.Request, got.Signature, t0, testSkew); err != nil {
		t.Fatalf("a change to what Submit returned reached the book: %v", err)
	}
	for i := range got.Signature {
		got.Signature[i] ^= 0xff
	}
	again, _ := b.Get(e.ID, t0)
	if err := crypto.VerifyPairingRequest(again.Request, again.Signature, t0, testSkew); err != nil {
		t.Fatalf("a change to what Get returned reached the book: %v", err)
	}
	p := b.Pending(t0)
	p[0].Signature[0] ^= 0xff
	if third, _ := b.Get(e.ID, t0); crypto.VerifyPairingRequest(third.Request, third.Signature, t0, testSkew) != nil {
		t.Fatal("a change to what Pending returned reached the book")
	}
}

func TestARequestThatIsNotGoodIsNotKeptAndTheErrorSaysNothingOfIt(t *testing.T) {
	a, other := newAgent(t), newAgent(t)
	good := a.request(t, t0, nil)
	sig := a.sign(t, good)
	tampered := good
	tampered.Label = "Somebody Else"
	forgedKey := good
	forgedKey.Signing = other.sk.VerifyingKey()
	forgedRecipient := good
	forgedRecipient.Recipient = other.rc
	incomplete := good
	incomplete.Label = ""
	late, early := a.request(t, t0.Add(-testSkew-time.Second), nil), a.request(t, t0.Add(testSkew+time.Second), nil)
	flipped := append([]byte(nil), sig...)
	flipped[len(flipped)/2] ^= 1
	cases := map[string]struct {
		r    crypto.PairingRequest
		sig  []byte
		want error
	}{
		"a signature that is another request's": {tampered, sig, crypto.ErrBadSignature},
		"another agent's key in the request":    {forgedKey, sig, crypto.ErrBadSignature},
		"another recipient in the request":      {forgedRecipient, sig, crypto.ErrBadSignature},
		"a signature with a bit flipped":        {good, flipped, crypto.ErrBadSignature},
		"no signature":                          {good, nil, crypto.ErrMalformedSignature},
		"another agent's signature":             {good, other.sign(t, forgedKey), crypto.ErrBadSignature},
		"a request that is not whole":           {incomplete, sig, crypto.ErrBadPairingRequest},
		"a request dated too long ago":          {late, a.sign(t, late), crypto.ErrPairingStale},
		"a request dated too far ahead":         {early, a.sign(t, early), crypto.ErrPairingStale},
	}
	for name, tc := range cases {
		b := newBook(t, 8)
		_, err := b.Submit(tc.r, tc.sig, t0)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		for _, l := range []string{label, tc.r.Label} {
			if err != nil && l != "" && strings.Contains(err.Error(), l) {
				t.Errorf("%s: the error repeats the label: %v", name, err)
			}
		}
		if n := b.Len(t0); n != 0 {
			t.Errorf("%s: %d requests kept", name, n)
		}
	}
	// One more way to not be good: there is no clock.
	b := newBook(t, 8)
	if _, err := b.Submit(good, sig, time.Time{}); !errors.Is(err, crypto.ErrPairingStale) {
		t.Errorf("with no clock: %v", err)
	}
}

func TestTheSameRequestSentAgainIsTheSameEntry(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	r := a.request(t, t0, nil)
	first, second := a.sign(t, r), a.sign(t, r)
	if bytes.Equal(first, second) {
		t.Skip("signatures are not randomised here, so there is nothing to tell apart")
	}
	e, err := b.Submit(r, first, t0)
	if err != nil {
		t.Fatal(err)
	}
	claim(t, b, e.ID, t0)
	again, err := b.Submit(r, second, t0.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != e.ID || again.Code != e.Code || again.Status != Claimed || !again.Received.Equal(t0) {
		t.Fatalf("the request sent again is not the one kept: %+v", again)
	}
	if !bytes.Equal(again.Signature, first) {
		t.Fatal("the first signature was not the one kept")
	}
	if b.Len(t0) != 1 {
		t.Fatalf("%d kept", b.Len(t0))
	}
}

func TestARequestRunsOutAtItsTimeAndNotBefore(t *testing.T) {
	for name, tc := range map[string]struct {
		at   time.Duration
		kept bool
	}{
		"at once":                  {0, true},
		"a nanosecond before":      {testTTL - 1, true},
		"exactly when it runs out": {testTTL, false},
		"after":                    {testTTL + time.Second, false},
	} {
		b := newBook(t, 8)
		e := newAgent(t).submit(t, b, t0)
		at := t0.Add(tc.at)
		// Each of the three is asked of a book of its own, or the first to ask would
		// be the one that forgets the request for the others.
		if n := len(b.Pending(at)); (n == 1) != tc.kept {
			t.Errorf("%s: %d in the owner's list", name, n)
		}
		b2 := newBook(t, 8)
		b2.entries = b.copyOfEntries()
		if n := b2.Len(at); (n == 1) != tc.kept {
			t.Errorf("%s: %d kept", name, n)
		}
		b3 := newBook(t, 8)
		b3.entries = b.copyOfEntries()
		_, err := b3.Get(e.ID, at)
		if (err == nil) != tc.kept || (err != nil && !errors.Is(err, ErrNotFound)) {
			t.Errorf("%s: Get: %v", name, err)
		}
	}
}

func TestARequestThatRanOutIsForgottenAndItsRoomIsFree(t *testing.T) {
	b := newBook(t, 2)
	a := newAgent(t)
	a.submit(t, b, t0)
	a.submit(t, b, t0)
	later := t0.Add(testTTL)
	if n := b.Len(later); n != 0 {
		t.Fatalf("%d kept after the time", n)
	}
	a.submit(t, b, later)
	a.submit(t, b, later)
}

// A request that has been forgotten must not come back by being sent again, because
// the code that the owner was shown is not to be given out twice and a request the
// owner had already denied is not to come back to be asked again.
func TestTheBytesOfAForgottenRequestAreNeverGoodAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		skew time.Duration
		// ahead is how far ahead of the vault's clock the agent's runs.
		ahead time.Duration
	}{
		"the usual skew":                {testSkew, 0},
		"a skew as long as the time":    {testTTL, 0},
		"a skew much longer":            {3 * testTTL, 0},
		"an agent's clock ahead":        {testSkew, 30 * time.Second},
		"a clock ahead and a long skew": {3 * testTTL, 2 * testTTL},
		"a clock behind, a long skew":   {3 * testTTL, -5 * time.Minute},
		"a request from a lifetime ago": {3 * testTTL, -2 * testTTL},
	} {
		b, err := New(8, testTTL, tc.skew, 6)
		if err != nil {
			t.Fatal(err)
		}
		a := newAgent(t)
		dated := t0.Add(tc.ahead)
		r := a.request(t, dated, nil)
		sig := a.sign(t, r)
		e, err := b.Submit(r, sig, t0)
		if tc.ahead < -testTTL {
			// Dated more than a lifetime ago: never kept at all.
			if !errors.Is(err, ErrExpired) {
				t.Errorf("%s: a request from a lifetime ago was taken: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := b.Deny(e.ID, t0); err != nil {
			t.Fatal(err)
		}
		// Every moment from the first to well past the end: the request is never
		// kept as a second, fresh request with the same code.
		forgotten := false
		for at := t0; at.Before(t0.Add(tc.ahead + 3*testTTL)); at = at.Add(15 * time.Second) {
			again, err := b.Submit(r, sig, at)
			switch {
			case err == nil && again.Status != Denied:
				t.Errorf("%s: at +%v the request came back as %v", name, at.Sub(t0), again.Status)
			case err == nil && forgotten:
				t.Errorf("%s: at +%v the request was kept again after it was forgotten", name, at.Sub(t0))
			}
			if err != nil {
				forgotten = true
				if !errors.Is(err, ErrExpired) && !errors.Is(err, crypto.ErrPairingStale) {
					t.Errorf("%s: at +%v: %v", name, at.Sub(t0), err)
				}
			}
		}
		if !forgotten {
			t.Errorf("%s: the request was never forgotten", name)
		}
	}
}

func TestARequestThatIsTooOldIsRefusedWhateverTheSkew(t *testing.T) {
	b, err := New(8, testTTL, 24*time.Hour, 6)
	if err != nil {
		t.Fatal(err)
	}
	a := newAgent(t)
	for name, tc := range map[string]struct {
		dated time.Time
		want  error
	}{
		"exactly a lifetime ago":        {t0.Add(-testTTL), ErrExpired},
		"long ago, inside the skew":     {t0.Add(-time.Hour), ErrExpired},
		"a second short of a lifetime":  {t0.Add(-testTTL + time.Second), nil},
		"ahead of the clock, in skew":   {t0.Add(time.Hour), nil},
		"ahead of the clock, past skew": {t0.Add(25 * time.Hour), crypto.ErrPairingStale},
	} {
		r := a.request(t, tc.dated, nil)
		if _, err := b.Submit(r, a.sign(t, r), t0); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// findSameCode returns two requests of one agent that have the same code of digits
// digits. The code is a function of the signed bytes alone, so no signature is
// needed to look for them, and there are two among any 10^digits+1 requests.
func findSameCode(tb testing.TB, a agent, at time.Time, digits int) (crypto.PairingRequest, crypto.PairingRequest) {
	tb.Helper()
	seen := map[string]crypto.PairingRequest{}
	for i := uint32(1); i < 5_000_000; i++ {
		var n [crypto.PairingNonceSize]byte
		n[0], n[1], n[2], n[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
		r := a.request(tb, at, &n)
		code, err := crypto.PairingCode(r, digits)
		if err != nil {
			tb.Fatal(err)
		}
		if first, ok := seen[code]; ok {
			return first, r
		}
		seen[code] = r
	}
	tb.Fatal("no two requests with the same code")
	return crypto.PairingRequest{}, crypto.PairingRequest{}
}

func TestTwoRequestsWithOneCodeAreNotBothKept(t *testing.T) {
	a := newAgent(t)
	r1, r2 := findSameCode(t, a, t0, 6)
	c1, _ := crypto.PairingCode(r1, 6)
	c2, _ := crypto.PairingCode(r2, 6)
	i1, _ := r1.ID()
	i2, _ := r2.ID()
	if c1 != c2 || i1 == i2 {
		t.Fatalf("the test found %q and %q, ids %x and %x", c1, c2, i1, i2)
	}
	for name, answer := range map[string]func(*Book, ID){
		"waiting":  func(*Book, ID) {},
		"claimed":  func(b *Book, id ID) { claim(t, b, id, t0) },
		"denied":   func(b *Book, id ID) { _ = b.Deny(id, t0) },
		"approved": func(b *Book, id ID) { _ = b.Approve(claim(t, b, id, t0), t0) },
	} {
		b := newBookDigits(t, 8, 6)
		e, err := b.Submit(r1, a.sign(t, r1), t0)
		if err != nil {
			t.Fatal(err)
		}
		answer(b, e.ID)
		if _, err := b.Submit(r2, a.sign(t, r2), t0.Add(time.Second)); !errors.Is(err, ErrCodeTaken) {
			t.Errorf("%s: a second request with the code of the first: %v", name, err)
		}
		if b.Len(t0.Add(time.Second)) != 1 {
			t.Errorf("%s: the first request was displaced", name)
		}
		if got, err := b.Get(e.ID, t0.Add(time.Second)); err != nil || got.Code != c1 {
			t.Errorf("%s: the first request is not as it was: %v", name, err)
		}
	}
}

func TestWhenTheBookIsFullANewRequestIsRefusedAndNoneIsDropped(t *testing.T) {
	b := newBook(t, 3)
	a := newAgent(t)
	var kept []Entry
	for i := range 3 {
		kept = append(kept, a.submit(t, b, t0.Add(time.Duration(i)*time.Second)))
	}
	at := t0.Add(5 * time.Second)
	r := a.request(t, at, nil)
	sig := a.sign(t, r)
	if _, err := b.Submit(r, sig, at); !errors.Is(err, ErrFull) {
		t.Fatalf("a fourth request: %v", err)
	}
	for _, e := range kept {
		if got, err := b.Get(e.ID, at); err != nil || got.Status != Waiting {
			t.Fatalf("a request was displaced: %v", err)
		}
	}
	// A request that somebody is answering keeps its place, and so does one that is
	// given back.
	lease := claim(t, b, kept[0].ID, at)
	if _, err := b.Submit(r, sig, at); !errors.Is(err, ErrFull) {
		t.Fatalf("while one is claimed: %v", err)
	}
	if err := b.Release(lease, at); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Submit(r, sig, at); !errors.Is(err, ErrFull) {
		t.Fatalf("after it was given back: %v", err)
	}
	// One that has run out makes room: the first was made at t0.
	later := t0.Add(testTTL)
	if n := b.Len(later); n != 2 {
		t.Fatalf("at the end of the first, %d kept", n)
	}
	r = a.request(t, later, nil)
	if _, err := b.Submit(r, a.sign(t, r), later); err != nil {
		t.Fatalf("once there was room: %v", err)
	}
}

// Anybody who can reach the vault can fill the book with requests of their own. The
// owner's way out is to deny them, and it must work: an answered request takes no
// place, so the next request, a real agent's, finds room at once.
func TestTheOwnerClearsAFloodByAnsweringIt(t *testing.T) {
	const room = 4
	for name, answer := range map[string]func(*Book, ID, time.Time) error{
		"by denying": func(b *Book, id ID, at time.Time) error { return b.Deny(id, at) },
		"by approving": func(b *Book, id ID, at time.Time) error {
			_, l, err := b.Claim(id, at)
			if err != nil {
				return err
			}
			return b.Approve(l, at)
		},
	} {
		b := newBook(t, room)
		stranger, agent := newAgent(t), newAgent(t)
		var flood []Entry
		for range room {
			flood = append(flood, stranger.submit(t, b, t0))
		}
		r := agent.request(t, t0, nil)
		sig := agent.sign(t, r)
		if _, err := b.Submit(r, sig, t0); !errors.Is(err, ErrFull) {
			t.Fatalf("%s: the agent's request met a full book and got %v", name, err)
		}
		at := t0.Add(10 * time.Second)
		if err := answer(b, flood[0].ID, at); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Submit(r, sig, at); err != nil {
			t.Fatalf("%s: one answer made no room: %v", name, err)
		}
		// All the rest of the flood answered: the book holds the agent's request and
		// room for as many as before.
		for _, e := range flood[1:] {
			if err := answer(b, e.ID, at); err != nil {
				t.Fatal(err)
			}
		}
		for range room - 1 {
			stranger.submit(t, b, at)
		}
		// The answers are still there for whoever asks, for a little while.
		if got, err := b.Get(flood[0].ID, at); err != nil || (got.Status != Denied && got.Status != Approved) {
			t.Fatalf("%s: the answer was not kept for the agent: %v, %v", name, got, err)
		}
	}
}

// An answered request is kept as little as will do: the agent's keys, label and
// signature are nobody's business once the owner has answered, and the book does
// not hold them longer.
func TestAnAnsweredRequestKeepsNothingButItsAnswerAndItsCode(t *testing.T) {
	for name, answer := range map[string]func(*Book, ID) error{
		"denied":   func(b *Book, id ID) error { return b.Deny(id, t0) },
		"approved": func(b *Book, id ID) error { return b.Approve(claim(t, b, id, t0), t0) },
	} {
		b := newBook(t, 8)
		e := newAgent(t).submit(t, b, t0)
		if err := answer(b, e.ID); err != nil {
			t.Fatal(err)
		}
		got, err := b.Get(e.ID, t0)
		if err != nil {
			t.Fatal(err)
		}
		if got.Request != (crypto.PairingRequest{}) || len(got.Signature) != 0 || len(b.entries[e.ID].sig) != 0 {
			t.Errorf("%s: the answered request still holds what the agent sent", name)
		}
		if got.Code != e.Code || got.ID != e.ID || !got.Received.Equal(e.Received) {
			t.Errorf("%s: the code, the id or the time did not stay: %v", name, got)
		}
		if strings.Contains(got.String(), label) || strings.Contains(e.String(), label) || strings.Contains(e.String(), e.Request.Signing.String()) {
			t.Errorf("%s: the description of the entry repeats the label or a key", name)
		}
	}
}

// A request that somebody claims and never finishes must not hold its place for
// ever: after a minute it is waiting again, where the owner can deny it.
func TestAClaimThatIsNeverFinishedLapses(t *testing.T) {
	b := newBook(t, 1)
	a := newAgent(t)
	e := a.submit(t, b, t0)
	claimed := t0.Add(10 * time.Second)
	lease := claim(t, b, e.ID, claimed)
	for name, tc := range map[string]struct {
		at   time.Duration
		want Status
	}{
		"at once":                              {0, Claimed},
		"half a minute later":                  {30 * time.Second, Claimed},
		"a nanosecond before a minute":         {time.Minute - 1, Claimed},
		"a minute later":                       {time.Minute, Waiting},
		"an hour later, given back, as it was": {time.Hour, 0},
	} {
		b2 := newBook(t, 1)
		b2.entries = b.copyOfEntries()
		got, err := b2.Get(e.ID, claimed.Add(tc.at))
		if tc.want == 0 {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || got.Status != tc.want {
			t.Errorf("%s: %v, %v, want %v", name, got, err, tc.want)
		}
	}
	// The lease of the lapsed claim still answers, as long as nobody else has:
	// an approval that is in the vault already is not lost for being slow.
	late := claimed.Add(time.Minute)
	b2 := newBook(t, 1)
	b2.entries = b.copyOfEntries()
	if err := b2.Approve(lease, late); err != nil {
		t.Fatalf("the lease of a lapsed claim: %v", err)
	}
	if got, err := b2.Get(e.ID, late); err != nil || got.Status != Approved {
		t.Fatalf("after that: %v, %v", got, err)
	}
	// But not once the owner has denied the request, and the owner can: it is waiting
	// again, and that frees the place.
	r := a.request(t, late, nil)
	sig := a.sign(t, r)
	if _, err := b.Submit(r, sig, late); !errors.Is(err, ErrFull) {
		t.Fatalf("while the lapsed request is waiting: %v", err)
	}
	if err := b.Deny(e.ID, late); err != nil {
		t.Fatalf("Deny of a request whose claim lapsed: %v", err)
	}
	if err := b.Approve(lease, late); !errors.Is(err, ErrState) {
		t.Fatalf("an approval of a request that was denied meanwhile: %v", err)
	}
	if _, err := b.Submit(r, sig, late); err != nil {
		t.Fatalf("after the denial: %v", err)
	}
}

// A claim that lapses after the request would have run out gives it a minute more,
// as giving it back does.
func TestAClaimThatLapsesAfterTheTimeOfTheRequestLeavesItAMinute(t *testing.T) {
	b := newBook(t, 8)
	e := newAgent(t).submit(t, b, t0)
	claimedAt := t0.Add(testTTL - time.Second)
	claim(t, b, e.ID, claimedAt)
	lapse := claimedAt.Add(time.Minute)
	for name, tc := range map[string]struct {
		at   time.Duration
		kept bool
	}{
		"at the lapse":             {0, true},
		"half a minute after":      {30 * time.Second, true},
		"a nanosecond before more": {time.Minute - 1, true},
		"a minute after":           {time.Minute, false},
	} {
		b2 := newBook(t, 8)
		b2.entries = b.copyOfEntries()
		got, err := b2.Get(e.ID, lapse.Add(tc.at))
		if (err == nil) != tc.kept || (err == nil && got.Status != Waiting) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

func TestTheOwnersListIsTheWaitingOnesOldestFirst(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	var ids []ID
	for i := range 5 {
		ids = append(ids, a.submit(t, b, t0.Add(time.Duration(i)*time.Second)).ID)
	}
	at := t0.Add(10 * time.Second)
	claim(t, b, ids[1], at)
	if err := b.Deny(ids[3], at); err != nil {
		t.Fatal(err)
	}
	var got []ID
	for _, e := range b.Pending(at) {
		got = append(got, e.ID)
	}
	want := []ID{ids[0], ids[2], ids[4]}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the list is %v, want %v", got, want)
	}
	// Two that came at the same moment keep a stable order.
	b2 := newBook(t, 8)
	first, second := a.submit(t, b2, t0), a.submit(t, b2, t0)
	list := b2.Pending(t0)
	if len(list) != 2 || string(list[0].ID[:]) >= string(list[1].ID[:]) {
		t.Fatalf("no stable order for %s and %s: %v", first.ID, second.ID, list)
	}
}

func TestARequestIsAnsweredOnceAndOnlyFromTheRightPlace(t *testing.T) {
	type step struct {
		do   string
		want error
	}
	for name, tc := range map[string][]step{
		"claim then approve":              {{"claim", nil}, {"approve", nil}},
		"deny":                            {{"deny", nil}},
		"claim, release, claim":           {{"claim", nil}, {"release", nil}, {"claim", nil}},
		"claim, release, deny":            {{"claim", nil}, {"release", nil}, {"deny", nil}},
		"claim twice":                     {{"claim", nil}, {"claim", ErrState}},
		"deny while it is claimed":        {{"claim", nil}, {"deny", ErrState}},
		"approve without a claim":         {{"approve", ErrState}},
		"release without a claim":         {{"release", ErrState}},
		"approve twice":                   {{"claim", nil}, {"approve", nil}, {"approve", ErrState}},
		"claim after the approval":        {{"claim", nil}, {"approve", nil}, {"claim", ErrState}},
		"deny after the approval":         {{"claim", nil}, {"approve", nil}, {"deny", ErrState}},
		"release after the approval":      {{"claim", nil}, {"approve", nil}, {"release", ErrState}},
		"claim after a denial":            {{"deny", nil}, {"claim", ErrState}},
		"approve after a denial":          {{"deny", nil}, {"approve", ErrState}},
		"deny twice":                      {{"deny", nil}, {"deny", ErrState}},
		"deny after a release, approve":   {{"claim", nil}, {"release", nil}, {"deny", nil}, {"approve", ErrState}},
		"claim, release, release":         {{"claim", nil}, {"release", nil}, {"release", ErrState}},
		"approve after release":           {{"claim", nil}, {"release", nil}, {"approve", ErrState}},
		"claim after a release, approve":  {{"claim", nil}, {"release", nil}, {"claim", nil}, {"approve", nil}},
		"claim, approve, release, deny":   {{"claim", nil}, {"approve", nil}, {"release", ErrState}, {"deny", ErrState}},
		"deny, release, approve":          {{"deny", nil}, {"release", ErrState}, {"approve", ErrState}},
		"release after a claim and deny":  {{"claim", nil}, {"deny", ErrState}, {"release", nil}},
		"claim, a denial, approve":        {{"claim", nil}, {"deny", ErrState}, {"approve", nil}},
		"a denial is not undone by claim": {{"deny", nil}, {"claim", ErrState}, {"release", ErrState}},
	} {
		b := newBook(t, 8)
		e := newAgent(t).submit(t, b, t0)
		// The lease of the latest claim, or one that was never given by any claim.
		lease := Lease{id: e.ID}
		for i, st := range tc {
			var err error
			switch st.do {
			case "claim":
				var l Lease
				_, l, err = b.Claim(e.ID, t0)
				if err == nil {
					lease = l
				}
			case "release":
				err = b.Release(lease, t0)
			case "approve":
				err = b.Approve(lease, t0)
			case "deny":
				err = b.Deny(e.ID, t0)
			}
			if !errors.Is(err, st.want) {
				t.Errorf("%s, step %d (%s): %v, want %v", name, i+1, st.do, err, st.want)
			}
		}
	}
}

func TestTheStatusGoesWhereTheAnswerTakesIt(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	e := a.submit(t, b, t0)
	var lease Lease
	for i, tc := range []struct {
		do   func() error
		want Status
	}{
		{func() error { return nil }, Waiting},
		{func() error {
			got, l, err := b.Claim(e.ID, t0)
			if err == nil && (got.Status != Claimed || got.ID != e.ID || got.Code != e.Code || got.Request != e.Request || l.ID() != e.ID) {
				err = fmt.Errorf("the claim returned %v", got)
			}
			lease = l
			return err
		}, Claimed},
		{func() error { return b.Release(lease, t0) }, Waiting},
		{func() error { _, l, err := b.Claim(e.ID, t0); lease = l; return err }, Claimed},
		{func() error { return b.Approve(lease, t0) }, Approved},
	} {
		if err := tc.do(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if got, err := b.Get(e.ID, t0); err != nil || got.Status != tc.want {
			t.Fatalf("step %d: status %v (%v), want %v", i, got.Status, err, tc.want)
		}
	}
	denied := a.submit(t, b, t0)
	if err := b.Deny(denied.ID, t0); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Get(denied.ID, t0); got.Status != Denied {
		t.Fatalf("a denied request is %v", got.Status)
	}
	for s, want := range map[Status]string{Waiting: "waiting", Claimed: "claimed", Approved: "approved", Denied: "denied", 0: "status(0)"} {
		if s.String() != want {
			t.Errorf("%d is %q, want %q", s, s.String(), want)
		}
	}
}

func TestAnUnknownRequestIsNotFoundWhateverIsAskedOfIt(t *testing.T) {
	b := newBook(t, 8)
	newAgent(t).submit(t, b, t0)
	var none ID
	if _, err := b.Get(none, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get: %v", err)
	}
	if _, _, err := b.Claim(none, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Claim: %v", err)
	}
	for name, f := range map[string]func(ID, time.Time) error{
		"Release": func(id ID, at time.Time) error { return b.Release(Lease{id: id, gen: 1}, at) },
		"Approve": func(id ID, at time.Time) error { return b.Approve(Lease{id: id, gen: 1}, at) },
		"Deny":    b.Deny,
	} {
		if err := f(none, t0); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A request that ran out is the same: not found, not "the wrong state".
	e := newAgent(t).submit(t, b, t0)
	late := t0.Add(testTTL)
	if _, _, err := b.Claim(e.ID, late); !errors.Is(err, ErrNotFound) {
		t.Errorf("Claim of a request that ran out: %v", err)
	}
	e2 := newAgent(t).submit(t, b, t0)
	if err := b.Deny(e2.ID, late); !errors.Is(err, ErrNotFound) {
		t.Errorf("Deny of a request that ran out: %v", err)
	}
	e3 := newAgent(t).submit(t, b, t0)
	if err := b.Approve(Lease{id: e3.ID, gen: 1}, late); !errors.Is(err, ErrNotFound) {
		t.Errorf("Approve of a request that was never claimed and ran out: %v", err)
	}
	e4 := newAgent(t).submit(t, b, t0)
	if err := b.Release(Lease{id: e4.ID, gen: 1}, late); !errors.Is(err, ErrNotFound) {
		t.Errorf("Release of a request that was never claimed and ran out: %v", err)
	}
}

// A claim belongs to whoever made it. The caller whose claim lapsed, and who then
// gives the request back or approves it, must not do that to the request as it is
// now, in the hands of somebody who claimed it since.
func TestALateCallerCannotAnswerAClaimThatIsSomebodyElses(t *testing.T) {
	b := newBook(t, 8)
	e := newAgent(t).submit(t, b, t0)
	first := claim(t, b, e.ID, t0)
	lapsed := t0.Add(time.Minute)
	second := claim(t, b, e.ID, lapsed)
	if err := b.Release(first, lapsed); !errors.Is(err, ErrState) {
		t.Fatalf("the first caller gave back the second's claim: %v", err)
	}
	if got, err := b.Get(e.ID, lapsed); err != nil || got.Status != Claimed {
		t.Fatalf("the second's claim was undone: %v, %v", got, err)
	}
	if err := b.Approve(first, lapsed); !errors.Is(err, ErrState) {
		t.Fatalf("the first caller approved on the second's claim: %v", err)
	}
	if err := b.Approve(second, lapsed); err != nil {
		t.Fatalf("the second's own approval: %v", err)
	}
	for name, l := range map[string]Lease{"the first": first, "the second": second} {
		if err := b.Approve(l, lapsed); !errors.Is(err, ErrState) {
			t.Errorf("%s approved a request that is answered: %v", name, err)
		}
		if err := b.Release(l, lapsed); !errors.Is(err, ErrState) {
			t.Errorf("%s gave back a request that is answered: %v", name, err)
		}
	}
}

// A lease that nobody was given answers nothing, whatever it names.
func TestALeaseThatNoClaimGaveAnswersNothing(t *testing.T) {
	b := newBook(t, 8)
	e := newAgent(t).submit(t, b, t0)
	for name, l := range map[string]Lease{
		"the zero lease":                 {},
		"the right request, no claim":    {id: e.ID},
		"the right request, a made-up n": {id: e.ID, gen: 1},
	} {
		if err := b.Approve(l, t0); err == nil {
			t.Errorf("%s approved a request that nobody claimed", name)
		}
		if err := b.Release(l, t0); err == nil {
			t.Errorf("%s gave back a request that nobody claimed", name)
		}
	}
	if got, err := b.Get(e.ID, t0); err != nil || got.Status != Waiting {
		t.Fatalf("the request is no longer waiting: %v, %v", got, err)
	}
	real := claim(t, b, e.ID, t0)
	if err := b.Approve(Lease{id: e.ID, gen: real.gen + 1}, t0); !errors.Is(err, ErrState) {
		t.Fatalf("a lease for a claim that was not made: %v", err)
	}
}

// Giving back a request whose claim has lapsed works, as long as nobody has claimed
// it since, and uses the lease up.
func TestAClaimThatLapsedCanStillBeGivenBackByItsOwner(t *testing.T) {
	b := newBook(t, 8)
	e := newAgent(t).submit(t, b, t0)
	lease := claim(t, b, e.ID, t0)
	at := t0.Add(90 * time.Second)
	if err := b.Release(lease, at); err != nil {
		t.Fatalf("Release of a lapsed claim: %v", err)
	}
	if got, err := b.Get(e.ID, at.Add(30*time.Second)); err != nil || got.Status != Waiting {
		t.Fatalf("after it was given back: %v, %v", got, err)
	}
	if err := b.Approve(lease, at); !errors.Is(err, ErrState) {
		t.Fatalf("the lease was not used up: %v", err)
	}
	if err := b.Release(lease, at); !errors.Is(err, ErrState) {
		t.Fatalf("the lease gave the request back twice: %v", err)
	}
}

// An approval that the vault has written must reach the agent even when the owner
// took their time: a request that is being answered is not forgotten under the
// one who is answering it.
func TestARequestBeingAnsweredIsNotForgottenUnderTheOneAnsweringIt(t *testing.T) {
	late := t0.Add(testTTL + 5*time.Second)
	claimed := func() (*Book, Lease) {
		b := newBook(t, 8)
		e := newAgent(t).submit(t, b, t0)
		return b, claim(t, b, e.ID, t0.Add(testTTL-time.Second))
	}
	b, lease := claimed()
	id := lease.ID()
	if got, err := b.Get(id, late); err != nil || got.Status != Claimed {
		t.Fatalf("a request being answered was forgotten: %+v, %v", got, err)
	}
	if n := len(b.Pending(late)); n != 0 {
		t.Fatalf("%d in the owner's list", n)
	}
	if n := b.Len(late); n != 1 {
		t.Fatalf("%d kept", n)
	}
	// Given back after its time, it is waiting for one more minute, so the owner can
	// try again; then it is forgotten.
	if err := b.Release(lease, late); err != nil {
		t.Fatalf("Release: %v", err)
	}
	for name, tc := range map[string]struct {
		at   time.Duration
		kept bool
	}{
		"at once":             {0, true},
		"half a minute later": {30 * time.Second, true},
		"a nanosecond before": {time.Minute - 1, true},
		"a minute later":      {time.Minute, false},
	} {
		b2 := newBook(t, 8)
		b2.entries = b.copyOfEntries()
		if n := len(b2.Pending(late.Add(tc.at))); (n == 1) != tc.kept {
			t.Errorf("a request given back, %s: %d in the owner's list", name, n)
		}
	}

	// Approved late, it stays for the agent to read for a while, and not for ever.
	for name, tc := range map[string]struct {
		at   time.Duration
		kept bool
	}{
		"at once":                  {0, true},
		"half a minute later":      {30 * time.Second, true},
		"a nanosecond before":      {time.Minute - 1, true},
		"when the answer runs out": {time.Minute, false},
		"long after the answer":    {time.Hour, false},
	} {
		b, l := claimed()
		if err := b.Approve(l, late); err != nil {
			t.Fatalf("%s: Approve: %v", name, err)
		}
		got, err := b.Get(l.ID(), late.Add(tc.at))
		if (err == nil) != tc.kept || (err == nil && got.Status != Approved) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestAnAnswerNeverShortensTheTimeARequestIsKept(t *testing.T) {
	b := newBook(t, 8)
	e := newAgent(t).submit(t, b, t0)
	if err := b.Deny(e.ID, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Get(e.ID, t0.Add(testTTL-time.Second)); err != nil || got.Status != Denied || !got.Expires.Equal(t0.Add(testTTL)) {
		t.Fatalf("a request that was denied early: %+v, %v", got, err)
	}
	if _, err := b.Get(e.ID, t0.Add(testTTL)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("it outlived its time: %v", err)
	}
}

func TestANewBookIsRefusedForWhatCannotWork(t *testing.T) {
	for name, tc := range map[string]struct {
		max    int
		ttl    time.Duration
		digits int
	}{
		"no room":        {0, testTTL, 6},
		"negative room":  {-1, testTTL, 6},
		"no time":        {8, 0, 6},
		"negative time":  {8, -time.Second, 6},
		"too few digits": {8, testTTL, 5},
		"too many":       {8, testTTL, 13},
	} {
		if _, err := New(tc.max, tc.ttl, testSkew, tc.digits); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for _, digits := range []int{6, 12} {
		if _, err := New(1, time.Nanosecond, 0, digits); err != nil {
			t.Errorf("%d digits: %v", digits, err)
		}
	}
	// A negative skew is none: a request from a second ago is refused, one from now is not.
	b, err := New(8, testTTL, -time.Hour, 6)
	if err != nil {
		t.Fatal(err)
	}
	a := newAgent(t)
	r := a.request(t, t0.Add(-time.Second), nil)
	if _, err := b.Submit(r, a.sign(t, r), t0); !errors.Is(err, crypto.ErrPairingStale) {
		t.Errorf("a negative skew let a request from a second ago in: %v", err)
	}
	a.submit(t, b, t0)
}

func TestTheCodeHasTheDigitsTheBookWasGiven(t *testing.T) {
	a := newAgent(t)
	for _, digits := range []int{6, 8, 12} {
		b, err := New(8, testTTL, testSkew, digits)
		if err != nil {
			t.Fatal(err)
		}
		e := a.submit(t, b, t0)
		want, _ := crypto.PairingCode(e.Request, digits)
		if len(e.Code) != digits || e.Code != want {
			t.Errorf("%d digits: %q, want %q", digits, e.Code, want)
		}
	}
}

func TestStatusAndIDsReadWell(t *testing.T) {
	id := ID{0xab, 0xcd}
	if !strings.HasPrefix(id.String(), "abcd") || len(id.String()) != 2*crypto.PairingIDSize {
		t.Fatalf("the id reads %q", id.String())
	}
}

func TestManyAtOnceNeverKeepMoreThanTheRoomAndNeverTwoAnswers(t *testing.T) {
	const room, senders = 8, 40
	b, err := New(room, testTTL, testSkew, 12)
	if err != nil {
		t.Fatal(err)
	}
	a := newAgent(t)
	reqs := make([]crypto.PairingRequest, senders)
	sigs := make([][]byte, senders)
	for i := range reqs {
		reqs[i] = a.request(t, t0, nil)
		sigs[i] = a.sign(t, reqs[i])
	}
	var (
		wg       sync.WaitGroup
		kept     atomic.Int32
		full     atomic.Int32
		mu       sync.Mutex
		keptByID = map[ID]bool{}
	)
	for i := range senders {
		wg.Go(func() {
			e, err := b.Submit(reqs[i], sigs[i], t0)
			switch {
			case err == nil:
				kept.Add(1)
				mu.Lock()
				keptByID[e.ID] = true
				mu.Unlock()
			case errors.Is(err, ErrFull):
				full.Add(1)
			default:
				t.Errorf("Submit: %v", err)
			}
			b.Pending(t0)
			b.Len(t0)
		})
	}
	wg.Wait()
	if kept.Load() != room || full.Load() != senders-room || b.Len(t0) != room || len(keptByID) != room {
		t.Fatalf("kept %d, refused %d, in the book %d (room %d)", kept.Load(), full.Load(), b.Len(t0), room)
	}

	// Each kept request is answered by many at once: one claim wins, and it can be
	// approved or given back, never both approved and denied.
	for id := range keptByID {
		var (
			wg               sync.WaitGroup
			claims, denials  atomic.Int32
			other, approvals atomic.Int32
			winner           atomic.Pointer[Lease]
		)
		for range 12 {
			wg.Go(func() {
				if _, l, err := b.Claim(id, t0); err == nil {
					claims.Add(1)
					winner.Store(&l)
				} else if !errors.Is(err, ErrState) {
					other.Add(1)
				}
			})
			wg.Go(func() {
				if err := b.Deny(id, t0); err == nil {
					denials.Add(1)
				} else if !errors.Is(err, ErrState) {
					other.Add(1)
				}
			})
		}
		wg.Wait()
		if claims.Load()+denials.Load() != 1 || other.Load() != 0 {
			t.Fatalf("%d claims and %d denials won (%d odd errors): one answer is the most there can be", claims.Load(), denials.Load(), other.Load())
		}
		if claims.Load() == 1 {
			for range 8 {
				wg.Go(func() {
					if b.Approve(*winner.Load(), t0) == nil {
						approvals.Add(1)
					}
				})
			}
			wg.Wait()
			if approvals.Load() != 1 {
				t.Fatalf("%d approvals of one claim", approvals.Load())
			}
		}
		if got, _ := b.Get(id, t0); got.Status != Approved && got.Status != Denied {
			t.Fatalf("the request ends %v", got.Status)
		}
	}
}

func TestTheCallerWritesDownAnewRequestBeforeItIsKept(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	r := a.request(t, t0, nil)
	sig := a.sign(t, r)
	now := t0.Add(2 * time.Second)

	var seen []Entry
	e, created, err := b.SubmitWith(r, sig, now, func(e Entry) error {
		seen = append(seen, e)
		return nil
	})
	if err != nil || !created {
		t.Fatalf("a new request: created %v, %v", created, err)
	}
	wantID, _ := r.ID()
	if len(seen) != 1 || seen[0].ID != ID(wantID) || seen[0].Status != Waiting || seen[0].Request != r || !bytes.Equal(seen[0].Signature, sig) {
		t.Fatalf("the caller was shown %+v", seen)
	}
	// What the caller was shown is what was kept, the code and the times included.
	if seen[0].Code != e.Code || !seen[0].Received.Equal(e.Received) || !seen[0].Expires.Equal(e.Expires) || e.ID != seen[0].ID {
		t.Fatalf("shown %+v, kept %+v", seen[0], e)
	}
	if b.Len(now) != 1 || len(b.Pending(now)) != 1 {
		t.Fatal("the request was not kept")
	}

	// The same request again is the request that is kept: the caller is not asked,
	// so that a request that is sent twice is written down once.
	again, created, err := b.SubmitWith(r, sig, now.Add(time.Second), func(Entry) error {
		t.Error("the caller was asked about a request that was kept already")
		return nil
	})
	if err != nil || created || again.ID != e.ID || b.Len(now) != 1 {
		t.Fatalf("a repeated request: created %v, %v, %d kept", created, err, b.Len(now))
	}
}

func TestARequestThatCannotBeWrittenDownIsNotKeptAndCanBeSentAgain(t *testing.T) {
	boom := errors.New("test: the log is full")
	b := newBook(t, 1)
	a := newAgent(t)
	r := a.request(t, t0, nil)
	sig := a.sign(t, r)
	now := t0.Add(time.Second)

	e, created, err := b.SubmitWith(r, sig, now, func(Entry) error { return boom })
	if !errors.Is(err, boom) || created || e.ID != (ID{}) || e.Code != "" || len(e.Signature) != 0 {
		t.Fatalf("got %+v, created %v, %v", e, created, err)
	}
	id, _ := r.ID()
	if b.Len(now) != 0 || len(b.Pending(now)) != 0 {
		t.Fatal("a request that was not written down is kept")
	}
	if _, err := b.Get(ID(id), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("it can be read: %v", err)
	}
	// It took no place (the book holds one), and it was never shown, so it is not
	// one that was forgotten: the same bytes are kept at the next try.
	if _, created, err := b.SubmitWith(r, sig, now.Add(time.Second), func(Entry) error { return nil }); err != nil || !created {
		t.Fatalf("the same request, sent again: created %v, %v", created, err)
	}
	if b.Len(now) != 1 {
		t.Fatalf("%d are kept", b.Len(now))
	}
}

func TestTheCallerIsNotAskedAboutARequestThatIsRefused(t *testing.T) {
	a := newAgent(t)
	ask := func(t *testing.T) func(Entry) error {
		return func(Entry) error {
			t.Error("the caller was asked about a request that the book refuses")
			return nil
		}
	}
	t.Run("a signature that is not the request's", func(t *testing.T) {
		b := newBook(t, 8)
		r := a.request(t, t0, nil)
		sig := a.sign(t, r)
		other := a.request(t, t0, nil)
		if _, _, err := b.SubmitWith(other, sig, t0, ask(t)); !errors.Is(err, crypto.ErrBadSignature) {
			t.Fatal(err)
		}
	})
	t.Run("a time off the clock", func(t *testing.T) {
		b := newBook(t, 8)
		r := a.request(t, t0, nil)
		if _, _, err := b.SubmitWith(r, a.sign(t, r), t0.Add(time.Hour), ask(t)); !errors.Is(err, crypto.ErrPairingStale) {
			t.Fatal(err)
		}
	})
	t.Run("a request that is too old to be kept", func(t *testing.T) {
		b, err := New(8, time.Minute, 10*time.Minute, 12) // the skew allows what the lifetime does not
		if err != nil {
			t.Fatal(err)
		}
		r := a.request(t, t0, nil)
		if _, _, err := b.SubmitWith(r, a.sign(t, r), t0.Add(2*time.Minute), ask(t)); !errors.Is(err, ErrExpired) {
			t.Fatal(err)
		}
	})
	t.Run("a code that another request has", func(t *testing.T) {
		b := newBookDigits(t, 8, 6)
		r1, r2 := findSameCode(t, a, t0, 6)
		if _, err := b.Submit(r1, a.sign(t, r1), t0); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.SubmitWith(r2, a.sign(t, r2), t0, ask(t)); !errors.Is(err, ErrCodeTaken) {
			t.Fatal(err)
		}
	})
	t.Run("a book with no room", func(t *testing.T) {
		b := newBook(t, 1)
		a.submit(t, b, t0)
		r := a.request(t, t0, nil)
		if _, _, err := b.SubmitWith(r, a.sign(t, r), t0, ask(t)); !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
		if b.Len(t0) != 1 {
			t.Fatal("the request that was kept was pushed out")
		}
	})
}

// Nothing is answered for a request, and nothing is learned of it, while the
// caller is writing it down: the book is locked, and the request is in no list.
func TestARequestIsInNoListWhileItIsBeingWrittenDown(t *testing.T) {
	b := newBook(t, 8)
	a := newAgent(t)
	r := a.request(t, t0, nil)
	sig := a.sign(t, r)
	id, _ := r.ID()

	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := b.SubmitWith(r, sig, t0, func(Entry) error {
			close(inside)
			<-release
			return nil
		})
		done <- err
	}()
	<-inside
	read := make(chan string, 1)
	go func() {
		// This waits for the lock, so it sees the book after the request is kept.
		_, err := b.Get(ID(id), t0)
		read <- fmt.Sprint(err)
	}()
	select {
	case got := <-read:
		t.Fatalf("the book answered while the request was being written down: %s", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := <-read; got != "<nil>" {
		t.Fatalf("after the request was kept: %s", got)
	}
}
