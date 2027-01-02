// Package pairing keeps the agents that have asked to be paired and are waiting
// for the owner's answer.
//
// An agent signs a pairing request ([crypto.SignPairingRequest]) and sends it to
// the vault; the vault keeps it here, with the code the owner will compare, until
// the owner approves it, denies it or it runs out. Nothing here is trusted or
// written to the vault file: the requests are in memory only, a restart forgets
// them and the agent asks again, and the owner's approval is a signed record that
// the store keeps ([store.Store.AddAgent]) and checks on its own.
//
// What the book does and does not do:
//
//   - It checks that each request is whole, signed by the key it names and dated
//     within the clock skew. That is proof that the sender holds the key, not a
//     reason to trust the key.
//   - It never lets a request push another out. When as many requests are
//     waiting as it holds it refuses the new one, because a request that the
//     owner is about to approve must not be the one that makes room for somebody
//     else's. Anybody who can reach the vault can fill the book with requests of
//     their own, so the route that feeds it must have its own limit on how fast it
//     takes them, and must apply it before [Book.Submit], whose signature check
//     costs the most; the owner clears what they do not know by denying it, and a
//     request that has been answered no longer takes a place.
//   - It lets the caller write a request down before the request is kept
//     ([Book.SubmitWith]): a request that cannot be written down is not kept, and
//     nobody can see or answer a request in the moment between the two.
//   - It never lets two requests share a code, and it never gives a code out
//     again while the request that had it is still kept, so the digits the owner
//     reads out identify one request.
//   - It gives a request one answer: a request is claimed by whoever is answering
//     it, and is then approved or given back, so an approval and a denial cannot
//     both happen to it. A claim is a lease of a minute, so one that is never
//     finished does not hold a place for ever.
//   - It does not know who is asking. The caller makes sure that an answer comes
//     from the owner, and that an approved agent's keys are the keys of the
//     request the owner saw.
package pairing

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// ID names a pairing request. It is [crypto.PairingRequest.ID]: derived from the
// signed bytes, so an agent that sends the same request twice gets the same one.
type ID [crypto.PairingIDSize]byte

// String is the id in hexadecimal.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Status is where a request stands.
type Status uint8

const (
	// Waiting means nobody has answered the request yet.
	Waiting Status = iota + 1
	// Claimed means somebody is answering it now: they have taken it to approve
	// it, and it is either approved or given back. It cannot be denied meanwhile.
	Claimed
	// Approved means the owner approved it.
	Approved
	// Denied means the owner denied it.
	Denied
)

func (s Status) String() string {
	switch s {
	case Waiting:
		return "waiting"
	case Claimed:
		return "claimed"
	case Approved:
		return "approved"
	case Denied:
		return "denied"
	default:
		return fmt.Sprintf("status(%d)", uint8(s))
	}
}

// answerKept is the least time an answer stays for the agent to read, counted from
// when it was given. A request that is answered in its last moments would
// otherwise be forgotten before the agent, who asks every few seconds, could see
// what became of it.
const answerKept = time.Minute

// claimKept is how long a claim holds the request: whoever claimed it approves it
// or gives it back within that time, or the request is waiting again. It is long
// for the one thing that is done in between, a write to the vault's file.
const claimKept = time.Minute

// Errors of the book. None of them repeats a key, a label or a code.
var (
	// ErrFull means as many requests are kept as the book holds. The new one is
	// refused and none of those kept is dropped.
	ErrFull = errors.New("pairing: too many requests are waiting")
	// ErrCodeTaken means another request that is still kept has the same code. The
	// agent signs a new request, which has a new nonce and so a new code.
	ErrCodeTaken = errors.New("pairing: another request has the same code")
	// ErrExpired means the request is older than a request may be, so it could not
	// be kept for any time at all.
	ErrExpired = errors.New("pairing: the request has run out")
	// ErrNotFound means there is no such request, or it has run out. Both are one
	// answer, so that nobody learns which requests there once were.
	ErrNotFound = errors.New("pairing: no such request")
	// ErrState means the request is not where the call needs it to be: it was
	// answered already, or somebody else is answering it.
	ErrState = errors.New("pairing: the request cannot be answered in the state it is in")
)

// Entry is a request as the book holds it. It is a copy: nothing done to it
// changes the book.
type Entry struct {
	ID ID
	// Request and Signature are exactly what the agent sent. They have been
	// checked for proof of possession, and for nothing else. Once the request has
	// been answered they are empty: nobody needs them then, and the book keeps
	// only what it needs to tell the agent the answer and to keep the code from
	// coming back.
	Request   crypto.PairingRequest
	Signature []byte
	// Code is the digits that the owner and the agent compare.
	Code string
	// Received is when the vault took the request, and Expires when it is
	// forgotten. An answer, or a request given back, may keep it a little longer
	// ([answerKept]).
	Received time.Time
	Expires  time.Time
	Status   Status
}

// String says where the request stands, and leaves out its keys, its signature and
// its label, so an entry that is printed or logged shows nothing more than that.
func (e Entry) String() string {
	return fmt.Sprintf("request %s %s, received %s, expires %s",
		e.ID, e.Status, e.Received.UTC().Format(time.RFC3339), e.Expires.UTC().Format(time.RFC3339))
}

type entry struct {
	req          crypto.PairingRequest
	sig          []byte
	code         string
	received     time.Time
	deadline     time.Time
	claimedUntil time.Time
	// claims counts the claims of the request, given back or lapsed or not: the
	// lease of the latest one is the one that holds it.
	claims uint64
	status Status
}

// keepUntil makes the entry last at least until at, and never shortens it.
func (e *entry) keepUntil(at time.Time) {
	if at.After(e.deadline) {
		e.deadline = at
	}
}

// busy says whether the entry takes one of the places: it is waiting for an answer
// or somebody is answering it.
func (e *entry) busy() bool { return e.status == Waiting || e.status == Claimed }

func (e *entry) view(id ID) Entry {
	return Entry{
		ID: id, Request: e.req, Signature: append([]byte(nil), e.sig...), Code: e.code,
		Received: e.received, Expires: e.deadline, Status: e.status,
	}
}

// Book keeps the requests. It is safe for concurrent use.
type Book struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	skew    time.Duration
	digits  int
	entries map[ID]*entry
}

// New returns an empty Book that keeps at most room requests, each for ttl, takes
// only requests dated within skew of the time it is given (a negative skew is
// none, as for [crypto.VerifyPairingRequest]), and gives each the code of digits
// digits ([crypto.PairingCode]).
func New(room int, ttl, skew time.Duration, digits int) (*Book, error) {
	switch {
	case room < 1:
		return nil, errors.New("pairing: the book must hold at least one request")
	case ttl <= 0:
		return nil, errors.New("pairing: a request must be kept for some time")
	case digits < crypto.MinPairingCodeDigits || digits > crypto.MaxPairingCodeDigits:
		return nil, crypto.ErrBadCodeLength
	}
	return &Book{max: room, ttl: ttl, skew: skew, digits: digits, entries: map[ID]*entry{}}, nil
}

// Submit checks a request and keeps it, and returns it as kept. The errors are
// those of [crypto.VerifyPairingRequest] (the request is not whole, the signature
// is not its own, or it is dated outside the skew) and [ErrExpired],
// [ErrCodeTaken] and [ErrFull]. The signature is checked first and the room last,
// so that is the cost of a request that is refused: a limit on how fast requests
// come belongs in front of this call.
//
// A request that is kept already, whatever has become of it, is returned as it
// stands and is not kept a second time: an agent whose answer was lost sends the
// same request again and finds it where it was. The signature of the first is the
// one kept.
//
// A request is kept for ttl from the later of the time it is dated and the time
// it arrived, and one dated ttl or more ago is refused. So the bytes of a request
// that has been forgotten are never good again, and the code of it never
// comes back, however the skew is set and whichever way the agent's clock is off.
func (b *Book) Submit(req crypto.PairingRequest, signature []byte, now time.Time) (Entry, error) {
	e, _, err := b.SubmitWith(req, signature, now, nil)
	return e, err
}

// SubmitWith is [Book.Submit] for a caller that must write down that a request
// came before the request is kept, as the vault does with its audit log. It makes
// every check Submit makes, and when the request is new and is going to be kept it
// calls before with the request as it will be kept. If before returns an error,
// nothing is kept, no place is taken, the request can be sent again, and the
// error is returned as before gave it. It returns whether the request was kept by
// this call: false for one that was kept already, which is returned as it stands
// and for which before is not called.
//
// before runs with the book locked, so the request is in no list, and nothing
// else can answer for it, until it has returned. It must be short, and must not
// call the book. The book is no more than one write away from the log, which is
// what a request that is taken at a limited rate can afford.
func (b *Book) SubmitWith(req crypto.PairingRequest, signature []byte, now time.Time, before func(Entry) error) (Entry, bool, error) {
	if err := crypto.VerifyPairingRequest(req, signature, now, b.skew); err != nil {
		return Entry{}, false, err
	}
	raw, err := req.ID()
	if err != nil {
		return Entry{}, false, err
	}
	code, err := crypto.PairingCode(req, b.digits)
	if err != nil {
		return Entry{}, false, err
	}
	id := ID(raw)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.purge(now)
	if e, ok := b.entries[id]; ok {
		return e.view(id), false, nil
	}
	dated := time.Unix(req.Time, 0)
	if !now.Before(dated.Add(b.ttl)) {
		return Entry{}, false, ErrExpired
	}
	for _, e := range b.entries {
		if e.code == code {
			return Entry{}, false, ErrCodeTaken
		}
	}
	if b.places() >= b.max {
		return Entry{}, false, ErrFull
	}
	from := now
	if dated.After(from) {
		from = dated
	}
	e := &entry{
		req: req, sig: append([]byte(nil), signature...), code: code,
		received: now, deadline: from.Add(b.ttl), status: Waiting,
	}
	if before != nil {
		if err := before(e.view(id)); err != nil {
			return Entry{}, false, err
		}
	}
	b.entries[id] = e
	return e.view(id), true, nil
}

// Get returns the request with this id as it stands, whatever it has become, or
// [ErrNotFound]. It is what the agent asks for to learn the answer.
func (b *Book) Get(id ID, now time.Time) (Entry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.find(id, now)
	if !ok {
		return Entry{}, ErrNotFound
	}
	return e.view(id), nil
}

// Pending returns the requests that nobody has answered, oldest first, for the
// owner to read. Those that somebody is answering are not in it.
func (b *Book) Pending(now time.Time) []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.purge(now)
	var out []Entry
	for id, e := range b.entries {
		if e.status == Waiting {
			out = append(out, e.view(id))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Received.Equal(out[j].Received) {
			return out[i].Received.Before(out[j].Received)
		}
		return string(out[i].ID[:]) < string(out[j].ID[:])
	})
	return out
}

// Len is the number of requests kept at now, whatever has become of them.
func (b *Book) Len(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.purge(now)
	return len(b.entries)
}

// Lease is the right to answer one claimed request, which [Book.Claim] gives to
// whoever claimed it and [Book.Approve] and [Book.Release] ask for. It is the
// claim itself: once the request has been claimed again by somebody else, or given
// back, a lease that was made before is of no use, so a caller that was slow cannot
// answer, or give back, a request that is now somebody else's.
type Lease struct {
	id  ID
	gen uint64
}

// ID is the request the lease is for.
func (l Lease) ID() ID { return l.id }

// Claim takes a waiting request to answer it, and returns it with the lease that
// answers it. Whoever claims a request must then call [Book.Approve] or
// [Book.Release] with the lease, however they end (so with a defer); meanwhile
// nobody else can claim it or deny it. A claim that is not finished within a minute
// lapses, and the request is waiting again, so that a claim that was never finished
// does not take a place for ever. The lease of a lapsed claim still answers the
// request for as long as nobody has claimed it again, denied it or answered it, so
// an approval that is already in the vault is not lost for being slow. It is
// [ErrNotFound] if there is no such request, and [ErrState] if it is not waiting.
func (b *Book) Claim(id ID, now time.Time) (Entry, Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.find(id, now)
	if !ok {
		return Entry{}, Lease{}, ErrNotFound
	}
	if e.status != Waiting {
		return Entry{}, Lease{}, ErrState
	}
	e.status = Claimed
	e.claimedUntil = now.Add(claimKept)
	e.claims++
	return e.view(id), Lease{id: id, gen: e.claims}, nil
}

// Release gives a claimed request back, because it was not approved after all: it
// is waiting again and can be claimed or denied, and is kept for at least another
// minute, so that a request that was claimed in its last moments is there for the
// owner to try again. The lease is used up. It is [ErrNotFound] if there is no such
// request and [ErrState] if the lease is not the one that holds it now.
func (b *Book) Release(l Lease, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, err := b.leased(l, now)
	if err != nil {
		return err
	}
	e.status = Waiting
	e.claims++
	e.keepUntil(now.Add(answerKept))
	return nil
}

// Approve records that a claimed request was approved, which the agent will read
// as its answer. It is [ErrNotFound] if there is no such request and [ErrState] if
// the lease is not the one that holds it now.
func (b *Book) Approve(l Lease, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, err := b.leased(l, now)
	if err != nil {
		return err
	}
	e.finish(Approved, now)
	return nil
}

// Deny records that a waiting request was denied. A request that somebody is
// answering cannot be denied: it is [ErrState], as it is for one that has been
// answered. It is [ErrNotFound] if there is no such request.
func (b *Book) Deny(id ID, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.find(id, now)
	if !ok {
		return ErrNotFound
	}
	if e.status != Waiting {
		return ErrState
	}
	e.finish(Denied, now)
	return nil
}

// leased returns the entry that the lease holds: the request is still kept, the
// lease is the latest claim of it, and the request is still claimed or (its claim
// having lapsed) waiting, not answered. The caller holds the lock.
func (b *Book) leased(l Lease, now time.Time) (*entry, error) {
	e, ok := b.find(l.id, now)
	if !ok {
		return nil, ErrNotFound
	}
	if l.gen == 0 || e.claims != l.gen || (e.status != Claimed && e.status != Waiting) {
		return nil, ErrState
	}
	return e, nil
}

// finish records the answer. Nobody needs the request any more, and an answered
// request takes no place, so it is kept as little as will do.
func (e *entry) finish(answer Status, now time.Time) {
	e.status = answer
	e.keepUntil(now.Add(answerKept))
	e.req, e.sig = crypto.PairingRequest{}, nil
}

// find returns the entry with this id, if it is kept at now. The caller holds the
// lock.
func (b *Book) find(id ID, now time.Time) (*entry, bool) {
	b.purge(now)
	e, ok := b.entries[id]
	return e, ok
}

// purge lets go of the claims that have lapsed, and forgets the entries that have
// run out. A claim that has lapsed is a request given back, at the moment its time
// was up. An entry that somebody is answering is not forgotten under them, however
// long the request has been kept, so that an approval that is already in the vault
// cannot be lost between the vault and the agent. The caller holds the lock.
func (b *Book) purge(now time.Time) {
	for id, e := range b.entries {
		if e.status == Claimed && !now.Before(e.claimedUntil) {
			e.status = Waiting
			e.keepUntil(e.claimedUntil.Add(answerKept))
		}
		if e.status != Claimed && !now.Before(e.deadline) {
			delete(b.entries, id)
		}
	}
}

// places is how many of the places the book holds are taken: the requests that
// wait for an answer and the ones somebody is answering. The caller holds the lock.
func (b *Book) places() int {
	n := 0
	for _, e := range b.entries {
		if e.busy() {
			n++
		}
	}
	return n
}
