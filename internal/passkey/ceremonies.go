package passkey

import (
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/store"
)

// Ceremonies keeps the registrations and logins that are waiting for the owner to
// answer the browser's prompt. Each is kept in memory for a short time and taken
// out exactly once: whether the answer is right or wrong, a second answer to the
// same ceremony finds nothing, so a recorded answer cannot be sent again. It is
// safe for concurrent use.
//
// Nothing here is written to the vault file. A restart forgets the ceremonies
// that were waiting, and the owner begins again.
type Ceremonies struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	pending map[store.ID]pendingCeremony
}

type pendingCeremony struct {
	state   State
	created time.Time
}

// NewCeremonies returns a Ceremonies that holds at most max ceremonies, each for
// at most ttl. max is at least 1.
func NewCeremonies(max int, ttl time.Duration) *Ceremonies {
	return &Ceremonies{max: max, ttl: ttl, pending: map[store.ID]pendingCeremony{}}
}

// Put keeps the state and returns the id the browser will give back with its
// answer: 16 random bytes, which say nothing and are no secret of their own (the
// challenge, which only the browser and the authenticator use, is what makes an
// answer fit this ceremony).
//
// A new registration replaces the one that same owner had begun. When the room is
// full, the oldest login ceremony makes way for the new one (and only if there is
// none, the oldest registration), so that somebody who begins logins over and over
// pushes out other logins but not, as long as there are logins to drop, a
// registration the owner signed for.
func (c *Ceremonies) Put(st State, now time.Time) (store.ID, error) {
	id, err := store.NewID()
	if err != nil {
		return store.ID{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purge(now)
	if st.kind == KindRegistration {
		for other, p := range c.pending {
			if p.state.kind == KindRegistration && p.state.owner == st.owner {
				delete(c.pending, other)
			}
		}
	}
	for len(c.pending) >= c.max {
		c.dropOldest()
	}
	c.pending[id] = pendingCeremony{state: st, created: now}
	return id, nil
}

// Take removes the ceremony with this id and returns its state, if it is there,
// has not run out, is of the kind asked for and (for a registration) belongs to
// this owner. The ceremony is removed even when it is refused for being of
// another kind or owner, so a wrong guess costs the ceremony.
func (c *Ceremonies) Take(id store.ID, kind Kind, owner store.ID, now time.Time) (State, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.pending[id]
	if !ok {
		return State{}, false
	}
	delete(c.pending, id)
	if !now.Before(p.created.Add(c.ttl)) || now.Before(p.created) {
		return State{}, false
	}
	if p.state.kind != kind || (kind == KindRegistration && p.state.owner != owner) {
		return State{}, false
	}
	return p.state, true
}

// Len is the number of ceremonies waiting that have not run out at now.
func (c *Ceremonies) Len(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purge(now)
	return len(c.pending)
}

func (c *Ceremonies) purge(now time.Time) {
	for id, p := range c.pending {
		if !now.Before(p.created.Add(c.ttl)) || now.Before(p.created) {
			delete(c.pending, id)
		}
	}
}

// dropOldest removes the oldest login ceremony, or the oldest ceremony if there is
// no login among them. The caller holds the lock.
func (c *Ceremonies) dropOldest() {
	var oldest store.ID
	var found, foundLogin bool
	var at time.Time
	for id, p := range c.pending {
		login := p.state.kind == KindLogin
		switch {
		case !found, login && !foundLogin, login == foundLogin && p.created.Before(at):
			oldest, at, found, foundLogin = id, p.created, true, login
		}
	}
	if found {
		delete(c.pending, oldest)
	}
}
