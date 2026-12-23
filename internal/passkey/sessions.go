package passkey

import (
	"errors"
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// Session is a login that was granted: who logged in, with which passkey, and
// until when.
type Session struct {
	// Owner is the owner key entry the passkey was registered by, and Passkey the
	// passkey that was used.
	Owner, Passkey store.ID
	// Started is when the login was granted. Expires is when it ends if nothing
	// more happens: the earlier of the end of its lifetime and the idle time after
	// the last request.
	Started, Expires time.Time
}

// Sessions keeps the logins that are in force. Everything is in memory and short:
// a login ends after its lifetime however busy it is, ends after the idle time
// without a request, and never outlives the server's process. What the vault holds
// is the id of each session (a hash), never the token that the browser holds. It
// is safe for concurrent use.
type Sessions struct {
	mu       sync.Mutex
	max      int
	lifetime time.Duration
	idle     time.Duration
	live     map[crypto.SessionID]*liveSession
}

type liveSession struct {
	owner, passkey    store.ID
	started, lastSeen time.Time
}

// NewSessions returns a Sessions that holds at most max logins, each for at most
// lifetime and idle for at most idle.
func NewSessions(max int, lifetime, idle time.Duration) *Sessions {
	return &Sessions{max: max, lifetime: lifetime, idle: idle, live: map[crypto.SessionID]*liveSession{}}
}

// Start grants a login and returns its token, to be sent to the browser once as a
// cookie, and the session. When the room is full, the login that has been idle the
// longest ends first.
func (s *Sessions) Start(owner, passkey store.ID, now time.Time) (string, Session, error) {
	if owner.IsZero() || passkey.IsZero() {
		return "", Session{}, errors.New("passkeys: a session needs an owner and a passkey")
	}
	token, id, err := crypto.NewSessionToken()
	if err != nil {
		return "", Session{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purge(now)
	for len(s.live) >= s.max {
		s.dropIdlest()
	}
	l := &liveSession{owner: owner, passkey: passkey, started: now, lastSeen: now}
	s.live[id] = l
	return token, s.view(l), nil
}

// Lookup finds the login a cookie value belongs to and counts the request as
// activity. A value that is not a token, a login that does not exist, one that has
// ended (its lifetime is over or it was idle too long) and a clock that is before
// the login began all give false; a login that has ended is forgotten at once.
func (s *Sessions) Lookup(token string, now time.Time) (Session, bool) {
	id, err := crypto.SessionTokenID(token)
	if err != nil {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.live[id]
	if !ok {
		return Session{}, false
	}
	if s.over(l, now) {
		delete(s.live, id)
		return Session{}, false
	}
	if now.After(l.lastSeen) {
		l.lastSeen = now
	}
	return s.view(l), true
}

// End ends the login a cookie value belongs to, and reports whether there was one.
func (s *Sessions) End(token string) bool {
	id, err := crypto.SessionTokenID(token)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.live[id]
	delete(s.live, id)
	return ok
}

// EndPasskey ends every login that was made with a passkey, and returns how many.
// It is what removing a passkey does: a login made with it does not outlive it.
func (s *Sessions) EndPasskey(passkey store.ID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	for id, l := range s.live {
		if l.passkey == passkey {
			delete(s.live, id)
			n++
		}
	}
	return n
}

// EndAll ends every login, and returns how many there were.
func (s *Sessions) EndAll() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.live)
	clear(s.live)
	return n
}

// Len is the number of logins in force at now.
func (s *Sessions) Len(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purge(now)
	return len(s.live)
}

// Lifetime is how long a login lasts at most, and Idle how long it lasts without
// a request. The cookie is given the first.
func (s *Sessions) Lifetime() time.Duration { return s.lifetime }

// Idle is how long a login lasts without a request.
func (s *Sessions) Idle() time.Duration { return s.idle }

// over reports whether a login has ended at now. A login ends at the instant its
// lifetime or idle time is up, not after it, and one that seems to begin after now
// (the clock was set back) is over, since nothing says how long ago it began. A
// request whose clock reading is a little before the last one (two requests that
// arrive together read the clock before they take turns) does not end a login.
func (s *Sessions) over(l *liveSession, now time.Time) bool {
	return now.Before(l.started) ||
		!now.Before(l.started.Add(s.lifetime)) || !now.Before(l.lastSeen.Add(s.idle))
}

func (s *Sessions) view(l *liveSession) Session {
	end := l.started.Add(s.lifetime)
	if idle := l.lastSeen.Add(s.idle); idle.Before(end) {
		end = idle
	}
	return Session{Owner: l.owner, Passkey: l.passkey, Started: l.started, Expires: end}
}

func (s *Sessions) purge(now time.Time) {
	for id, l := range s.live {
		if s.over(l, now) {
			delete(s.live, id)
		}
	}
}

// dropIdlest ends the login that was last used the longest ago. The caller holds
// the lock.
func (s *Sessions) dropIdlest() {
	var idlest crypto.SessionID
	var at time.Time
	first := true
	for id, l := range s.live {
		if first || l.lastSeen.Before(at) {
			idlest, at, first = id, l.lastSeen, false
		}
	}
	if !first {
		delete(s.live, idlest)
	}
}
