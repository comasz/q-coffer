package passkey

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

var (
	ownerID   = store.ID{0x10}
	passkeyID = store.ID{0x20}
)

func newSessions() *Sessions { return NewSessions(4, time.Hour, 15*time.Minute) }

func TestALoginIsFoundByItsTokenAndByNothingElse(t *testing.T) {
	s := newSessions()
	token, sess, err := s.Start(ownerID, passkeyID, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != crypto.SessionTokenLen || sess.Owner != ownerID || sess.Passkey != passkeyID || !sess.Started.Equal(t0) {
		t.Fatalf("the session: %q %+v", token, sess)
	}
	got, ok := s.Lookup(token, t0.Add(time.Minute))
	if !ok || got.Owner != ownerID || got.Passkey != passkeyID {
		t.Fatalf("the login was not found: %+v %v", got, ok)
	}
	other, _, _ := s.Start(ownerID, passkeyID, t0)
	for name, text := range map[string]string{
		"another login's token": other,
		"nothing":               "",
		"the id of the token":   strings.Repeat("A", crypto.SessionTokenLen),
		"a token of one more":   token + "A",
		"a token with a change": token[:len(token)-2] + "AA",
	} {
		if name == "another login's token" {
			if _, ok := s.Lookup(text, t0); !ok {
				t.Error("another login's own token was not found")
			}
			continue
		}
		if _, ok := s.Lookup(text, t0); ok {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestOnlyTheHashOfATokenIsKept(t *testing.T) {
	s := newSessions()
	token, _, _ := s.Start(ownerID, passkeyID, t0)
	for id := range s.live {
		if strings.Contains(string(id[:]), token) || string(id[:]) == token {
			t.Fatal("the vault keeps the token itself")
		}
		want, err := crypto.SessionTokenID(token)
		if err != nil || id != want {
			t.Fatal("what is kept is not the id of the token")
		}
	}
	if len(s.live) != 1 {
		t.Fatal("one login, one entry")
	}
}

func TestALoginEndsAtItsLifetimeHoweverBusyItIs(t *testing.T) {
	s := newSessions() // an hour, 15 minutes idle
	token, _, _ := s.Start(ownerID, passkeyID, t0)
	// Busy: a request every 10 minutes keeps it idle-fresh, but not past the hour.
	for i := 1; i <= 5; i++ {
		if _, ok := s.Lookup(token, t0.Add(time.Duration(i)*10*time.Minute)); !ok {
			t.Fatalf("the login ended after %d minutes of being used", i*10)
		}
	}
	if _, ok := s.Lookup(token, t0.Add(time.Hour-time.Nanosecond)); !ok {
		t.Fatal("the login ended before its hour was up")
	}
	if _, ok := s.Lookup(token, t0.Add(time.Hour)); ok {
		t.Fatal("the login went on after its hour, because it was busy")
	}
	if _, ok := s.Lookup(token, t0.Add(time.Hour+time.Second)); ok {
		t.Fatal("an ended login came back")
	}
}

func TestALoginEndsWhenItHasBeenIdleTooLong(t *testing.T) {
	s := newSessions()
	token, _, _ := s.Start(ownerID, passkeyID, t0)
	if _, ok := s.Lookup(token, t0.Add(15*time.Minute-time.Nanosecond)); !ok {
		t.Fatal("it ended before the idle time was up")
	}
	// That request counted, so the idle time starts again from it.
	if _, ok := s.Lookup(token, t0.Add(15*time.Minute-time.Nanosecond+14*time.Minute)); !ok {
		t.Fatal("a request did not renew the idle time")
	}
	if _, ok := s.Lookup(token, t0.Add(29*time.Minute-time.Nanosecond+15*time.Minute)); ok {
		t.Fatal("it went on after the idle time")
	}
	token2, _, _ := s.Start(ownerID, passkeyID, t0)
	if _, ok := s.Lookup(token2, t0.Add(15*time.Minute)); ok {
		t.Fatal("it went on at the very end of the idle time")
	}
}

func TestTheEndOfALoginIsTheEarlierOfTheTwo(t *testing.T) {
	s := newSessions() // an hour, 15 minutes idle
	token, sess, _ := s.Start(ownerID, passkeyID, t0)
	if !sess.Expires.Equal(t0.Add(15 * time.Minute)) {
		t.Fatalf("a new login ends %v after it began", sess.Expires.Sub(t0))
	}
	for _, c := range []struct{ minute, wantEnd int }{{10, 25}, {20, 35}, {30, 45}, {40, 55}, {50, 60}, {55, 60}} {
		got, ok := s.Lookup(token, t0.Add(time.Duration(c.minute)*time.Minute))
		want := t0.Add(time.Duration(c.wantEnd) * time.Minute)
		if !ok || !got.Expires.Equal(want) {
			t.Fatalf("at minute %d the login ends at %v, want %v (ok=%v)", c.minute, got.Expires, want, ok)
		}
	}
}

func TestSettingTheClockBackEndsALogin(t *testing.T) {
	s := newSessions()
	token, _, _ := s.Start(ownerID, passkeyID, t0)
	if _, ok := s.Lookup(token, t0.Add(-time.Second)); ok {
		t.Fatal("a login that began after the clock's time was accepted")
	}
	if _, ok := s.Lookup(token, t0); ok {
		t.Fatal("it was only seen once, and the login ended with it")
	}
}

func TestTwoRequestsThatReadTheClockInAnyOrderDoNotEndALogin(t *testing.T) {
	// Requests that arrive together read the clock before they take turns, so one
	// can arrive with a time a little before the one that went first.
	s := newSessions()
	token, _, _ := s.Start(ownerID, passkeyID, t0)
	if _, ok := s.Lookup(token, t0.Add(10*time.Minute)); !ok {
		t.Fatal(1)
	}
	if _, ok := s.Lookup(token, t0.Add(10*time.Minute-time.Millisecond)); !ok {
		t.Fatal("a request with a clock reading slightly before the last ended the login")
	}
	// ... and the earlier reading did not move the idle time backwards: the idle
	// time is counted from the later reading, so the login is alive just before it.
	if _, ok := s.Lookup(token, t0.Add(25*time.Minute-time.Microsecond)); !ok {
		t.Fatal("the idle time was counted from the earlier reading")
	}
}

func TestEndingALoginEndsIt(t *testing.T) {
	s := newSessions()
	a, _, _ := s.Start(ownerID, passkeyID, t0)
	b, _, _ := s.Start(ownerID, passkeyID, t0)
	if !s.End(a) {
		t.Fatal("it was not there")
	}
	if s.End(a) || s.End("not a token") || s.End("") {
		t.Fatal("ending a login that is not there said it was")
	}
	if _, ok := s.Lookup(a, t0); ok {
		t.Fatal("an ended login was found")
	}
	if _, ok := s.Lookup(b, t0); !ok {
		t.Fatal("ending one login ended another")
	}
}

func TestRemovingAPasskeyEndsTheLoginsMadeWithIt(t *testing.T) {
	s := newSessions()
	other := store.ID{0x21}
	a, _, _ := s.Start(ownerID, passkeyID, t0)
	b, _, _ := s.Start(ownerID, passkeyID, t0)
	c, _, _ := s.Start(ownerID, other, t0)
	if n := s.EndPasskey(passkeyID); n != 2 {
		t.Fatalf("%d logins ended, want 2", n)
	}
	for _, tok := range []string{a, b} {
		if _, ok := s.Lookup(tok, t0); ok {
			t.Error("a login made with a removed passkey went on")
		}
	}
	if _, ok := s.Lookup(c, t0); !ok {
		t.Error("a login made with another passkey ended")
	}
	if n := s.EndPasskey(passkeyID); n != 0 {
		t.Errorf("%d more logins ended", n)
	}
	if n := s.EndAll(); n != 1 || s.Len(t0) != 0 {
		t.Errorf("EndAll ended %d, %d left", n, s.Len(t0))
	}
}

func TestWhenTheRoomIsFullTheLoginIdleTheLongestEnds(t *testing.T) {
	s := NewSessions(3, time.Hour, 30*time.Minute)
	a, _, _ := s.Start(ownerID, passkeyID, t0)
	b, _, _ := s.Start(ownerID, passkeyID, t0.Add(time.Minute))
	c, _, _ := s.Start(ownerID, passkeyID, t0.Add(2*time.Minute))
	s.Lookup(a, t0.Add(3*time.Minute)) // a is busy again, so b has been idle the longest
	d, _, _ := s.Start(ownerID, passkeyID, t0.Add(4*time.Minute))
	now := t0.Add(5 * time.Minute)
	if _, ok := s.Lookup(b, now); ok {
		t.Error("the login idle the longest was kept")
	}
	for name, tok := range map[string]string{"a": a, "c": c, "d": d} {
		if _, ok := s.Lookup(tok, now); !ok {
			t.Errorf("login %s ended", name)
		}
	}
	for i := range 50 {
		at := t0.Add(time.Duration(10+i) * time.Second * 3)
		if _, _, err := s.Start(ownerID, passkeyID, at); err != nil {
			t.Fatal(err)
		}
		if s.Len(at) > 3 {
			t.Fatal("more than the most were kept")
		}
	}
}

func TestEndedLoginsMakeRoomWithoutEndingLiveOnes(t *testing.T) {
	s := NewSessions(2, time.Hour, 5*time.Minute)
	old, _, _ := s.Start(ownerID, passkeyID, t0)
	live, _, _ := s.Start(ownerID, passkeyID, t0.Add(10*time.Minute)) // the first has idled out by now
	third, _, _ := s.Start(ownerID, passkeyID, t0.Add(11*time.Minute))
	if _, ok := s.Lookup(old, t0.Add(11*time.Minute)); ok {
		t.Error("an idle-out login came back")
	}
	for _, tok := range []string{live, third} {
		if _, ok := s.Lookup(tok, t0.Add(11*time.Minute)); !ok {
			t.Error("a live login was ended to make room for one that was not needed")
		}
	}
}

func TestASessionNeedsAnOwnerAndAPasskey(t *testing.T) {
	s := newSessions()
	if _, _, err := s.Start(store.ID{}, passkeyID, t0); err == nil {
		t.Error("a login with no owner")
	}
	if _, _, err := s.Start(ownerID, store.ID{}, t0); err == nil {
		t.Error("a login with no passkey")
	}
	if s.Len(t0) != 0 {
		t.Error("a refused login was kept")
	}
}

func TestTheTokensOfManyLoginsAreNeverTheSame(t *testing.T) {
	s := NewSessions(1000, time.Hour, time.Hour)
	seen := map[string]bool{}
	for range 500 {
		tok, _, err := s.Start(ownerID, passkeyID, t0)
		if err != nil || seen[tok] {
			t.Fatalf("%v", err)
		}
		seen[tok] = true
	}
}

func TestSessionsSurviveBeingUsedFromManyGoroutines(t *testing.T) {
	s := NewSessions(8, time.Hour, time.Hour)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				at := t0.Add(time.Duration(i) * time.Millisecond)
				tok, _, err := s.Start(ownerID, store.ID{byte(g + 1)}, at) //nolint:gosec // g is below 8
				if err != nil {
					t.Error(err)
					return
				}
				s.Lookup(tok, at)
				if i%3 == 0 {
					s.End(tok)
				}
				if i%50 == 0 {
					s.EndPasskey(store.ID{byte(g + 1)}) //nolint:gosec // g is below 8
				}
				_ = s.Len(at)
			}
		})
	}
	wg.Wait()
	if n := s.Len(t0.Add(time.Second)); n > 8 {
		t.Fatalf("%d logins, the most is 8", n)
	}
}

func TestTheLimitsAreTheOnesGiven(t *testing.T) {
	s := NewSessions(1, 2*time.Hour, 7*time.Minute)
	if s.Lifetime() != 2*time.Hour || s.Idle() != 7*time.Minute {
		t.Fatalf("%v %v", s.Lifetime(), s.Idle())
	}
}

func TestAnEndedLoginIsNotKeptAtTheCostOfALiveOne(t *testing.T) {
	// X ends by its lifetime although it was used a minute ago; Y is alive but was
	// used longer ago than X. A new login must take X's place, not Y's.
	s := NewSessions(2, time.Hour, 30*time.Minute)
	at := func(minute int) time.Time { return t0.Add(time.Duration(minute) * time.Minute) }
	x, _, _ := s.Start(ownerID, passkeyID, at(0))
	if _, ok := s.Lookup(x, at(25)); !ok {
		t.Fatal("X ended early")
	}
	y, _, _ := s.Start(ownerID, passkeyID, at(40))
	if _, ok := s.Lookup(y, at(45)); !ok {
		t.Fatal("Y ended early")
	}
	for _, minute := range []int{50, 59} {
		if _, ok := s.Lookup(x, at(minute)); !ok {
			t.Fatalf("X ended early, at minute %d", minute)
		}
	}
	now := t0.Add(61 * time.Minute) // X's hour is over; Y has until 75 minutes
	z, _, err := s.Start(ownerID, passkeyID, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(y, now); !ok {
		t.Error("a live login was ended to keep one whose lifetime was over")
	}
	if _, ok := s.Lookup(z, now); !ok {
		t.Error("the new login was not kept")
	}
	if _, ok := s.Lookup(x, now); ok {
		t.Error("a login whose lifetime was over came back")
	}
}

func TestLoginsThatEndedAreNotCounted(t *testing.T) {
	s := NewSessions(8, time.Hour, 10*time.Minute)
	for range 3 {
		if _, _, err := s.Start(ownerID, passkeyID, t0); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.Len(t0.Add(9 * time.Minute)); n != 3 {
		t.Fatalf("%d logins in force, want 3", n)
	}
	if n := s.Len(t0.Add(10 * time.Minute)); n != 0 {
		t.Fatalf("%d logins counted after they all ended", n)
	}
}
