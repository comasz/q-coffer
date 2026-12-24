package passkey

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/store"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func regState(owner byte) State { return State{kind: KindRegistration, owner: store.ID{owner}} }
func loginState() State         { return State{kind: KindLogin} }

func TestACeremonyIsTakenOnceWhateverTheAnswer(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	id, err := c.Put(loginState(), t0)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := c.Take(id, KindLogin, store.ID{}, t0.Add(time.Second))
	if !ok || st.Kind() != KindLogin {
		t.Fatal("the ceremony was not there to be taken")
	}
	if _, ok := c.Take(id, KindLogin, store.ID{}, t0.Add(time.Second)); ok {
		t.Fatal("a ceremony was taken twice, so a recorded answer could be sent again")
	}
	if c.Len(t0) != 0 {
		t.Fatal("a taken ceremony is still kept")
	}
}

func TestACeremonyRunsOutAtItsTimeAndNotAfterwards(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	for name, tc := range map[string]struct {
		at time.Duration
		ok bool
	}{
		"at once":                    {0, true},
		"one nanosecond before":      {time.Minute - 1, true},
		"exactly when it runs out":   {time.Minute, false},
		"after":                      {time.Minute + time.Second, false},
		"before it was made (clock)": {-time.Second, false},
	} {
		id, err := c.Put(loginState(), t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := c.Take(id, KindLogin, store.ID{}, t0.Add(tc.at)); ok != tc.ok {
			t.Errorf("%s: taken=%v, want %v", name, ok, tc.ok)
		}
	}
}

func TestACeremonyThatRanOutIsForgotten(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	for range 5 {
		if _, err := c.Put(loginState(), t0); err != nil {
			t.Fatal(err)
		}
	}
	if n := c.Len(t0.Add(30 * time.Second)); n != 5 {
		t.Fatalf("%d kept after half the time", n)
	}
	if n := c.Len(t0.Add(time.Minute)); n != 0 {
		t.Fatalf("%d kept after all of it", n)
	}
}

func TestACeremonyIsOnlyForItsOwnKindAndOwner(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	owner, other := store.ID{1}, store.ID{2}
	reg, _ := c.Put(regState(1), t0)
	login, _ := c.Put(loginState(), t0)
	if _, ok := c.Take(reg, KindLogin, store.ID{}, t0); ok {
		t.Error("a registration was taken as a login")
	}
	if _, ok := c.Take(login, KindRegistration, owner, t0); ok {
		t.Error("a login was taken as a registration")
	}
	reg2, _ := c.Put(regState(1), t0)
	if _, ok := c.Take(reg2, KindRegistration, other, t0); ok {
		t.Error("a registration of one owner was taken by another")
	}
	// A wrong guess costs the ceremony, so it is not a way to probe for one.
	if _, ok := c.Take(reg2, KindRegistration, owner, t0); ok {
		t.Error("a ceremony that was taken wrongly was still there")
	}
	reg3, _ := c.Put(regState(1), t0)
	if st, ok := c.Take(reg3, KindRegistration, owner, t0); !ok || st.Owner() != owner {
		t.Error("the owner's own registration was not there")
	}
	if _, ok := c.Take(store.ID{0xee}, KindLogin, store.ID{}, t0); ok {
		t.Error("an id that was never made was found")
	}
}

func TestANewRegistrationReplacesTheOwnersOldOne(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	first, _ := c.Put(regState(1), t0)
	second, _ := c.Put(regState(1), t0.Add(time.Second))
	third, _ := c.Put(regState(2), t0.Add(time.Second)) // another owner is not touched
	if _, ok := c.Take(first, KindRegistration, store.ID{1}, t0.Add(time.Second)); ok {
		t.Error("the first registration survived the second")
	}
	if _, ok := c.Take(second, KindRegistration, store.ID{1}, t0.Add(time.Second)); !ok {
		t.Error("the second registration was lost")
	}
	if _, ok := c.Take(third, KindRegistration, store.ID{2}, t0.Add(time.Second)); !ok {
		t.Error("another owner's registration was replaced")
	}
}

func TestWhenTheRoomIsFullTheOldestLoginMakesWay(t *testing.T) {
	c := NewCeremonies(3, time.Hour)
	reg, _ := c.Put(regState(1), t0) // the oldest of all, but a registration
	a, _ := c.Put(loginState(), t0.Add(1*time.Second))
	b, _ := c.Put(loginState(), t0.Add(2*time.Second))
	d, _ := c.Put(loginState(), t0.Add(3*time.Second)) // full: a makes way, not the registration
	now := t0.Add(4 * time.Second)
	if _, ok := c.Take(a, KindLogin, store.ID{}, now); ok {
		t.Error("the oldest login was kept")
	}
	if _, ok := c.Take(reg, KindRegistration, store.ID{1}, now); !ok {
		t.Error("a flood of logins pushed out the registration the owner signed for")
	}
	if _, ok := c.Take(b, KindLogin, store.ID{}, now); !ok {
		t.Error("the second login was dropped")
	}
	if _, ok := c.Take(d, KindLogin, store.ID{}, now); !ok {
		t.Error("the newest login was dropped")
	}
	// With nothing but registrations, the oldest of them makes way.
	c = NewCeremonies(2, time.Hour)
	r1, _ := c.Put(regState(1), t0)
	r2, _ := c.Put(regState(2), t0.Add(time.Second))
	r3, _ := c.Put(regState(3), t0.Add(2*time.Second))
	if _, ok := c.Take(r1, KindRegistration, store.ID{1}, t0.Add(3*time.Second)); ok {
		t.Error("the oldest registration was kept")
	}
	if _, ok := c.Take(r2, KindRegistration, store.ID{2}, t0.Add(3*time.Second)); !ok {
		t.Error("the second registration was lost")
	}
	if _, ok := c.Take(r3, KindRegistration, store.ID{3}, t0.Add(3*time.Second)); !ok {
		t.Error("the newest registration was lost")
	}
}

func TestTheMostCeremoniesIsNeverExceeded(t *testing.T) {
	c := NewCeremonies(5, time.Hour)
	for i := range 200 {
		if _, err := c.Put(loginState(), t0.Add(time.Duration(i)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n := c.Len(t0.Add(time.Duration(i) * time.Millisecond)); n > 5 {
			t.Fatalf("%d ceremonies are kept, the most is 5", n)
		}
	}
}

func TestEveryCeremonyHasAnIDOfItsOwn(t *testing.T) {
	c := NewCeremonies(1000, time.Hour)
	seen := map[store.ID]bool{}
	for range 500 {
		id, err := c.Put(loginState(), t0)
		if err != nil || id.IsZero() || seen[id] {
			t.Fatalf("id %v: %v", id, err)
		}
		seen[id] = true
	}
}

// Many answers to one ceremony arrive together: one of them is taken.
func TestRacingAnswersToOneCeremonyAreTakenOnce(t *testing.T) {
	c := NewCeremonies(8, time.Minute)
	for round := range 200 {
		id, _ := c.Put(loginState(), t0)
		var won atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if _, ok := c.Take(id, KindLogin, store.ID{}, t0); ok {
					won.Add(1)
				}
			})
		}
		wg.Wait()
		if won.Load() != 1 {
			t.Fatalf("round %d: %d answers were taken", round, won.Load())
		}
	}
}

func TestAnExpiredCeremonyDoesNotPushOutALiveOne(t *testing.T) {
	c := NewCeremonies(2, time.Minute)
	expired, _ := c.Put(regState(1), t0)                   // runs out at t0+1m
	live, _ := c.Put(loginState(), t0.Add(50*time.Second)) // runs out at t0+1m50s
	now := t0.Add(70 * time.Second)
	// The room is full of one ceremony that has run out and one that has not. A new
	// login must take the place of the one that ran out, not of the live login.
	fresh, _ := c.Put(loginState(), now)
	if _, ok := c.Take(live, KindLogin, store.ID{}, now); !ok {
		t.Error("a live login was dropped to keep a ceremony that had run out")
	}
	if _, ok := c.Take(fresh, KindLogin, store.ID{}, now); !ok {
		t.Error("the new login was not kept")
	}
	if _, ok := c.Take(expired, KindRegistration, store.ID{1}, now); ok {
		t.Error("a ceremony that had run out was taken")
	}
}
