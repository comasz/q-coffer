package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var windowStart = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

func TestTheWindowTakesTheMostItAllowsAndThenSaysHowLongIsLeft(t *testing.T) {
	w := &rateWindow{max: 3, window: time.Minute}
	for i := range 3 {
		if ok, left := w.take(windowStart.Add(time.Duration(i) * time.Second)); !ok || left != 0 {
			t.Fatalf("event %d: %v, %v", i+1, ok, left)
		}
	}
	ok, left := w.take(windowStart.Add(10 * time.Second))
	if ok || left != 50*time.Second {
		t.Fatalf("the fourth event: %v, %v left", ok, left)
	}
	// The window began with the first event, not with the third or the fourth.
	if ok, left := w.take(windowStart.Add(59 * time.Second)); ok || left != time.Second {
		t.Fatalf("a second before the end: %v, %v left", ok, left)
	}
}

func TestAWindowEndsWithItsTimeAndRefusalsDoNotExtendIt(t *testing.T) {
	w := &rateWindow{max: 1, window: time.Minute}
	if ok, _ := w.take(windowStart); !ok {
		t.Fatal("the first event was refused")
	}
	// A caller that keeps asking all through the window does not hold it open.
	for s := 1; s < 60; s++ {
		if ok, _ := w.take(windowStart.Add(time.Duration(s) * time.Second)); ok {
			t.Fatalf("second %d was taken", s)
		}
	}
	// The window is over at exactly start + length: the edge belongs to the new one.
	if ok, _ := w.take(windowStart.Add(time.Minute)); !ok {
		t.Fatal("the window did not end with its time")
	}
	// And that one counts again from its own start.
	if ok, left := w.take(windowStart.Add(time.Minute + time.Second)); ok || left != 59*time.Second {
		t.Fatalf("the second window: %v, %v left", ok, left)
	}
}

func TestAClockSetBackStartsAWindowAndDoesNotFreezeTheLimit(t *testing.T) {
	w := &rateWindow{max: 1, window: time.Minute}
	if ok, _ := w.take(windowStart); !ok {
		t.Fatal("the first event was refused")
	}
	back := windowStart.Add(-24 * time.Hour)
	if ok, _ := w.take(back); !ok {
		t.Fatal("a clock set back left the limit closed for a day")
	}
	if ok, left := w.take(back.Add(time.Second)); ok || left != 59*time.Second {
		t.Fatalf("the window that began at the earlier time: %v, %v left", ok, left)
	}
}

func TestEventsThatArriveTogetherAreCountedOnce(t *testing.T) {
	w := &rateWindow{max: 10, window: time.Hour}
	var taken atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if ok, _ := w.take(windowStart); ok {
				taken.Add(1)
			}
		})
	}
	wg.Wait()
	if taken.Load() != 10 {
		t.Fatalf("%d events were taken at a limit of 10", taken.Load())
	}
}
