package server

import (
	"sync"
	"time"
)

// rateWindow counts events in a window of time and says no to the ones past a
// maximum. The window starts with the first event after the last one ended and
// lasts a fixed time; an event that is refused does not extend it, so a caller
// that keeps asking cannot keep the window open, and the limit is over when the
// time is. It is global: the vault cannot tell callers apart (in personal mode
// they are all the same computer, and behind a proxy the address is the proxy's),
// so somebody who can reach the vault can use up the limit for everyone, for the
// time of one window. That is the price of a limit that needs no key.
type rateWindow struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	start  time.Time
	n      int
}

// take counts one more event at now. It reports whether the event is within the
// limit; if it is not, left is how long until the window ends and the next event
// is counted in a new one. An event that is refused is not counted.
//
// A clock that was set back is taken as the start of a new window, and not as
// one that has hours to run.
func (w *rateWindow) take(now time.Time) (ok bool, left time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n == 0 || !now.Before(w.start.Add(w.window)) || now.Before(w.start) {
		w.start, w.n = now, 0
	}
	if w.n >= w.max {
		return false, w.start.Add(w.window).Sub(now)
	}
	w.n++
	return true, 0
}
