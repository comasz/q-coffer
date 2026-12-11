package crypto

import (
	"bytes"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
)

// The binary form of a share starts with the format version and the algorithm,
// like every other binary form in this package, and a reader refuses every pair
// it does not know ([ErrUnsupportedFormat]) before it looks at anything else. The
// algorithm byte says which kind of object the header belongs to, so for a share
// it names the way the secret was divided, not a signature algorithm, and 1 means
// Shamir's secret sharing over GF(2^8).
//
//	version        1 byte, 1
//	algorithm      1 byte, 1
//	threshold      1 byte, how many shares recover the secret (2 to 16)
//	size           2 bytes, big-endian, how many bytes the secret has (16 to 1024)
//	split          16 bytes, random, the same in every share of one split
//	values         as many bytes as the secret
//	x              1 byte, the share's x coordinate, never zero
//
// The size is there so that a share that was cut short or had something added is
// refused on its own: without it, a share one byte short would be a good share of
// a secret one byte shorter.
//
// Nothing in a share is signed or authenticated, so the threshold and the
// identifier of the split are only as good as the hands the share went through.
// They are there to catch mistakes (shares of another split, too few shares), not
// to stop a person who means harm.
const (
	// algShamirGF256 names Shamir's secret sharing over GF(2^8), the only way
	// there is to divide a secret.
	algShamirGF256 byte = 1

	// shareSetLen is the length of the random identifier that every share of one
	// split carries, so that shares of different splits are told apart. 128 random
	// bits mean that two splits never have the same one.
	shareSetLen = 16

	// shareHeaderLen is the size of the header of a share: the version, the
	// algorithm, the threshold, the size of the secret and the identifier.
	shareHeaderLen = headerLen + 1 + 2 + shareSetLen

	// minThreshold is the fewest shares a secret can need. A single share would be
	// the secret itself, and not a split at all.
	minThreshold = 2

	// maxShares is the most shares one secret is split into. The scheme allows 255
	// (the x coordinate is one byte), but the work of combining grows with the
	// square of the number of shares, and q-coffer splits a key between a handful
	// of holders: two, or three with a second approver.
	maxShares = 16

	// minSplitSecret and maxSplitSecret bound the secret. They are format limits
	// and not settings: what is split is a key, which q-coffer made itself and
	// which is a few dozen bytes long (an identity is 77), never a user's data.
	// The upper limit keeps a share that comes from somewhere untrusted from
	// costing more than a moment to combine. The lower one is 128 bits, which no
	// key is shorter than, and it is what lets Split check its own work: a secret
	// of a byte or two would be guessed by chance now and then, and a check that
	// fails by chance is worse than none.
	minSplitSecret = 16
	maxSplitSecret = 1024
)

// errShareNotText is what encoders such as encoding/json report when a Share is
// put in a value they encode.
var errShareNotText = errors.New("a share is never turned into text implicitly; use Export when it really is needed")

// Share is one piece of a secret that [Split] divided. Any threshold of the shares
// of one split give the secret back with [Combine], and fewer than that say
// nothing about it, except how long it is, not even to a computer that can try
// everything: this holds whatever the attacker can compute, so quantum computers
// gain nothing.
//
// A share is still sensitive. Enough of them together are the secret, so a Share
// never turns itself into text by accident. Printing it with fmt, logging it with
// log/slog and encoding it as JSON, TOML or any other text format all give a short
// placeholder or an error, never the share. The way to get it out is
// [Share.Export].
//
// The zero Share holds nothing. A Share is safe for concurrent use and must not be
// copied after first use.
type Share struct {
	// mu guards the bytes behind state: readers copy them under the read lock,
	// and Destroy erases them under the write lock.
	mu sync.RWMutex

	// state is nil once the share is destroyed. It is an atomic pointer for one
	// reason only: fmt looks through an ordinary pointer to a struct when a verb
	// does not fit ("%s" on a struct with an int field, say) and prints what it
	// finds, which would be the share. An atomic pointer prints as an address.
	state atomic.Pointer[shareState]
}

type shareState struct {
	data []byte // header, then the library's share
}

var (
	_ fmt.Stringer           = (*Share)(nil)
	_ fmt.Formatter          = (*Share)(nil)
	_ slog.LogValuer         = (*Share)(nil)
	_ encoding.TextMarshaler = (*Share)(nil)
)

func newShare(data []byte) *Share {
	s := &Share{}
	s.state.Store(&shareState{data: data})
	return s
}

// shareParts is a share taken apart. Its slices share memory with what it was
// made from.
type shareParts struct {
	threshold int
	set       []byte // shareSetLen bytes
	body      []byte // the library's share: a value for each byte of the secret, then x
}

// x returns the share's x coordinate.
func (p shareParts) x() byte { return p.body[len(p.body)-1] }

// readShare takes a share apart and checks everything that can be checked about
// it on its own. It does not copy.
func readShare(b []byte) (shareParts, error) {
	if len(b) < headerLen {
		return shareParts{}, ErrMalformedShare
	}
	// The header comes first, so that a share a newer q-coffer wrote, which may
	// well have another size, is reported as one that is not known and not as
	// damaged.
	if b[0] != formatV1 || b[1] != algShamirGF256 {
		return shareParts{}, ErrUnsupportedFormat
	}
	if len(b) < shareHeaderLen+shareTagLen {
		return shareParts{}, ErrMalformedShare
	}
	threshold := int(b[headerLen])
	if threshold < minThreshold || threshold > maxShares {
		return shareParts{}, ErrMalformedShare
	}
	// The size must be one that Split makes, and must be exactly what is there:
	// that is what notices a share that was cut short or had something added.
	size := int(binary.BigEndian.Uint16(b[headerLen+1:]))
	if size < minSplitSecret || size > maxSplitSecret || len(b) != shareHeaderLen+size+shareTagLen {
		return shareParts{}, ErrMalformedShare
	}
	// A share at x = 0 would be the secret itself, so it is not a share that
	// Split ever makes. Whoever writes one down can make Combine return whatever
	// they like (the library does not check), so it is refused here.
	if b[len(b)-1] == 0 {
		return shareParts{}, ErrMalformedShare
	}
	return shareParts{
		threshold: threshold,
		set:       b[headerLen+3 : shareHeaderLen],
		body:      b[shareHeaderLen:],
	}, nil
}

// ParseShare reads a share from its binary form, as [Share.Export] writes it. It
// does not keep data, so the caller may erase it afterwards.
//
// It refuses a version or algorithm it does not know ([ErrUnsupportedFormat]) and
// anything else that cannot be a share ([ErrMalformedShare]): one that was cut
// short or has something added, a threshold below 2 or above 16, a secret smaller
// than 16 or larger than 1024 bytes, or a share that lies at x = 0. It cannot tell
// a share whose values were changed from a good one, because nothing in a share
// allows it (see [Combine]). The returned error never contains data.
func ParseShare(data []byte) (*Share, error) {
	if _, err := readShare(data); err != nil {
		return nil, err
	}
	return newShare(bytes.Clone(data)), nil
}

// read returns a copy of the share's binary form, or [ErrNoShare].
func (s *Share) read() ([]byte, error) {
	if s == nil {
		return nil, ErrNoShare
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.state.Load()
	if st == nil || st.data == nil {
		return nil, ErrNoShare
	}
	return bytes.Clone(st.data), nil
}

// held reports whether the share still holds its bytes.
func (s *Share) held() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.state.Load()
	return st != nil && st.data != nil
}

// Export returns the share in its binary form, 22 bytes longer than the secret it
// belongs to. The caller owns the returned slice, must keep it as secret as the
// share, and should erase it with clear when done. Each call returns a new slice.
//
// It returns [ErrNoShare] if the share was destroyed.
func (s *Share) Export() ([]byte, error) {
	return s.read()
}

// Threshold returns how many shares of its split give the secret back, or 0 for a
// share that was destroyed. It is public information and is not checked by
// anything: see [Combine].
func (s *Share) Threshold() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.state.Load()
	if st == nil || len(st.data) < shareHeaderLen {
		return 0
	}
	return int(st.data[headerLen])
}

// Destroy erases the share and ends all use of it: from now on [Share.Export]
// returns [ErrNoShare] and [Combine] refuses it. It is safe to call more than
// once and from several goroutines.
//
// Unlike a key held by a library, the bytes of a share are the package's own, so
// they really are overwritten. Copies that [Share.Export] handed out are the
// caller's to erase.
func (s *Share) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.state.Swap(nil); st != nil {
		clear(st.data)
		st.data = nil
	}
}

// String returns a placeholder. It never contains the share.
func (s *Share) String() string {
	if !s.held() {
		return "[q-coffer share: destroyed]"
	}
	return "[q-coffer share]"
}

// Format implements fmt.Formatter so that every verb, %v, %+v, %#v, %s, %q, %x
// and the rest, prints the same placeholder as [Share.String].
func (s *Share) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

// LogValue implements slog.LogValuer, so logging a Share records only the
// placeholder.
func (s *Share) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// MarshalText implements encoding.TextMarshaler by always failing, so that a Share
// inside a value passed to encoding/json, TOML, YAML or XML stops the encoding
// with an error instead of being silently dropped or written out.
func (s *Share) MarshalText() ([]byte, error) {
	return nil, errShareNotText
}
