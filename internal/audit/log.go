package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// Event is what happened, as a caller describes it. The log adds the number, the
// time and the link to the entry before, and signs the result.
//
// An event never holds a name, a note or a value, and has no place to put one:
// an item is its random id, and the only text is a host or a program of the
// kind a grant may hold.
type Event struct {
	// ActorKind and Actor say who acted. Actor is the id of the actor's key entry
	// and must be the zero id for [crypto.ActorServer] and not zero otherwise.
	ActorKind crypto.ActorKind
	Actor     store.ID
	Action    Action
	Result    Result
	// Item is the item it was about, or the zero id for none.
	Item store.ID
	// Request is the SHA-512 hash of the signed request that caused the event,
	// which the server keeps beside the entry, or all zeros for none.
	Request [crypto.AuditHashSize]byte
	// Host and Command are the host a request went to and the program that was
	// run, if any, written as in a grant.
	Host    string
	Command string
}

// Errors for events the log will not write. Like the crypto errors they are
// constants that hold none of the data.
var (
	// ErrUnknownEvent means the action or the result is not one this version
	// knows. It is a mistake in the program that asked, never in the data.
	ErrUnknownEvent = errors.New("this audit event has an action or a result that this version of q-coffer does not know, so it was not written; this is a mistake in the program that asked")
	// ErrNoClock means the clock says a time before 1970.
	ErrNoClock = errors.New("the clock of this computer is set to a time before 1970, so no audit entry was written")
)

// Log writes the audit log. It holds the server's signing key and the store, and
// is safe for concurrent use; any number of Logs, in any number of processes,
// may share one vault file, because the store takes only the next entry in line.
type Log struct {
	mu  sync.Mutex // one writer in this process at a time; the store covers the others
	st  *store.Store
	key *crypto.SigningKey
	pub crypto.VerifyingKey
	now func() time.Time
}

// New returns a Log that signs with the server's key and keeps entries in st.
// now is the clock the entries are stamped with; nil means [time.Now]. The key
// is used, not copied: it must not be destroyed while the Log is in use.
func New(st *store.Store, key *crypto.SigningKey, now func() time.Time) (*Log, error) {
	if st == nil {
		return nil, errors.New("audit: no vault to keep the log in")
	}
	pub := key.VerifyingKey()
	if pub.IsZero() {
		return nil, crypto.ErrNoKey
	}
	if now == nil {
		now = time.Now
	}
	return &Log{st: st, key: key, pub: pub, now: now}, nil
}

// VerifyingKey returns the public half of the key the log signs with: the key a
// reader checks the log with, and must have from somewhere it trusts.
func (l *Log) VerifyingKey() crypto.VerifyingKey { return l.pub }

// Append writes one event to the end of the log and returns the head after it.
// The entry is written, and signed, before the caller does what it describes:
// an action that must be audited is refused when the log cannot be written
// (the error says why), and never done without a line.
//
// If another writer takes the next number first, Append reads the end again and
// signs again, until it is the writer or the context is done. Every conflict
// means somebody else wrote an entry, so the log is always moving.
//
// It refuses an event whose action or result this version does not know
// ([ErrUnknownEvent]) and one that is not whole (the store's ErrInvalid). It
// refuses to write onto a log whose end does not check out
// (store.ErrBadAuditSignature, store.ErrAuditChain, store.ErrCorrupt): a log
// that was tampered with does not grow past the tampering.
func (l *Log) Append(ctx context.Context, ev Event) (Head, error) {
	if !ev.Action.Known() || !ev.Result.Known() {
		return Head{}, ErrUnknownEvent
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return Head{}, fmt.Errorf("the audit entry was not written: %w", err)
		}
		at := l.now()
		if at.Unix() < 0 {
			return Head{}, ErrNoClock
		}
		end, err := l.st.AuditHead(ctx, l.pub)
		if err != nil {
			return Head{}, err
		}
		e := crypto.AuditEntry{
			Seq:       end.Seq + 1,
			Time:      at.Unix(),
			ActorKind: ev.ActorKind,
			Actor:     ev.Actor,
			Action:    uint16(ev.Action),
			Result:    uint8(ev.Result),
			Item:      ev.Item,
			Request:   ev.Request,
			Prev:      end.Hash,
			Host:      ev.Host,
			Command:   ev.Command,
		}
		sig, err := crypto.SignAuditEntry(l.key, e)
		if err != nil {
			if errors.Is(err, crypto.ErrBadAuditEntry) {
				return Head{}, fmt.Errorf("%w: the event is not complete or well formed (%w)", store.ErrInvalid, err)
			}
			return Head{}, err
		}
		err = l.st.AppendAudit(ctx, l.pub, store.AuditRecord{Entry: e, Signature: sig})
		if errors.Is(err, store.ErrConflict) {
			continue // somebody else wrote entry e.Seq: read the end again
		}
		if err != nil {
			return Head{}, err
		}
		hash, err := crypto.AuditEntryHash(e, sig)
		if err != nil {
			return Head{}, err
		}
		return Head{Seq: e.Seq, Hash: hash}, nil
	}
}
