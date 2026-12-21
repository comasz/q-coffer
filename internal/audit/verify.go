package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// Errors for a log that is fine in itself but is not the log the reader kept a
// head of. The ones for a log that is not fine in itself are the store's
// (store.ErrBadAuditSignature, store.ErrAuditChain, store.ErrCorrupt).
var (
	// ErrBehindHead means the log ends before the entry the reader kept: the
	// newest entries were removed.
	ErrBehindHead = errors.New("the audit log ends before the entry you kept: its newest entries were removed")
	// ErrNotTheKeptHead means the log has the entry the reader kept, but not the
	// one that was kept: the log was rewritten from there on, or it is another log.
	ErrNotTheKeptHead = errors.New("the audit log does not contain the entry you kept: it is another log, or it was rewritten")
)

// VerifyOptions say how to check a log.
type VerifyOptions struct {
	// PageSize is how many entries are read at a time (settings: audit.page_size).
	// It must be at least 1; it changes memory use and nothing else.
	PageSize int
	// Kept, if set, is a head from an earlier check: the log must still contain
	// that entry, with that hash. It must not be the head of an empty log.
	Kept *Head
}

// Report is what a good check found.
type Report struct {
	// Entries is how many entries the log holds. They are numbered 1 to Entries.
	Entries uint64
	// Head is the newest entry's number and hash: what to keep for the next check.
	Head Head
	// MatchedKept is true if a kept head was given and the log contained it.
	MatchedKept bool
}

// Verify checks the whole audit log from its first entry: every signature with
// server, every number (1, 2, 3 with none missing, moved or repeated) and every
// link (each entry carries the hash of the one before it). Given a kept head from
// an earlier check it also checks that the log still holds that very entry.
//
// server must be the server's verifying key from somewhere the reader trusts,
// not read from the vault being checked: a file holder who rewrote the log would
// have put their own key there.
//
// It returns an error at the first problem, and the error says which entry it
// is. What it cannot find on its own: if the newest entries were cut off, or the
// whole log was rewritten by whoever holds the server's key, and no head was
// kept, the log that is left is a good chain. That is why Report.Head is given,
// to be kept. A log is read in pages and never held whole.
//
// Entries written while the check runs may or may not be in the report; it
// describes a prefix of the log that checked out.
func Verify(ctx context.Context, st *store.Store, server crypto.VerifyingKey, opts VerifyOptions) (Report, error) {
	if opts.PageSize < 1 {
		return Report{}, errors.New("audit: the page size must be at least 1")
	}
	if opts.Kept != nil && (opts.Kept.Seq == 0 || opts.Kept.Hash.IsZero()) {
		return Report{}, fmt.Errorf("%w: there is no entry in that head to look for", ErrBadHead)
	}
	var (
		rep  Report
		head Head
	)
	for {
		page, err := st.AuditEntries(ctx, server, head, opts.PageSize)
		if err != nil {
			return Report{}, err
		}
		if len(page) == 0 {
			break
		}
		for _, rec := range page {
			hash, err := crypto.AuditEntryHash(rec.Entry, rec.Signature)
			if err != nil {
				return Report{}, fmt.Errorf("audit entry %d: %w: %w", rec.Entry.Seq, store.ErrCorrupt, err)
			}
			head = Head{Seq: rec.Entry.Seq, Hash: hash}
			if opts.Kept != nil && head.Seq == opts.Kept.Seq {
				if head.Hash != opts.Kept.Hash {
					return Report{}, fmt.Errorf("entry %d: %w", head.Seq, ErrNotTheKeptHead)
				}
				rep.MatchedKept = true
			}
		}
	}
	if opts.Kept != nil && head.Seq < opts.Kept.Seq {
		return Report{}, fmt.Errorf("the log ends at entry %d but you kept entry %d: %w", head.Seq, opts.Kept.Seq, ErrBehindHead)
	}
	rep.Entries, rep.Head = head.Seq, head
	return rep, nil
}
