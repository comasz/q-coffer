package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"github.com/comasz/q-coffer/internal/crypto"
)

// AuditRecord is one entry of the audit log and the server's signature on it,
// as the store keeps them. The store does not decide what is worth logging and
// does not sign: the audit package makes entries, and the store keeps what the
// server signed, in order, each linked to the one before it, and gives it back
// checked.
type AuditRecord struct {
	Entry     crypto.AuditEntry
	Signature []byte
}

// AuditHead is the end of the log as far as a reader has checked it: the
// number of the newest entry and its hash (see [crypto.AuditEntryHash]). The
// zero value is the head of an empty log, and what the first entry links to.
// A reader that keeps a head can later tell whether entries up to it were
// removed or rewritten, which the log cannot tell about itself.
type AuditHead struct {
	Seq  uint64
	Hash crypto.AuditHash
}

// valid reports whether the head can exist: the head of the empty log is all
// zeros, and any other has a number and a hash.
func (h AuditHead) valid() bool {
	return h.Seq <= math.MaxInt64 && (h.Seq == 0) == h.Hash.IsZero()
}

// headOf returns the head that ends with this record, or an error if the record
// cannot be hashed.
func headOf(rec AuditRecord) (AuditHead, error) {
	h, err := crypto.AuditEntryHash(rec.Entry, rec.Signature)
	if err != nil {
		return AuditHead{}, err
	}
	return AuditHead{Seq: rec.Entry.Seq, Hash: h}, nil
}

// verify checks that the entry is whole and that the server signed exactly it.
// server must be the server's verifying key from somewhere the caller trusts.
func (r AuditRecord) verify(server crypto.VerifyingKey) error {
	if server.IsZero() {
		return fmt.Errorf("%w: there is no server key to check the signature with", ErrInvalid)
	}
	err := crypto.VerifyAuditEntry(server, r.Entry, r.Signature)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrBadAuditEntry):
		return err
	default:
		return fmt.Errorf("%w (%w)", ErrBadAuditSignature, err)
	}
}

// AppendAudit adds an entry to the end of the log. It is kept only if the
// server signed it (server is the server's verifying key: ErrBadAuditSignature
// otherwise), if it is whole (ErrInvalid), and if it is the next in line: its
// number is one more than the newest entry's and its link is that entry's hash
// (ErrConflict otherwise, which is what a writer that read the end of the log
// before another one wrote gets, and it reads the end again and signs again).
// Nothing is stored when an entry is refused, and two writers racing for one
// number have exactly one winner.
//
// The newest entry is checked before anything is added to it: if it does not
// match its signature, or does not have the number the count says, the log was
// changed and nothing more is written onto it (ErrBadAuditSignature or
// ErrAuditChain), so a log whose end was forged does not grow past the forgery.
// Deeper damage is for [Store.AuditEntries] to find, since reading the whole log
// for every entry would make every action slower as the log grew.
func (s *Store) AppendAudit(ctx context.Context, server crypto.VerifyingKey, rec AuditRecord) error {
	if err := rec.verify(server); err != nil {
		if errors.Is(err, crypto.ErrBadAuditEntry) {
			return fmt.Errorf("%w: the entry is not complete or well formed (%w)", ErrInvalid, err)
		}
		return err
	}
	// A whole entry has a number of 1 to MaxInt64 (the column is a signed 64-bit
	// integer), which verify has checked.
	e := rec.Entry

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not add the audit entry: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	// The transaction holds the write lock from its first statement, so nobody
	// can add an entry between the read of the end and the insert.
	end, err := readAuditHead(ctx, tx, server)
	if err != nil {
		return err
	}
	if e.Seq != end.Seq+1 || e.Prev != end.Hash {
		return fmt.Errorf("%w: the log ends at entry %d, so entry %d does not follow it", ErrConflict, end.Seq, e.Seq)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_entries (seq, created_at, actor_kind, actor, action, result, item_id, request, prev, host, command, signature)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		int64(e.Seq), e.Time, int(e.ActorKind), e.Actor[:], int(e.Action), int(e.Result), //nolint:gosec // checked above
		e.Item[:], e.Request[:], e.Prev[:], []byte(e.Host), []byte(e.Command), rec.Signature); err != nil {
		return fmt.Errorf("could not add the audit entry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not add the audit entry: %w", err)
	}
	return nil
}

// AuditHead returns the head of the log: the number and the hash of the newest
// entry, or the zero head if the log is empty. The newest entry is checked as
// [Store.AppendAudit] checks it, so a forged end is an error and never a head.
// It does not read the entries before it: a head says nothing about them.
func (s *Store) AuditHead(ctx context.Context, server crypto.VerifyingKey) (AuditHead, error) {
	return readAuditHead(ctx, s.db, server)
}

// querier is what a database and a transaction both offer.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// readAuditHead reads the end of the log and checks it in a way that costs the
// same however long the log is: the newest entry and the one before it must
// both match their signatures, the newest must follow the one before it, and
// the first entry of the log must be entry 1. That catches a forged end, a
// missing or changed entry just before it, and a log cut at its front, at the
// moment somebody writes onto it. A change deeper in the log is for
// [Store.AuditEntries] to find.
func readAuditHead(ctx context.Context, q querier, server crypto.VerifyingKey) (AuditHead, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+auditColumns+` FROM audit_entries ORDER BY seq DESC LIMIT 2`)
	if err != nil {
		return AuditHead{}, fmt.Errorf("could not read the audit log: %w", err)
	}
	defer rows.Close()       //nolint:errcheck // reported by rows.Err
	var newest []AuditRecord // the newest first
	for rows.Next() {
		rec, err := scanAudit(rows)
		if err != nil {
			return AuditHead{}, err
		}
		newest = append(newest, rec)
	}
	if err := rows.Err(); err != nil {
		return AuditHead{}, fmt.Errorf("could not read the audit log: %w", err)
	}
	_ = rows.Close()
	if len(newest) == 0 {
		return AuditHead{}, nil // an empty log
	}
	for _, rec := range newest {
		if err := rec.verifyRead(server); err != nil {
			return AuditHead{}, err
		}
	}
	end, err := headOf(newest[0])
	if err != nil {
		return AuditHead{}, fmt.Errorf("%w: entry %d cannot be linked to (%w)", ErrCorrupt, newest[0].Entry.Seq, err)
	}
	if len(newest) == 2 {
		before, err := headOf(newest[1])
		if err != nil {
			return AuditHead{}, fmt.Errorf("%w: entry %d cannot be linked to (%w)", ErrCorrupt, newest[1].Entry.Seq, err)
		}
		if end.Seq != before.Seq+1 {
			return AuditHead{}, fmt.Errorf("%w: entry %d is missing: entry %d follows entry %d", ErrAuditChain, before.Seq+1, end.Seq, before.Seq)
		}
		if newest[0].Entry.Prev != before.Hash {
			return AuditHead{}, fmt.Errorf("%w: entry %d does not follow entry %d: the entry before it was changed, or this one was moved", ErrAuditChain, end.Seq, before.Seq)
		}
	}
	var first int64
	if err := q.QueryRowContext(ctx, `SELECT MIN(seq) FROM audit_entries`).Scan(&first); err != nil {
		return AuditHead{}, fmt.Errorf("could not read the audit log: %w", err)
	}
	if first != 1 {
		return AuditHead{}, fmt.Errorf("%w: the log starts at entry %d, so the entries before it were removed", ErrAuditChain, first)
	}
	return end, nil
}

// AuditEntries returns up to limit entries that follow after, in order, each
// one checked: the server's signature on it, its number (one more than the
// one before, starting from after) and its link (the hash of the one before,
// starting from after's hash). The first entry must follow after exactly, so a
// reader that passes the head it has already checked and gets every page in turn
// has checked the whole chain, without the store reading it all at once. Pass
// the zero head to start at the beginning. It returns fewer than limit, or none,
// at the end of the log.
//
// An entry that was changed, removed, moved or added breaks the check and gives
// an error, ErrBadAuditSignature or ErrAuditChain, never a shorter list. What it
// cannot see is a log cut at its end: nothing says how long the log was meant to
// be. A reader that kept an earlier head can compare ([Store.AuditHead] and the
// audit package's Verify do).
func (s *Store) AuditEntries(ctx context.Context, server crypto.VerifyingKey, after AuditHead, limit int) ([]AuditRecord, error) {
	if !after.valid() {
		return nil, fmt.Errorf("%w: that is not the head of an audit log", ErrInvalid)
	}
	if limit < 1 {
		return nil, fmt.Errorf("%w: ask for at least one audit entry", ErrInvalid)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+auditColumns+` FROM audit_entries WHERE seq > ? ORDER BY seq LIMIT ?`, int64(after.Seq), limit) //nolint:gosec // checked by valid
	if err != nil {
		return nil, fmt.Errorf("could not read the audit log: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []AuditRecord
	for rows.Next() {
		rec, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the audit log: %w", err)
	}
	_ = rows.Close()

	prev := after
	for _, rec := range out {
		if err := rec.verifyRead(server); err != nil {
			return nil, err
		}
		e := rec.Entry
		if e.Seq != prev.Seq+1 {
			if e.Seq > prev.Seq+1 {
				return nil, fmt.Errorf("%w: entry %d is missing: entry %d follows entry %d", ErrAuditChain, prev.Seq+1, e.Seq, prev.Seq)
			}
			return nil, fmt.Errorf("%w: entry %d is out of order", ErrAuditChain, e.Seq)
		}
		if e.Prev != prev.Hash {
			return nil, fmt.Errorf("%w: entry %d does not follow entry %d: the entry before it was changed, or this one was moved", ErrAuditChain, e.Seq, prev.Seq)
		}
		head, err := headOf(rec)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d cannot be linked to (%w)", ErrCorrupt, e.Seq, err)
		}
		prev = head
	}
	return out, nil
}

// verifyRead is verify for an entry that was read, so an entry that is not
// whole is damaged, and its number is named in the error.
func (r AuditRecord) verifyRead(server crypto.VerifyingKey) error {
	err := r.verify(server)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrBadAuditEntry):
		err = fmt.Errorf("%w: a stored entry is not whole (%w)", ErrCorrupt, err)
	}
	return fmt.Errorf("audit entry %d: %w", r.Entry.Seq, err)
}

const auditColumns = `seq, created_at, actor_kind, actor, action, result, item_id, request, prev, host, command, signature`

// scanAudit reads one row and checks its shape: whatever is in the file, only
// something that looks like what the store wrote leaves it. The signature is
// read but not checked here.
func scanAudit(r scanner) (AuditRecord, error) {
	var (
		actor, item, request, prev, host, command, sig []byte
		seq, at, kind, action, result                  int64
	)
	if err := r.Scan(&seq, &at, &kind, &actor, &action, &result, &item, &request, &prev, &host, &command, &sig); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AuditRecord{}, ErrNotFound
		}
		return AuditRecord{}, fmt.Errorf("could not read an audit entry: %w", err)
	}
	if seq < 1 || at < 0 || kind < int64(crypto.ActorOwner) || kind > int64(crypto.ActorServer) ||
		action < 1 || action > math.MaxUint16 || result < 1 || result > math.MaxUint8 ||
		len(actor) != crypto.AuditIDSize || len(item) != crypto.AuditIDSize ||
		len(request) != crypto.AuditHashSize || len(prev) != crypto.AuditHashSize ||
		len(host) > 255 || len(command) > 255 {
		return AuditRecord{}, fmt.Errorf("%w: an audit entry has a bad number, time, actor, action, result or link", ErrCorrupt)
	}
	e := crypto.AuditEntry{
		Seq: uint64(seq), Time: at, ActorKind: crypto.ActorKind(kind), //nolint:gosec // checked above
		Action: uint16(action), Result: uint8(result), //nolint:gosec // checked above
		Host: string(host), Command: string(command),
	}
	copy(e.Actor[:], actor)
	copy(e.Item[:], item)
	copy(e.Request[:], request)
	copy(e.Prev[:], prev)
	return AuditRecord{Entry: e, Signature: sig}, nil
}
