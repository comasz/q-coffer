package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// ErrReplayed means a request with this nonce was already accepted from this
// key, and the time for which nonces are kept has not passed: the request is a
// copy of one that was already answered.
var ErrReplayed = errors.New("store: a request with this nonce was already accepted")

// ErrTooManyNonces means the list of remembered nonces is full of nonces that
// are still needed. Forgetting one early would let its request be accepted a
// second time, so the new request is refused instead.
var ErrTooManyNonces = errors.New("store: too many signed requests were accepted lately to remember them all")

// UseRequestNonce writes down that the key signer made a request with this
// nonce, which was accepted at now, and refuses it if it was already written
// down. It is called after the request's signature and time were checked, never
// before: only a request that passed can add a row, so only the holder of a key
// that is in the list can make the list grow.
//
// The nonce is kept for ttl, which must be at least twice the clock skew the
// requests are checked with, so it is still there for as long as the same request
// could pass the time check. Nonces that are past their time are deleted first.
// If max nonces are being kept and none has expired, the call fails with
// [ErrTooManyNonces] and writes nothing. It checks, deletes and writes in one
// transaction under the write lock, so two copies of one request that arrive at
// the same moment cannot both be accepted, not even through two handles on the
// same file. A signer that is not in the list of keys is [ErrNotFound].
func (s *Store) UseRequestNonce(ctx context.Context, signer ID, nonce [crypto.RequestNonceSize]byte, now time.Time, ttl time.Duration, max int) error {
	if signer.IsZero() || nonce == ([crypto.RequestNonceSize]byte{}) || ttl < time.Second || max < 1 {
		return fmt.Errorf("%w: a nonce needs a key, a nonce, a time, a lifetime of a second or more and a limit", ErrInvalid)
	}
	at := now.Unix() // the zero time is long before 1970
	if at < 0 || at > 1<<50 {
		return fmt.Errorf("%w: the time is out of range", ErrInvalid)
	}
	expires := at + int64(ttl/time.Second)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	if _, err := tx.ExecContext(ctx, `DELETE FROM request_nonces WHERE expires_at <= ?`, at); err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	var seen int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM request_nonces WHERE signer = ? AND nonce = ?`, signer[:], nonce[:]).Scan(&seen)
	if err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	if seen != 0 {
		return ErrReplayed
	}
	var kept int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM request_nonces`).Scan(&kept); err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	if kept >= max {
		return ErrTooManyNonces
	}
	var known int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM public_keys WHERE id = ?`, signer[:]).Scan(&known); err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	if known == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO request_nonces (signer, nonce, expires_at) VALUES (?, ?, ?)`, signer[:], nonce[:], expires); err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	// The deletions above are part of this transaction: a refusal rolls them back,
	// which is harmless, because the next call deletes the same rows again.
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not write down the request: %w", err)
	}
	return nil
}
