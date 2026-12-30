package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// SignedGrant is a grant and the owner's signature on it, as the store keeps
// them. The store does not make grants and does not decide whether one may be
// used: [crypto.Grant] says what a grant is, the vault package makes them (only
// with the owner's signing key) and checks a use against one, and the store only
// keeps what the owner signed, in order, and gives it back checked.
type SignedGrant struct {
	Grant     crypto.Grant
	Signature []byte
}

// The bits of the flags column. They are the store's own spelling of the three
// switches of a grant, and the signed bytes are not made from them: the
// signature is checked against the grant that the columns make.
const (
	flagReveal   = 1 << 0
	flagAsk      = 1 << 1
	flagNoExpiry = 1 << 2
	flagsMask    = flagReveal | flagAsk | flagNoExpiry
)

// verify checks that the grant is whole and that the owner signed exactly it.
// owner must be the owner's verifying key from somewhere the caller trusts.
//
// It does not look at the clock: the store keeps what the owner made, an
// expired grant and a revoking one included, and the check that a grant is in
// force belongs to whoever is about to use it (vault.Checker.Authorize). The
// signature check itself needs a time, so it is run at the second the grant was
// issued, which any whole grant is in force at. A grant that is not whole is
// reported as crypto.ErrBadGrant, for the caller to turn into "invalid" when it
// is being written and into "damaged" when it was read.
func (sg SignedGrant) verify(owner crypto.VerifyingKey) error {
	if owner.IsZero() {
		return fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}
	if len(sg.Signature) == 0 {
		return ErrUnsigned
	}
	err := crypto.VerifyGrant(owner, sg.Grant, sg.Signature, time.Unix(sg.Grant.IssuedAt, 0), 0)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrBadGrant):
		return err
	default:
		return fmt.Errorf("%w (%w)", ErrBadSignature, err)
	}
}

// PutGrant stores a grant the owner made. It is kept only if the owner signed
// it (owner is the owner's verifying key: ErrUnsigned or ErrBadSignature
// otherwise), if it is whole (ErrInvalid), if its item is stored (ErrNotFound),
// if its item has not been removed by its owner (ErrRemoved), and if its serial
// is above every serial stored for the same agent and item (ErrConflict). A grant
// that allows nothing is the exception to the removal rule: it is kept for a
// removed item too, because it is how an agent's access is ended. The serial rule
// is what makes a newer grant replace an older one for good: the older rows stay
// as history, but a grant with a lower or the same serial can never be put back,
// whoever asks, so the server cannot widen an agent's access again by replaying a
// grant the owner has since narrowed or ended. A serial may skip numbers. Nothing
// is stored when a grant is refused.
func (s *Store) PutGrant(ctx context.Context, owner crypto.VerifyingKey, sg SignedGrant) error {
	if err := sg.verify(owner); err != nil {
		if errors.Is(err, crypto.ErrBadGrant) {
			return fmt.Errorf("%w: the grant is not complete or well formed (%w)", ErrInvalid, err)
		}
		return err
	}
	g := sg.Grant
	if g.Serial > math.MaxInt64 { // the column is a signed 64-bit integer
		return fmt.Errorf("%w: the serial of a grant is too large to keep", ErrInvalid)
	}
	var flags int
	if g.Reveal {
		flags |= flagReveal
	}
	if g.AskEveryTime {
		flags |= flagAsk
	}
	if g.NoExpiry {
		flags |= flagNoExpiry
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	// The transaction holds the write lock from its first statement, so nobody
	// can store a grant between the reads below and the insert.
	var found int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM items WHERE id = ?`, g.ItemID[:]).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	// A removed item gets no new access: the owner's removal is the last version of
	// the item, and a grant that allows something could only be used to read what
	// the owner took away. A grant that allows nothing (no host, no program, no
	// reveal) adds nothing, and it is how the owner ends an agent's access, which
	// must still be possible for an item that is gone: the agent's grants from
	// before the removal are not withdrawn by it.
	var latest int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM item_versions WHERE item_id = ?`, g.ItemID[:]).Scan(&latest); err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	gone, err := newestIsARemoval(ctx, tx, ID(g.ItemID), latest)
	if err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	if gone && (len(g.Hosts) > 0 || len(g.Commands) > 0 || g.Reveal) {
		return ErrRemoved
	}
	var newest sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT MAX(serial) FROM grants WHERE agent = ? AND item_id = ?`, g.Agent[:], g.ItemID[:]).Scan(&newest); err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	if newest.Valid && g.Serial <= uint64(newest.Int64) { //nolint:gosec // serials are 1 or more
		return fmt.Errorf("%w: the owner has already made grant %d for this agent and item, so grant %d is not newer", ErrConflict, newest.Int64, g.Serial)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO grants (agent, item_id, serial, issued_at, expires_at, flags, hosts, commands, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.Agent[:], g.ItemID[:], int64(g.Serial), g.IssuedAt, g.ExpiresAt, flags, //nolint:gosec // checked above
		encodeList(g.Hosts), encodeList(g.Commands), sg.Signature); err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not store the grant: %w", err)
	}
	return nil
}

// Every read below takes owner, the owner's verifying key, and checks the
// owner's signature on each grant before it returns it, as the reads of items
// do (see [Store.Latest]): a server's file, or a copy of it, cannot make a
// reader take a grant the owner did not sign. The key must be one the reader
// already trusts. The answer is the grant with the highest serial, and it is
// that row that is checked: if it is damaged or forged the answer is an error,
// never the older grant below it, which would hand back what the owner has
// since replaced.
//
// None of them looks at the clock, so an answer may be a grant that has run out;
// vault.Checker.Authorize is what refuses it.

const grantColumns = `agent, item_id, serial, issued_at, expires_at, flags, hosts, commands, signature`

// CurrentGrant returns the newest grant the owner made for this agent and this
// item, or ErrNotFound if there is none.
func (s *Store) CurrentGrant(ctx context.Context, owner crypto.VerifyingKey, agent [crypto.AgentHashSize]byte, item ID) (SignedGrant, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+grantColumns+` FROM grants WHERE agent = ? AND item_id = ? ORDER BY serial DESC LIMIT 1`, agent[:], item[:])
	sg, err := scanGrant(row)
	if err != nil {
		return SignedGrant{}, err
	}
	if err := sg.verifyRead(owner); err != nil {
		return SignedGrant{}, err
	}
	return sg, nil
}

// CurrentGrants returns the newest grant for each item the agent has been given
// a grant for, ordered by item id. It is empty if the agent has none. If any of
// them fails its check the answer is that error and nothing else.
func (s *Store) CurrentGrants(ctx context.Context, owner crypto.VerifyingKey, agent [crypto.AgentHashSize]byte) ([]SignedGrant, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+grantColumns+` FROM grants g WHERE g.agent = ?
		 AND g.serial = (SELECT MAX(h.serial) FROM grants h WHERE h.agent = g.agent AND h.item_id = g.item_id)
		 ORDER BY g.item_id`, agent[:])
	if err != nil {
		return nil, fmt.Errorf("could not read the grants: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var out []SignedGrant
	for rows.Next() {
		sg, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sg)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read the grants: %w", err)
	}
	for _, sg := range out {
		if err := sg.verifyRead(owner); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// NewestSerial returns the highest serial the owner has made for this agent and
// item, as far as this store knows, or 0 if there is none: the number the
// checker passes to vault.Checker.Authorize as the newest grant it has seen. It
// is the serial of a grant that was checked, so a damaged or forged newest row is
// an error and never a lower number.
//
// A store cannot remember a grant that was removed from its file. This number
// is only as good as the file; the agent's own helper keeps its own highest
// serial for that reason.
func (s *Store) NewestSerial(ctx context.Context, owner crypto.VerifyingKey, agent [crypto.AgentHashSize]byte, item ID) (uint64, error) {
	sg, err := s.CurrentGrant(ctx, owner, agent, item)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return sg.Grant.Serial, nil
}

// verifyRead is verify for a grant that was read, so a grant that is not whole
// is damaged, and the item and the serial are named in the error.
func (sg SignedGrant) verifyRead(owner crypto.VerifyingKey) error {
	err := sg.verify(owner)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrBadGrant):
		err = fmt.Errorf("%w: a stored grant is not whole (%w)", ErrCorrupt, err)
	}
	return fmt.Errorf("item %s, grant %d: %w", ID(sg.Grant.ItemID), sg.Grant.Serial, err)
}

// scanGrant reads one row and checks its shape: whatever is in the file, only
// something that looks like what the store wrote leaves it. The signature is
// read but not checked here.
func scanGrant(r scanner) (SignedGrant, error) {
	var (
		agent, item, hosts, commands, sig []byte
		serial, issued, expires, flags    int64
	)
	if err := r.Scan(&agent, &item, &serial, &issued, &expires, &flags, &hosts, &commands, &sig); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SignedGrant{}, ErrNotFound
		}
		return SignedGrant{}, fmt.Errorf("could not read a grant: %w", err)
	}
	if len(agent) != crypto.AgentHashSize || len(item) != IDSize || serial < 1 || issued < 0 || expires < 0 || flags < 0 || flags > flagsMask {
		return SignedGrant{}, fmt.Errorf("%w: a grant has a bad agent, item, serial, time or flag", ErrCorrupt)
	}
	hostList, errH := decodeList(hosts)
	commandList, errC := decodeList(commands)
	if errH != nil || errC != nil {
		return SignedGrant{}, fmt.Errorf("%w: the hosts or programs of a grant are damaged", ErrCorrupt)
	}
	g := crypto.Grant{
		Serial: uint64(serial), IssuedAt: issued, ExpiresAt: expires, //nolint:gosec // checked to be 1 or more
		Reveal:       flags&flagReveal != 0,
		AskEveryTime: flags&flagAsk != 0,
		NoExpiry:     flags&flagNoExpiry != 0,
		Hosts:        hostList,
		Commands:     commandList,
	}
	copy(g.Agent[:], agent)
	copy(g.ItemID[:], item)
	return SignedGrant{Grant: g, Signature: sig}, nil
}

// errBadList is what decodeList says about bytes that are not a list.
var errBadList = errors.New("not a list of hosts or programs")

// encodeList writes the hosts or the programs of a grant as a blob: one byte
// with the number of entries, then each entry as one byte with its length and
// its bytes. This is the same shape the signed bytes use, with the same limits,
// which the signature check enforces on every read. The caller has already
// checked that there are at most 64 entries of at most 255 bytes, which every
// whole grant satisfies. An empty list is the single byte 0, so that the column
// is never empty.
func encodeList(list []string) []byte {
	out := []byte{byte(len(list))} //nolint:gosec // at most crypto.MaxGrantList
	for _, s := range list {
		out = append(out, byte(len(s))) //nolint:gosec // at most 255
		out = append(out, s...)
	}
	return out
}

// decodeList reads what encodeList wrote and nothing else: a count of at most
// crypto.MaxGrantList, entries of 1 to 255 bytes, and no byte left over, so one
// list has exactly one spelling. What the entries mean (host names, programs) is
// not looked at here; the signature check does that through the grant. An empty
// list comes back as nil.
func decodeList(b []byte) ([]string, error) {
	if len(b) == 0 || int(b[0]) > crypto.MaxGrantList {
		return nil, errBadList
	}
	n, rest := int(b[0]), b[1:]
	var out []string
	for range n {
		if len(rest) == 0 || rest[0] == 0 || int(rest[0]) >= len(rest) {
			return nil, errBadList
		}
		l := int(rest[0])
		out = append(out, string(rest[1:1+l]))
		rest = rest[1+l:]
	}
	if len(rest) != 0 {
		return nil, errBadList
	}
	return out, nil
}
