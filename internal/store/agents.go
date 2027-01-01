package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// NewAgent is an agent the owner has approved, ready to be kept: the owner's
// device made the entry id, sealed the label and signed the record, and the vault
// checks the signature before it keeps anything.
type NewAgent struct {
	// ID is the vault's id for the agent's key entry. The owner's device chooses it,
	// because the owner signs it. The vault's pairing addresses take the id of the
	// pairing request that the owner approved ([crypto.PairingRequest.ID]), so that
	// the agent knows the id of its key before it is approved.
	ID ID
	// Signing and Recipient are the agent's two public keys, as it sent them in its
	// pairing request.
	Signing   crypto.VerifyingKey
	Recipient crypto.Recipient
	// ApprovedAt is when the owner approved the agent, to the second.
	ApprovedAt time.Time
	// Label is the agent's name as the owner chose it, a sealed message for the
	// owner and the recovery key.
	Label []byte
	// Signature is the owner's signature on the record of these fields
	// ([crypto.SignAgentRecord]).
	Signature []byte
}

func (a NewAgent) record() crypto.AgentRecord {
	return crypto.AgentRecord{KeyID: a.ID, ApprovedAt: a.ApprovedAt.Unix(), Signing: a.Signing, Recipient: a.Recipient, Label: a.Label}
}

// AddAgent keeps an agent the owner approved: its two public keys, as an entry of
// the list of keys, and the owner's signed record, in one transaction. It checks
// the owner's signature with owner first, and keeps nothing that does not match:
// an agent with no signature is [ErrUnsigned], one whose signature does not match
// its entry, time, keys or label, or that another key signed, is [ErrBadSignature],
// a record that is not whole, a label that is not a sealed message within lim and
// the owner's own signing key as an agent's are [ErrInvalid], and an id or a key
// that is stored already is [ErrExists] (a key is stored once, so one key cannot
// be both an agent and anything else).
//
// owner must be the owner's verifying key from the caller's own trusted place, as
// for every other signed record. The error never repeats the label or a key.
func (s *Store) AddAgent(ctx context.Context, owner crypto.VerifyingKey, a NewAgent, lim crypto.Limits) error {
	if owner.IsZero() {
		return fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}
	rec := a.record()
	if err := checkAgentFields(rec); err != nil {
		return err
	}
	if a.Signing == owner {
		return fmt.Errorf("%w: an agent cannot hold the owner's signing key", ErrInvalid)
	}
	if err := crypto.CheckSealed(a.Label, lim); err != nil {
		return fmt.Errorf("%w: the agent's label is not a sealed message within the limits", ErrInvalid)
	}
	if len(a.Signature) == 0 {
		return fmt.Errorf("%w: the agent has no signature from the owner", ErrUnsigned)
	}
	if err := crypto.VerifyAgentRecord(owner, rec, a.Signature); err != nil {
		return fmt.Errorf("%w (%w): the owner did not approve this agent", ErrBadSignature, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not keep the agent: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a failed rollback leaves nothing to undo
	key := PublicKey{ID: a.ID, Kind: KeyAgent, Signing: a.Signing, Recipient: a.Recipient, AddedAt: a.ApprovedAt}
	if err := insertKey(ctx, tx, key); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO agent_records (key_id, approved_at, label, signature) VALUES (?, ?, ?, ?)`,
		a.ID[:], a.ApprovedAt.Unix(), a.Label, a.Signature); err != nil {
		if isDuplicate(err) {
			return ErrExists
		}
		return fmt.Errorf("could not keep the agent: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not keep the agent: %w", err)
	}
	return nil
}

// checkAgentFields refuses a record that is not whole, as ErrInvalid, so that a
// caller's mistake is told apart from a signature that does not match.
func checkAgentFields(rec crypto.AgentRecord) error {
	if rec.KeyID == ([crypto.AgentKeyIDSize]byte{}) || rec.ApprovedAt < 1 || rec.Signing.IsZero() || rec.Recipient.IsZero() || len(rec.Label) == 0 {
		return fmt.Errorf("%w: an agent needs an entry id, a time, both public keys and a label", ErrInvalid)
	}
	return nil
}

// TrustedAgent is an agent that the owner has approved, read from the vault and
// checked.
type TrustedAgent struct {
	// ID is the vault's id for the agent's key entry, which is also the id the
	// agent signs its requests with and the id an audit entry names it by.
	ID ID
	// Signing is the agent's verifying key and Recipient the recipient that
	// secrets are sealed to for it. They are the keys the owner's signature covers.
	Signing   crypto.VerifyingKey
	Recipient crypto.Recipient
	// ApprovedAt is when the owner approved it.
	ApprovedAt time.Time
	// Label is the agent's sealed name, exactly as the owner signed it. Only the
	// owner's device and the recovery key can open it.
	Label []byte
	// Signature is the owner's signature on the record of the fields above
	// ([crypto.SignAgentRecord]), which has been checked with the owner's key that
	// this agent was read with. It is there so that the agent can check it again,
	// with the owner's key as it holds it, and keep it.
	Signature []byte
}

// AgentProblem is an agent entry that cannot be trusted, and why: the error is one
// of [ErrUnsigned], [ErrBadSignature] and [ErrCorrupt], and never repeats a key or
// a label.
type AgentProblem struct {
	ID  ID
	Err error
}

// TrustedAgent returns the agent with this id, rebuilt from the vault's rows and
// checked with the owner's signature. It is how the owner's device, and any
// client, takes an agent's keys: never from [Store.PublicKey], whose rows anyone
// who can write the file can add or change.
//
// The errors: [ErrNotFound] if there is no agent entry with this id (a key of
// another kind is not an agent, whatever it is called); [ErrUnsigned] if the
// entry is there and the owner has no record for it, which is what a key that
// somebody added to the file looks like; [ErrBadSignature] if the record does not
// match the entry (a key was swapped, or the time or the label changed, or
// another key signed it); [ErrCorrupt] if a row is not what the store writes; and
// [ErrInvalid] for a zero owner key.
func (s *Store) TrustedAgent(ctx context.Context, owner crypto.VerifyingKey, id ID) (TrustedAgent, error) {
	if owner.IsZero() {
		return TrustedAgent{}, fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}
	row := s.db.QueryRowContext(ctx, agentQuery+` WHERE k.id = ?`, int(KeyAgent), id[:])
	raw, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TrustedAgent{}, ErrNotFound
	}
	if err != nil {
		return TrustedAgent{}, err
	}
	a, err := raw.check(owner)
	if errors.Is(err, errNotAnAgent) {
		return TrustedAgent{}, ErrNotFound
	}
	return a, err
}

// TrustedAgents returns every agent the owner approved, oldest first, and every
// entry that could not be trusted, each with its reason, so that one bad row does
// not hide the others and is not passed over either: a key that is in the list and
// that the owner never approved is a problem to show, not something to skip. The
// error is for a vault that cannot be read at all.
func (s *Store) TrustedAgents(ctx context.Context, owner crypto.VerifyingKey) ([]TrustedAgent, []AgentProblem, error) {
	if owner.IsZero() {
		return nil, nil, fmt.Errorf("%w: there is no owner key to check the signature with", ErrInvalid)
	}
	rows, err := s.db.QueryContext(ctx, agentQuery+` WHERE k.kind = ? OR r.key_id IS NOT NULL ORDER BY COALESCE(r.approved_at, k.created_at), k.id`, int(KeyAgent), int(KeyAgent))
	if err != nil {
		return nil, nil, fmt.Errorf("could not read the agents: %w", err)
	}
	defer rows.Close() //nolint:errcheck // reported by rows.Err
	var (
		agents   []TrustedAgent
		problems []AgentProblem
	)
	for rows.Next() {
		raw, err := scanAgent(rows)
		if err != nil {
			return nil, nil, err
		}
		a, err := raw.check(owner)
		if err != nil {
			if errors.Is(err, errNotAnAgent) {
				err = ErrCorrupt
			}
			problems = append(problems, AgentProblem{ID: raw.id, Err: err})
			continue
		}
		agents = append(agents, a)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("could not read the agents: %w", err)
	}
	return agents, problems, nil
}

// agentQuery joins an entry of the list of keys with the owner's record for it, if
// there is one. The first argument of every use is the kind of an agent.
const agentQuery = `SELECT k.id, k.kind = ?, k.verifying_key, k.recipient, k.created_at, r.approved_at, r.label, r.signature
	FROM public_keys k LEFT JOIN agent_records r ON r.key_id = k.id`

// errNotAnAgent is what an entry that is not an agent says when it is asked for
// as one: the single-agent read turns it into "not found", and the list into a
// damaged row when a record points at it.
var errNotAnAgent = errors.New("store: not an agent")

// rawAgent is a row as it was read, before anything about it is believed.
type rawAgent struct {
	id         ID
	isAgent    bool
	signing    []byte
	recipient  []byte
	createdAt  int64
	approvedAt sql.NullInt64
	label      []byte
	signature  []byte
}

func scanAgent(r scanner) (rawAgent, error) {
	var (
		raw rawAgent
		id  []byte
	)
	if err := r.Scan(&id, &raw.isAgent, &raw.signing, &raw.recipient, &raw.createdAt, &raw.approvedAt, &raw.label, &raw.signature); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return rawAgent{}, err
		}
		return rawAgent{}, fmt.Errorf("could not read an agent: %w", err)
	}
	if len(id) != IDSize {
		return rawAgent{}, fmt.Errorf("%w: an agent has a bad id", ErrCorrupt)
	}
	copy(raw.id[:], id)
	return raw, nil
}

// check turns a row into an agent, or says why it is not one the owner approved.
func (raw rawAgent) check(owner crypto.VerifyingKey) (TrustedAgent, error) {
	hasRecord := raw.approvedAt.Valid
	switch {
	case !raw.isAgent && !hasRecord:
		return TrustedAgent{}, errNotAnAgent
	case !raw.isAgent:
		return TrustedAgent{}, fmt.Errorf("%w: the owner's record of an agent names an entry that is not an agent", ErrCorrupt)
	case !hasRecord:
		return TrustedAgent{}, fmt.Errorf("%w: the vault has an agent key that the owner did not approve", ErrUnsigned)
	}
	if raw.approvedAt.Int64 < 1 || len(raw.signature) == 0 || raw.signing == nil || raw.recipient == nil {
		return TrustedAgent{}, fmt.Errorf("%w: an agent's record or keys are missing", ErrCorrupt)
	}
	signing, err := crypto.ParseVerifyingKey(raw.signing)
	if err != nil {
		return TrustedAgent{}, fmt.Errorf("%w: an agent has no valid verifying key", ErrCorrupt)
	}
	recipient, err := crypto.ParseRecipient(string(raw.recipient))
	if err != nil {
		return TrustedAgent{}, fmt.Errorf("%w: an agent has no valid recipient", ErrCorrupt)
	}
	if _, err := crypto.AgeFile(raw.label); err != nil {
		return TrustedAgent{}, fmt.Errorf("%w: an agent's label is not a sealed message", ErrCorrupt)
	}
	a := TrustedAgent{
		ID: raw.id, Signing: signing, Recipient: recipient, ApprovedAt: time.Unix(raw.approvedAt.Int64, 0).UTC(),
		Label: raw.label, Signature: raw.signature,
	}
	rec := crypto.AgentRecord{KeyID: raw.id, ApprovedAt: raw.approvedAt.Int64, Signing: signing, Recipient: recipient, Label: raw.label}
	if err := crypto.VerifyAgentRecord(owner, rec, raw.signature); err != nil {
		if errors.Is(err, crypto.ErrBadAgentRecord) {
			return TrustedAgent{}, fmt.Errorf("%w: an agent's record is not whole", ErrCorrupt)
		}
		return TrustedAgent{}, fmt.Errorf("%w (%w): the owner did not approve this agent as it stands", ErrBadSignature, err)
	}
	return a, nil
}
