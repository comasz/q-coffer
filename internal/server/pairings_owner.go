package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/pairing"
	"github.com/comasz/q-coffer/internal/store"
)

// The answers of the addresses the owner answers requests at.
const (
	msgBadApproval     = "the approval was not accepted: it must be exactly what the vault documents, the time, the sealed label and the owner's signature, and nothing else"
	msgApprovalTime    = "the approval is dated too far from the vault's clock: check the clock on this computer"
	msgNotApproval     = "the vault does not take this as the owner's approval of this request: the record must be signed by the key that made this request, for exactly the keys in the pairing request, with its label sealed"
	msgPairingAnswered = "this pairing request has been answered already, or is being answered now"
	msgAgentKnown      = "an agent with these keys is already kept in this vault"
	msgTakesNoBody     = "this address takes no body"
)

// pendingPairing is a request that waits for the owner, as the owner's device
// reads it. The request is there whole, with the agent's signature, so that the
// device works out the request's id and code and the keys' fingerprints itself,
// and checks the signature, and does not take any of it from the vault's word: the
// vault could show the owner one request and keep another. Received and Expires
// are in seconds since 1970.
type pendingPairing struct {
	ID       string             `json:"id"`
	Received int64              `json:"received"`
	Expires  int64              `json:"expires"`
	Request  pairingRequestBody `json:"request"`
}

// pendingList is the answer to the owner's question which requests wait. The
// number of digits is the one the agents were told, for the codes.
type pendingList struct {
	CodeDigits int              `json:"code_digits"`
	Pairings   []pendingPairing `json:"pairings"`
}

// approvalBody is what the owner's device sends to approve a request: the fields
// of the owner's record ([crypto.AgentRecord]) that the vault does not have. The
// entry's id is the request's, and the keys are the request's: the vault takes
// them from the request it holds, so the owner's signature can only match if the
// owner signed the keys that the request holds. The form is the one
// [decodeApproval] takes and no other.
type approvalBody struct {
	ApprovedAt int64  `json:"approved_at"`
	Label      string `json:"label"`
	Signature  string `json:"signature"`
}

// decodeApproval reads a body in exactly the form [approvalBody] is written in.
func decodeApproval(body []byte) (approvedAt int64, label, signature []byte, ok bool) {
	var in approvalBody
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 0, nil, nil, false
	}
	label, ok = decodeB64(in.Label)
	if !ok || len(label) == 0 {
		return 0, nil, nil, false
	}
	signature, ok = decodeB64(in.Signature)
	if !ok || len(signature) == 0 {
		return 0, nil, nil, false
	}
	again, err := marshalBody(in)
	if err != nil || !bytes.Equal(again, body) {
		return 0, nil, nil, false
	}
	return in.ApprovedAt, label, signature, true
}

// pairedLine writes what the owner did with a request to the audit log: the actor
// is the owner's key, the item is the id of the request, which is the id of the
// agent's key entry when it is approved, and the request is the owner's signed one.
func (s *Server) pairedLine(ctx context.Context, c Caller, id store.ID, result audit.Result) error {
	ev := s.ownerEvent(c.Key, audit.AgentPaired, result, id)
	ev.Request = c.Request
	return s.record(ctx, ev)
}

// listPairings lists the requests that wait for the owner, the oldest first. A
// request that somebody is answering is not in it, and neither is one that was
// answered.
func (s *Server) listPairings(w http.ResponseWriter, _ *http.Request, _ Caller) {
	if !s.pairingReady(w) {
		return
	}
	waiting := s.pairings.Pending(s.now())
	out := pendingList{CodeDigits: s.set.Pairing.CodeDigits, Pairings: make([]pendingPairing, 0, len(waiting))}
	for _, e := range waiting {
		out.Pairings = append(out.Pairings, pendingPairing{
			ID: e.ID.String(), Received: e.Received.Unix(), Expires: e.Expires.Unix(), Request: bodyOf(e.Request, e.Signature),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// approvePairing keeps an agent that the owner approved. The order is the point.
// Nothing is written until the body is in its form and dated right. The request is
// then claimed, so that nobody else answers it, and given back if this does not end
// in an approval (whichever way it ends). The line in the audit log is written
// before the agent is kept, and a line that says it failed after, if the vault then
// refuses it. The vault keeps the agent only with the owner's signature, over the
// keys of the request it holds and not of anything the body says.
func (s *Server) approvePairing(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.pairingReady(w) {
		return
	}
	id, ok := parsePairingID(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	approvedAt, label, signature, ok := decodeApproval(body)
	if !ok {
		writeError(w, http.StatusBadRequest, msgBadApproval)
		return
	}
	now := s.now()
	// The owner's device approves now: a time far from the vault's clock is a clock
	// that is wrong, or a record made earlier and kept.
	skew := int64(s.set.Requests.MaxClockSkew.D().Seconds())
	if approvedAt < now.Unix()-skew || approvedAt > now.Unix()+skew {
		writeError(w, http.StatusBadRequest, msgApprovalTime)
		return
	}

	entry, lease, err := s.pairings.Claim(id, now)
	switch {
	case errors.Is(err, pairing.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	case errors.Is(err, pairing.ErrState):
		writeError(w, http.StatusConflict, msgPairingAnswered)
		return
	case err != nil:
		s.fail(w, "a pairing request could not be claimed", err)
		return
	}
	approved := false
	defer func() {
		if !approved {
			_ = s.pairings.Release(lease, s.now())
		}
	}()

	ctx := r.Context()
	agentID := store.ID(id)
	if err := s.pairedLine(ctx, c, agentID, audit.OK); err != nil {
		s.log.Error("the audit log could not be written", "error", err)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	na := store.NewAgent{
		ID: agentID, Signing: entry.Request.Signing, Recipient: entry.Request.Recipient,
		ApprovedAt: time.Unix(approvedAt, 0).UTC(), Label: label, Signature: signature,
	}
	lim := crypto.Limits{MaxPlaintext: s.set.Limits.MaxMetadataBytes, MaxRecipients: s.set.Limits.MaxRecipients}
	switch err := s.store.AddAgent(ctx, c.Signing, na, lim); {
	case err == nil:
	case errors.Is(err, store.ErrExists) && s.keptAlready(ctx, c.Signing, na):
		// The owner's approval of this very request is in the vault: an earlier try
		// whose claim ran out before it was written down in the book. Say so.
	default:
		// The line said it was approved and it was not: say so too.
		_ = s.pairedLine(ctx, c, agentID, audit.Failed)
		status, msg := approvalRefusal(err)
		if status == http.StatusInternalServerError {
			s.log.Error("an agent could not be kept", "error", err)
		} else {
			s.log.Debug("an approval was not accepted", "why", status)
		}
		writeError(w, status, msg)
		return
	}
	approved = true
	if err := s.pairings.Approve(lease, s.now()); err != nil {
		// The agent is in the vault, which is the truth: the book will say so when it
		// is asked, from the vault, once it has let the request go.
		s.log.Debug("the book could not be told of an approval")
	}
	writeJSON(w, http.StatusOK, pairingState{ID: id.String(), Status: pairingApproved, CodeDigits: s.set.Pairing.CodeDigits})
}

// approvalRefusal says how the vault's refusal to keep an agent is answered.
func approvalRefusal(err error) (status int, msg string) {
	switch {
	case errors.Is(err, store.ErrUnsigned), errors.Is(err, store.ErrBadSignature), errors.Is(err, store.ErrInvalid):
		return http.StatusBadRequest, msgNotApproval
	case errors.Is(err, store.ErrExists):
		return http.StatusConflict, msgAgentKnown
	default:
		return http.StatusInternalServerError, msgInternalError
	}
}

// keptAlready reports whether the vault holds, as approved by the owner, an agent
// with this entry and these keys.
func (s *Server) keptAlready(ctx context.Context, owner crypto.VerifyingKey, na store.NewAgent) bool {
	a, err := s.store.TrustedAgent(ctx, owner, na.ID)
	return err == nil && a.Signing == na.Signing && a.Recipient == na.Recipient
}

// denyPairing answers a request that waits with no. The line is written before the
// book is told, and one that says it failed after if the book then refuses.
func (s *Server) denyPairing(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.pairingReady(w) {
		return
	}
	id, ok := parsePairingID(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	if len(body) != 0 {
		writeError(w, http.StatusBadRequest, msgTakesNoBody)
		return
	}
	e, err := s.pairings.Get(id, s.now())
	switch {
	case errors.Is(err, pairing.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	case err != nil:
		s.fail(w, "a pairing request could not be read", err)
		return
	case e.Status != pairing.Waiting:
		writeError(w, http.StatusConflict, msgPairingAnswered)
		return
	}
	ctx := r.Context()
	if err := s.pairedLine(ctx, c, store.ID(id), audit.Denied); err != nil {
		s.log.Error("the audit log could not be written", "error", err)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	err = s.pairings.Deny(id, s.now())
	if err == nil {
		writeJSON(w, http.StatusOK, pairingState{ID: id.String(), Status: pairingDenied, CodeDigits: s.set.Pairing.CodeDigits})
		return
	}
	// Somebody answered it between the look and the answer.
	_ = s.pairedLine(ctx, c, store.ID(id), audit.Failed)
	if errors.Is(err, pairing.ErrNotFound) {
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	}
	writeError(w, http.StatusConflict, msgPairingAnswered)
}
