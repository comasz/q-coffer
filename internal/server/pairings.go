package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/pairing"
	"github.com/comasz/q-coffer/internal/store"
)

// The answers of the pairing addresses. As elsewhere, none of them repeats what
// the client sent.
const (
	msgPairingOff    = "agent pairing is not set up on this vault"
	msgNeedsJSON     = "this address takes its request as application/json"
	msgBadPairing    = "the pairing request was not accepted: it must be whole, in the form the vault documents, and signed with the key it names"
	msgPairingOld    = "this pairing request is dated too long ago to be kept: sign a new one"
	msgPairingFull   = "the vault already holds as many pairing requests as it keeps: ask its owner to answer them, or try again in a few minutes"
	msgPairingCode   = "another pairing request that the vault holds has the same code as this one: sign a new one"
	msgNoSuchPairing = "there is no such pairing request: it may have run out, and the agent can ask to be paired again"
	msgNewTooFast    = "this vault takes new pairing requests only so fast: try again when the time in Retry-After has passed"
	msgPollTooFast   = "this vault answers questions about pairing requests only so fast: try again when the time in Retry-After has passed"
)

// maxPairingBody is the most a pairing request can take as a body: the verifying
// key (2606 characters), the recipient (1958), the signature (4415), the label
// (64 bytes) and the fixed words and numbers around them come to about 9.2 KB. A
// longer body is refused before anything is read from it. It is a fact of the
// format and not a setting, so that no setting can make the address accept more.
const maxPairingBody = 16 * 1024

// The states a pairing request is reported in.
const (
	pairingWaiting  = "waiting"
	pairingApproved = "approved"
	pairingDenied   = "denied"
)

// pairingRequestBody is a pairing request as it travels: the fields of
// [crypto.PairingRequest] in text, and the agent's signature. The form is exactly
// what [encodePairingRequest] writes (compact, these fields in this order, the
// keys in their canonical text, base64 in the URL-safe unpadded alphabet), and the
// vault takes no other spelling of the same request.
type pairingRequestBody struct {
	Time      int64  `json:"time"`
	Nonce     string `json:"nonce"`
	Signing   string `json:"signing"`
	Recipient string `json:"recipient"`
	Label     string `json:"label"`
	Signature string `json:"signature"`
}

// marshalBody writes v as compact JSON with nothing escaped that JSON does not
// need escaped, and no line break at the end: the one form that is signed into no
// record, but that the vault compares what it reads with.
func marshalBody(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// encodePairingRequest writes a request and its signature as the body of a
// request to the vault.
func encodePairingRequest(r crypto.PairingRequest, signature []byte) ([]byte, error) {
	return marshalBody(bodyOf(r, signature))
}

// EncodePairingRequest writes a signed pairing request as the body of a request to
// POST /v1/pairings, in the one form the vault takes. It is what an agent's helper
// sends, so that what it writes and what the vault reads are defined in one place.
func EncodePairingRequest(r crypto.PairingRequest, signature []byte) ([]byte, error) {
	return encodePairingRequest(r, signature)
}

// bodyOf is the fields of a request in the form they are written in.
func bodyOf(r crypto.PairingRequest, signature []byte) pairingRequestBody {
	return pairingRequestBody{
		Time: r.Time, Nonce: b64.EncodeToString(r.Nonce[:]), Signing: r.Signing.String(),
		Recipient: r.Recipient.String(), Label: r.Label, Signature: b64.EncodeToString(signature),
	}
}

// decodePairingRequest reads a body as [encodePairingRequest] writes it, and only
// as that: a field that is missing or repeated or that the vault does not know,
// another order, a space, a line break, an escape that is not needed, a number that
// is not written as a plain integer, base64 that is not in its one spelling, data
// after the object, and a key that is not valid all make it false. The signature is
// not checked here, and neither is the label: the book does both when it takes the
// request, with everything else a request must be.
func decodePairingRequest(body []byte) (crypto.PairingRequest, []byte, bool) {
	var in pairingRequestBody
	if len(body) > maxPairingBody {
		return crypto.PairingRequest{}, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return crypto.PairingRequest{}, nil, false
	}
	nonce, ok := decodeB64(in.Nonce)
	if !ok || len(nonce) != crypto.PairingNonceSize {
		return crypto.PairingRequest{}, nil, false
	}
	signing, err := crypto.ParseVerifyingKeyText(in.Signing)
	if err != nil {
		return crypto.PairingRequest{}, nil, false
	}
	recipient, err := crypto.ParseRecipient(in.Recipient)
	if err != nil {
		return crypto.PairingRequest{}, nil, false
	}
	sig, ok := decodeB64(in.Signature)
	if !ok || len(sig) == 0 {
		return crypto.PairingRequest{}, nil, false
	}
	req := crypto.PairingRequest{Time: in.Time, Signing: signing, Recipient: recipient, Label: in.Label}
	copy(req.Nonce[:], nonce)
	// What was read must be what would be written: that keeps out duplicate and
	// reordered fields, odd spellings and trailing data in one comparison.
	again, err := encodePairingRequest(req, sig)
	if err != nil || !bytes.Equal(again, body) {
		return crypto.PairingRequest{}, nil, false
	}
	return req, sig, true
}

// pairingState is the answer to a pairing request and to the agent's later
// question about it. It never holds the request: the agent has it.
type pairingState struct {
	// ID names the request ([crypto.PairingRequest.ID]), and is the id of the
	// agent's key entry once the owner approves.
	ID string `json:"id"`
	// Status is "waiting", "approved" or "denied".
	Status string `json:"status"`
	// Expires is when the vault forgets a request that nobody has answered, or the
	// answer to one that was answered, in seconds since 1970. It is 0 for an agent
	// that the vault keeps.
	Expires int64 `json:"expires"`
	// CodeDigits is how many digits the pairing code has. The agent works the code
	// out itself, from the request it signed, and shows it.
	CodeDigits int `json:"code_digits"`
	// Approval is there for an approved request.
	Approval *pairingApproval `json:"approval,omitempty"`
}

// pairingApproval is what the owner's approval gives the agent: the record it
// can check against the owner's key, which it takes from here and must compare
// with the key it was told about some other way.
type pairingApproval struct {
	// ApprovedAt, Label and Signature are the fields of [crypto.AgentRecord] that
	// the agent does not have already; with its own id and keys they are the record.
	ApprovedAt int64  `json:"approved_at"`
	Label      string `json:"label"`
	Signature  string `json:"signature"`
	// Owner is the verifying key that checks the signature, in its text form.
	Owner string `json:"owner"`
}

// pairingRoutes registers the addresses of agent pairing. A request is taken and
// asked about by anyone who can reach the vault, because the agent has no key the
// vault knows yet: the request is signed by its own key, which proves only that
// the sender holds it, and the owner decides. The owner reads the requests and
// answers them with requests signed with the owner's key, and a login does not open
// those: an approval adds an agent, which is access, and only the owner's signature
// gives it.
func (s *Server) pairingRoutes() {
	owner := []store.KeyKind{store.KeyOwner}
	s.handle("/v1/pairings", methods{http.MethodPost: s.submitPairing, http.MethodGet: s.signed(owner, s.listPairings)})
	s.handle("/v1/pairings/{id}", methods{http.MethodGet: s.pollPairing})
	s.handle("/v1/pairings/{id}/approve", methods{http.MethodPost: s.signed(owner, s.approvePairing)})
	s.handle("/v1/pairings/{id}/deny", methods{http.MethodPost: s.signed(owner, s.denyPairing)})
}

// pairingReady answers 503 itself when the pairing addresses cannot work: there is
// no vault to keep an agent in or no audit log to write to.
func (s *Server) pairingReady(w http.ResponseWriter) bool {
	if s.store == nil || s.audit == nil {
		writeError(w, http.StatusServiceUnavailable, msgPairingOff)
		return false
	}
	return true
}

// tooFast answers a caller that the limit says no to, and when to try again: the
// time that is left of the window, in whole seconds and rounded up, so that the
// caller who waits that long is not told no again. A refusal always has some time
// left (a window that is over is a new one), so the number is never 0.
func tooFast(w http.ResponseWriter, left time.Duration, msg string) {
	secs := int((left + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, msg)
}

// isJSON reports whether the request says its body is JSON. An address that takes
// no signature asks for it, so that a page of another site cannot make a browser
// send it a form.
func isJSON(r *http.Request) bool {
	v := r.Header.Values("Content-Type")
	if len(v) != 1 {
		return false
	}
	mt, _, err := mime.ParseMediaType(v[0])
	return err == nil && mt == "application/json"
}

// parsePairingID reads the id of a request from an address, in its one spelling.
func parsePairingID(text string) (pairing.ID, bool) {
	id, err := store.ParseID(text)
	if err != nil || id.IsZero() {
		return pairing.ID{}, false
	}
	return pairing.ID(id), true
}

// submitPairing takes a pairing request. It needs no signature of the agent's
// kind, so the order is what keeps it cheap: the limit first, before a byte of the
// body is read, then the form (which costs nothing), then the checks of the book
// (the signature, which costs) and only for a request the book is going to keep
// the line in the audit log, written before the request is kept. A request that is
// refused leaves nothing behind, and one that is sent twice is written down once.
func (s *Server) submitPairing(w http.ResponseWriter, r *http.Request) {
	if !s.pairingReady(w) {
		return
	}
	now := s.now()
	if ok, left := s.submitRate.take(now); !ok {
		s.log.Debug("a pairing request was not looked at: the limit of this window was reached")
		tooFast(w, left, msgNewTooFast)
		return
	}
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, msgNeedsJSON)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	req, sig, ok := decodePairingRequest(body)
	if !ok {
		s.log.Debug("a pairing request was not accepted", "why", "not in form")
		writeError(w, http.StatusBadRequest, msgBadPairing)
		return
	}
	var logErr error
	entry, created, err := s.pairings.SubmitWith(req, sig, now, func(e pairing.Entry) error {
		// The agent has no key entry yet, so the actor is the request itself.
		logErr = s.record(r.Context(), audit.Event{
			ActorKind: crypto.ActorAgent, Actor: store.ID(e.ID), Action: audit.AgentPairingStarted, Result: audit.OK,
		})
		return logErr
	})
	if logErr != nil {
		s.log.Error("the audit log could not be written", "error", logErr)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	if err != nil {
		status, msg, why := refusal(err)
		s.log.Debug("a pairing request was not accepted", "why", why)
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "60")
		}
		writeError(w, status, msg)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, s.stateOf(entry))
}

// refusal says how the book's refusal of a request is answered, with a fixed word
// for the log. Whatever it does not know is the request's fault: what the book
// checks is the request.
func refusal(err error) (status int, msg, why string) {
	switch {
	case errors.Is(err, crypto.ErrPairingStale):
		return http.StatusBadRequest, msgStaleClock, "stale"
	case errors.Is(err, pairing.ErrExpired):
		return http.StatusBadRequest, msgPairingOld, "too old"
	case errors.Is(err, pairing.ErrCodeTaken):
		return http.StatusConflict, msgPairingCode, "code taken"
	case errors.Is(err, pairing.ErrFull):
		return http.StatusServiceUnavailable, msgPairingFull, "full"
	default:
		return http.StatusBadRequest, msgBadPairing, "not valid"
	}
}

// stateOf is what a request that the book keeps is reported as, without an
// approval: the waiting and the denied. A request that somebody is answering is
// still waiting to the agent.
func (s *Server) stateOf(e pairing.Entry) pairingState {
	st := pairingState{ID: e.ID.String(), Status: pairingWaiting, Expires: e.Expires.Unix(), CodeDigits: s.set.Pairing.CodeDigits}
	switch e.Status { //nolint:exhaustive // Waiting and Claimed are both "waiting" to the agent
	case pairing.Approved:
		st.Status = pairingApproved
	case pairing.Denied:
		st.Status = pairingDenied
	}
	return st
}

// pollPairing answers an agent that asks how its request stands. Anybody who
// knows the id may ask, and learns only what the agent that holds the request
// learns: the id is not secret, and what an approved agent is told is the public
// keys and sealed text that the vault keeps for it. The limit on asking is its
// own, apart from the one on new requests.
func (s *Server) pollPairing(w http.ResponseWriter, r *http.Request) {
	if !s.pairingReady(w) {
		return
	}
	now := s.now()
	if ok, left := s.pollRate.take(now); !ok {
		s.log.Debug("a question about a pairing request was not answered: the limit of this window was reached")
		tooFast(w, left, msgPollTooFast)
		return
	}
	id, ok := parsePairingID(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, msgNoSuchPairing)
		return
	}
	ctx := r.Context()
	e, err := s.pairings.Get(id, now)
	switch {
	case err == nil:
		st := s.stateOf(e)
		if st.Status == pairingApproved {
			// The book says it was approved: the vault must hold the agent.
			a, owner, found, err := s.approvedAgent(ctx, store.ID(id))
			if err != nil || !found {
				s.log.Error("a pairing request was approved but its agent cannot be read", "error", err)
				writeError(w, http.StatusInternalServerError, msgInternalError)
				return
			}
			st.Approval = approvalOf(a, owner)
		}
		writeJSON(w, http.StatusOK, st)
	case errors.Is(err, pairing.ErrNotFound):
		// The book is in memory only. After a restart, or when the answer has been
		// forgotten, the vault itself still holds an agent that was approved.
		a, owner, found, err := s.approvedAgent(ctx, store.ID(id))
		switch {
		case err != nil:
			s.fail(w, "an agent could not be read", err)
		case !found:
			writeError(w, http.StatusNotFound, msgNoSuchPairing)
		default:
			writeJSON(w, http.StatusOK, pairingState{
				ID: id.String(), Status: pairingApproved, CodeDigits: s.set.Pairing.CodeDigits, Approval: approvalOf(a, owner),
			})
		}
	default:
		s.fail(w, "a pairing request could not be read", err)
	}
}

// approvalOf is what an approved agent is told.
func approvalOf(a store.TrustedAgent, owner crypto.VerifyingKey) *pairingApproval {
	return &pairingApproval{
		ApprovedAt: a.ApprovedAt.Unix(), Label: b64.EncodeToString(a.Label),
		Signature: b64.EncodeToString(a.Signature), Owner: owner.String(),
	}
}

// approvedAgent finds the agent with this id, as the owner approved it, and the
// owner's key that the approval checks with. The vault does not know which of the
// owner keys in its list signed it, and does not take the record's word: it tries
// each owner key (there is normally one) and takes the one the signature checks
// with. An entry that is not an agent, or is one that no record of the owner's
// covers, is not found, whatever is in the list of keys: a key that somebody put in
// the file is never reported as approved. A record that does not check with any
// owner key is not found either, and a row that is damaged is an error.
func (s *Server) approvedAgent(ctx context.Context, id store.ID) (store.TrustedAgent, crypto.VerifyingKey, bool, error) {
	owners, err := s.store.PublicKeys(ctx, store.KeyOwner)
	if err != nil {
		return store.TrustedAgent{}, crypto.VerifyingKey{}, false, err
	}
	for _, o := range owners {
		if o.Signing.IsZero() {
			continue
		}
		a, err := s.store.TrustedAgent(ctx, o.Signing, id)
		switch {
		case err == nil:
			return a, o.Signing, true, nil
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrUnsigned):
			return store.TrustedAgent{}, crypto.VerifyingKey{}, false, nil
		case errors.Is(err, store.ErrBadSignature):
			s.log.Debug("the record of an agent does not check with one of the owner keys")
		default:
			return store.TrustedAgent{}, crypto.VerifyingKey{}, false, err
		}
	}
	return store.TrustedAgent{}, crypto.VerifyingKey{}, false, nil
}
