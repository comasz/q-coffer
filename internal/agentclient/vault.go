package agentclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/server"
)

// The vault is not trusted by the agent for anything that is not signed. It is
// where the agent's request goes and where the owner's answer comes from, and it may
// be a vault that means harm: every answer is read as strictly as a parser can read
// it, is limited in size, is never followed anywhere else, and is never repeated to a
// person in its own words (what the agent says about an answer it wrote itself).

// Status is how the vault says a pairing request stands.
type Status uint8

// The states of a request.
const (
	// Waiting means the owner has not answered, or is answering.
	Waiting Status = iota + 1
	// Approved means the owner approved the agent and signed a record of it.
	Approved
	// Denied means the owner said no.
	Denied
)

// Approval is what the owner's approval gives the agent: the fields of the owner's
// record that the agent does not have already, and the key the vault says the record
// checks with. The key is the vault's word: the agent compares it with the one it was
// told about some other way before it believes anything else here.
type Approval struct {
	// ApprovedAt is when the owner approved, in seconds since 1970.
	ApprovedAt int64
	// Label is the agent's name, sealed to the owner and the recovery key, so the agent
	// cannot read it. It is in the record through its hash.
	Label []byte
	// Signature is the owner's signature of the record.
	Signature []byte
	// Owner is the verifying key that the vault says checks it.
	Owner crypto.VerifyingKey
}

// Answer is what the vault says of a pairing request.
type Answer struct {
	// ID names the request. It is checked against the one the agent made.
	ID [crypto.PairingIDSize]byte
	// Status is where the request stands.
	Status Status
	// Expires is when the vault forgets a request that nobody answers, or forgets the
	// answer to one that was answered. It is the zero time when the vault gave none.
	Expires time.Time
	// CodeDigits is how many digits the code has: the agent works the code out itself.
	CodeDigits int
	// Approval is there for an approved request, and only then.
	Approval *Approval
}

// Errors of talking to the vault. None of them holds a word the vault sent.
var (
	// ErrNotKnown means the vault does not know the request: it ran out, or the vault
	// was started again since, or it never had it.
	ErrNotKnown = errors.New("the vault does not know this pairing request: it ran out, or the vault was started again since it was made")
	// ErrBadAnswer means what the vault answered is not in the form it documents.
	ErrBadAnswer = errors.New("the vault's answer is not in the form the vault documents, so it was not used")
	// ErrAnswerTooLong means the vault's answer was longer than agent.max_response_bytes.
	ErrAnswerTooLong = errors.New("the vault's answer is longer than this agent reads (the setting agent.max_response_bytes), so it was not used")
	// ErrWrongRequest means the vault answered about another request than the one asked.
	ErrWrongRequest = errors.New("the vault answered about another request than the one this agent asked about, so it was not used")
)

// ConnectionError is a call that got no answer, in the fixed words of
// [server.ExplainConnectionError].
type ConnectionError struct{ Why string }

func (e *ConnectionError) Error() string { return e.Why }

// StatusError is a call that the vault answered with a status that is not success.
// The words are the agent's own, chosen by the status: whatever the vault wrote in
// the body is not read.
type StatusError struct {
	// Status is the HTTP status.
	Status int
	// RetryAfter is how long the vault asked the caller to wait, in whole seconds as
	// it wrote them; zero when it gave none, or gave something that is not a number of
	// seconds.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	switch {
	case e.Status == http.StatusBadRequest:
		return "the vault did not accept the request: it is not in the form this vault takes, or it is dated too far from the vault's clock (the clock of this computer must be right to within a minute), or it is too old"
	case e.Status == http.StatusConflict:
		return "another request that the vault holds has the same code as this one: run the command again, which makes a new request"
	case e.Status == http.StatusTooManyRequests:
		return fmt.Sprintf("the vault takes requests only so fast: try again in %d seconds", int((e.RetryAfter+time.Second-1)/time.Second))
	case e.Status == http.StatusServiceUnavailable:
		return "the vault cannot take the request now: the list of waiting requests may be full, or it cannot write its log. Ask the owner to answer the waiting requests, or try again in a few minutes"
	case e.Status >= 300 && e.Status < 400:
		return "the vault sent this agent to another address, which is never followed"
	case e.Status == http.StatusUnsupportedMediaType || e.Status == http.StatusRequestEntityTooLarge || e.Status == http.StatusMethodNotAllowed:
		return "the vault does not take a request in the form this version of q-coffer writes: the vault may be a different version"
	case e.Status >= 500:
		return fmt.Sprintf("the vault failed to answer (status %d)", e.Status)
	}
	return fmt.Sprintf("the vault answered with a status this version does not know (%d)", e.Status)
}

// maxRetryAfter is the longest wait a vault can ask for that is taken as a number.
const maxRetryAfter = 24 * time.Hour

// parseRetryAfter reads a Retry-After of the form a whole number of seconds, which
// is the only form the vault writes, and anything else as no advice at all.
func parseRetryAfter(v string) time.Duration {
	if v == "" || len(v) > 9 {
		return 0
	}
	n := 0
	for _, r := range v {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	d := time.Duration(n) * time.Second
	if d > maxRetryAfter {
		return maxRetryAfter
	}
	return d
}

// Vault is a client of one vault: the address it was given and the one certificate it
// trusts it by.
type Vault struct {
	address string
	cert    []byte
	client  *http.Client
	max     int64
}

// VaultOptions are the limits of one vault client, from the agent's settings.
type VaultOptions struct {
	// Timeout is how long one call may take, the answer included.
	Timeout time.Duration
	// MaxResponseBytes is the most read of one answer.
	MaxResponseBytes int
}

// NewVault makes a client for the vault at address (see [NormalizeAddress]) that
// trusts exactly the certificate in certPEM and offers one key exchange, the hybrid
// X25519MLKEM768, over TLS 1.3 ([server.ClientTLSConfig]). It uses no proxy, follows no
// redirect, keeps no cookie and asks for no compression.
func NewVault(address string, certPEM []byte, o VaultOptions) (*Vault, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, err
	}
	cfg, err := server.ClientTLSConfig(certPEM)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 || o.MaxResponseBytes < 1 {
		return nil, errors.New("a client of the vault needs a timeout and a limit on what it reads")
	}
	tr := &http.Transport{
		TLSClientConfig:        cfg,
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: o.Timeout}).DialContext,
		TLSHandshakeTimeout:    o.Timeout,
		ResponseHeaderTimeout:  o.Timeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
		MaxIdleConns:           1,
		IdleConnTimeout:        time.Minute,
	}
	return &Vault{
		address: addr,
		cert:    append([]byte(nil), certPEM...),
		max:     int64(o.MaxResponseBytes),
		client: &http.Client{
			Transport: tr,
			Timeout:   o.Timeout,
			// A redirect is an answer like any other, and is refused as one: the agent
			// trusts one address and one certificate.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Address is the vault's address in its canonical form.
func (v *Vault) Address() string { return v.address }

// Certificate is the PEM of the certificate the client trusts the vault by.
func (v *Vault) Certificate() []byte { return append([]byte(nil), v.cert...) }

// Close lets go of the connections that are kept open.
func (v *Vault) Close() { v.client.CloseIdleConnections() }

// do makes one call and returns the status, the headers and the body, which is at
// most the limit long. An error is the context's, or a [ConnectionError], or
// [ErrAnswerTooLong].
func (v *Vault) do(ctx context.Context, method, path string, body []byte) (int, http.Header, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.address+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "qcoffer-agent")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := v.client.Do(req)
	if err != nil {
		return 0, nil, nil, v.connectionError(ctx, err)
	}
	defer res.Body.Close() //nolint:errcheck // read only
	data, err := io.ReadAll(io.LimitReader(res.Body, v.max+1))
	if err != nil {
		return 0, nil, nil, v.connectionError(ctx, err)
	}
	if int64(len(data)) > v.max {
		return 0, nil, nil, ErrAnswerTooLong
	}
	return res.StatusCode, res.Header, data, nil
}

// connectionError is the error of a call that did not get an answer: the
// caller's own context when that is what ended it, and otherwise fixed words.
func (v *Vault) connectionError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return &ConnectionError{Why: server.ExplainConnectionError(err)}
}

// Submit sends the agent's signed request to the vault and returns how it stands. The
// vault answers 201 when it keeps the request and 200 when it already had it.
func (v *Vault) Submit(ctx context.Context, r crypto.PairingRequest, signature []byte) (Answer, error) {
	body, err := server.EncodePairingRequest(r, signature)
	if err != nil {
		return Answer{}, err
	}
	want, err := r.ID()
	if err != nil {
		return Answer{}, err
	}
	status, header, data, err := v.do(ctx, http.MethodPost, "/v1/pairings", body)
	if err != nil {
		return Answer{}, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return Answer{}, refusedWith(status, header)
	}
	return parseAnswer(data, want)
}

// Poll asks the vault how a request stands. It returns [ErrNotKnown] for a request the
// vault has no record of.
func (v *Vault) Poll(ctx context.Context, id [crypto.PairingIDSize]byte) (Answer, error) {
	status, header, data, err := v.do(ctx, http.MethodGet, "/v1/pairings/"+KeyID(id).String(), nil)
	if err != nil {
		return Answer{}, err
	}
	switch status {
	case http.StatusOK:
		return parseAnswer(data, id)
	case http.StatusNotFound:
		return Answer{}, ErrNotKnown
	}
	return Answer{}, refusedWith(status, header)
}

// refusedWith is the error of a status that is not success. The body is not read for
// it, and only the advice on when to try again is taken from the headers.
func refusedWith(status int, header http.Header) error {
	return &StatusError{Status: status, RetryAfter: parseRetryAfter(header.Get("Retry-After"))}
}

// The form of an answer, as the vault writes it. Every field is a pointer, so that a
// field that is missing is not taken for one that is zero.
type answerJSON struct {
	ID         *string       `json:"id"`
	Status     *string       `json:"status"`
	Expires    *int64        `json:"expires"`
	CodeDigits *int          `json:"code_digits"`
	Approval   *approvalJSON `json:"approval"`
}

type approvalJSON struct {
	ApprovedAt *int64  `json:"approved_at"`
	Label      *string `json:"label"`
	Signature  *string `json:"signature"`
	Owner      *string `json:"owner"`
}

// b64 is the one spelling of binary data in the vault's answers.
var b64 = base64.RawURLEncoding

// decodeB64 reads unpadded URL-safe base64 in its one canonical spelling: what
// decodes must encode to the same text, which keeps out line breaks the library would
// skip and trailing bits it would ignore. Text that is not is nil, which is what the
// empty text is too: nothing the vault sends here is empty.
func decodeB64(s string) []byte {
	b, err := b64.DecodeString(s)
	if err != nil || b64.EncodeToString(b) != s {
		return nil
	}
	return b
}

// maxExpires is the latest time an answer can name (the year 36812): a larger
// number is not a time, and would wrap when it is turned into one.
const maxExpires = 1 << 40

// parseAnswer reads the vault's answer as strictly as it can be read: the object of
// the documentation and nothing else (no field that is not known, none that is
// missing, nothing after it), with the id that the caller asked about, a state that is
// one of three, a number of digits the code can have, an approval if and only if the
// request is approved, and an approval that is whole. It does not check the approval
// against anything: that is the caller's, with the owner's key.
func parseAnswer(data []byte, want [crypto.PairingIDSize]byte) (Answer, error) {
	var in answerJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return Answer{}, ErrBadAnswer
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Answer{}, ErrBadAnswer
	}
	if in.ID == nil || in.Status == nil || in.Expires == nil || in.CodeDigits == nil {
		return Answer{}, ErrBadAnswer
	}
	id, ok := ParseKeyID(*in.ID)
	if !ok {
		return Answer{}, ErrBadAnswer
	}
	if id != KeyID(want) {
		return Answer{}, ErrWrongRequest
	}
	a := Answer{ID: want, CodeDigits: *in.CodeDigits}
	if a.CodeDigits < crypto.MinPairingCodeDigits || a.CodeDigits > crypto.MaxPairingCodeDigits {
		return Answer{}, ErrBadAnswer
	}
	if *in.Expires < 0 || *in.Expires > maxExpires {
		return Answer{}, ErrBadAnswer
	}
	if *in.Expires > 0 {
		a.Expires = time.Unix(*in.Expires, 0)
	}
	// The states are written in one spelling, and a second is not a state.
	switch *in.Status {
	case "waiting":
		a.Status = Waiting
	case "approved":
		a.Status = Approved
	case "denied":
		a.Status = Denied
	default:
		return Answer{}, ErrBadAnswer
	}
	if (a.Status == Approved) != (in.Approval != nil) {
		return Answer{}, ErrBadAnswer
	}
	if in.Approval != nil {
		ap, err := parseApproval(in.Approval)
		if err != nil {
			return Answer{}, err
		}
		a.Approval = ap
	}
	return a, nil
}

func parseApproval(in *approvalJSON) (*Approval, error) {
	if in.ApprovedAt == nil || in.Label == nil || in.Signature == nil || in.Owner == nil || *in.ApprovedAt < 1 || *in.ApprovedAt > maxExpires {
		return nil, ErrBadAnswer
	}
	label, sig := decodeB64(*in.Label), decodeB64(*in.Signature)
	if len(label) == 0 || len(sig) == 0 {
		return nil, ErrBadAnswer
	}
	owner, err := crypto.ParseVerifyingKeyText(*in.Owner)
	if err != nil {
		return nil, ErrBadAnswer
	}
	return &Approval{ApprovedAt: *in.ApprovedAt, Label: label, Signature: sig, Owner: owner}, nil
}
