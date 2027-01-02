package agentclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
)

// Errors of pairing. The first group is the outcome of an answer the owner gave, or
// did not give; the second is what the agent found wrong with the answer. None holds
// a word the vault sent.
var (
	// ErrDenied means the owner said no. The agent's keys are kept, and a new request
	// may be made.
	ErrDenied = errors.New("the owner denied this pairing request")
	// ErrExpired means the vault forgot the request before anybody answered it.
	ErrExpired = errors.New("the request ran out before the owner answered it: run the command again to ask anew")
	// ErrWaitedTooLong means nobody answered in the time this command waits. The request
	// is kept: the command can be run again to go on waiting for it.
	ErrWaitedTooLong = errors.New("nobody answered in the time this command waits (the setting agent.max_wait): run the command again to go on waiting for the same request")

	// ErrOwnerKey means the vault's approval is checked by another owner key than the
	// one the fingerprint names. Whatever the vault answers after this is not to be
	// believed: the vault is not the one the owner set up, or the fingerprint is not the
	// one of this owner. The request is kept, so that the command can be run again with
	// the right fingerprint.
	ErrOwnerKey = errors.New("the owner's key in the vault's answer is not the one the fingerprint names: this is not the vault of that owner, or the fingerprint is not theirs, and the agent was not paired")
	// ErrBadApproval means the owner's signature does not check: the record is not the
	// one for this agent's keys and request, or it was not signed by the key it names.
	ErrBadApproval = errors.New("the owner's approval in the vault's answer does not check out for this agent's keys, so the agent was not paired")

	// ErrBadLabel means the label is not one a pairing request can carry.
	ErrBadLabel = errors.New("the label is not one a pairing request can carry: it may be 1 to 64 characters of text that shows, and no control characters")
	// ErrBadFingerprint means the owner's fingerprint is not written as the recovery kit
	// writes it.
	ErrBadFingerprint = errors.New("the owner's fingerprint is not 16 hex digits as the recovery kit prints them (groups of four, spaces allowed)")
)

// approvalSkew is how far the time of an approval may be from the agent's clock. The
// owner's device and the agent's computer each have a clock of their own.
const approvalSkew = 5 * time.Minute

// maxRetryWait is the longest this client waits because the vault said so: the
// vault's own windows are a minute long, and a vault that asks for more is no more
// right for it.
const maxRetryWait = time.Minute

// maxFailures is how many calls in a row may fail before the agent gives up waiting:
// a vault that is started again is not the end of a pairing, and one that is not there
// for a few tries is not coming.
const maxFailures = 3

// ParseOwnerFingerprint reads the owner's key fingerprint as it is printed on the
// recovery kit, 16 hex digits in groups of four, or in full, 128 hex digits, with or
// without spaces and in either case. It returns the lower-case digits.
func ParseOwnerFingerprint(s string) (string, error) {
	s = strings.ToLower(strings.ReplaceAll(s, " ", ""))
	if len(s) != 16 && len(s) != 128 {
		return "", ErrBadFingerprint
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", ErrBadFingerprint
		}
	}
	return s, nil
}

// Offer is what the agent shows to the person who sits by the owner's device, and
// which the owner compares with what their device shows of the request. None of it is
// secret, and none of it came from the vault but the number of digits of the code.
type Offer struct {
	// ID is the id of the request, and of the agent's key entry once it is approved.
	ID KeyID
	// Code is the pairing code of the request.
	Code string
	// Fingerprint is the short fingerprint of the agent's signing key. The code can be
	// found by trying many requests; this cannot, and is what to compare when it matters.
	Fingerprint string
	// Label is what the agent calls itself. It is the agent's word, not a proof.
	Label string
	// Resumed is true when the request was made by an earlier run that was stopped.
	Resumed bool
}

// Config is what [Pair] needs.
type Config struct {
	// Vault is the client of the vault the agent is paired with.
	Vault *Vault
	// Keys are the agent's keys.
	Keys *keys.Agent
	// Store is the agent's folder for the request and for what it is paired with.
	Store *Store
	// Label is what the agent calls itself.
	Label string
	// OwnerFingerprint is the owner's key fingerprint as the owner gave it to the
	// person who set up the agent, by some way that is not this vault (the recovery
	// kit). See [ParseOwnerFingerprint].
	OwnerFingerprint string

	// PollInterval is how long to wait before the first question, and the least between
	// two. It grows by half each time up to PollMaxInterval.
	PollInterval, PollMaxInterval time.Duration
	// MaxWait is the longest the command waits for an answer.
	MaxWait time.Duration

	// Show is called once when the request is waiting for the owner, with what to show.
	Show func(Offer)

	// Now and Wait default to the clock and a timer; a test sets them.
	Now  func() time.Time
	Wait func(ctx context.Context, d time.Duration) error
}

func (c *Config) check() error {
	if c.Vault == nil || c.Keys == nil || c.Store == nil || c.Show == nil {
		return errors.New("pairing needs a vault, keys, a folder and a way to show the offer")
	}
	if c.PollInterval <= 0 || c.PollMaxInterval < c.PollInterval || c.MaxWait <= 0 {
		return errors.New("pairing needs poll intervals and a longest wait")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Wait == nil {
		c.Wait = sleep
	}
	return nil
}

// sleep waits d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Pair asks the vault for the owner's approval of the agent, waits for it, checks it
// and keeps what the agent was paired with. It returns what it kept.
//
// The order is that of a request the agent cannot be talked out of: the agent's own
// request is signed with its own key and written down before it is sent, so that a run
// that is stopped goes on with the same request; the owner is shown the code and the
// fingerprint; and an approval counts for nothing until the key that signed it is the
// one whose fingerprint the agent was told (by something that is not the vault) and the
// record, for this request's id and this agent's keys, is that key's signature. Only
// then is the owner's key written down, with the vault's address and certificate.
//
// Not being paired ([ErrDenied], [ErrExpired], [ErrWaitedTooLong], [ErrOwnerKey],
// [ErrBadApproval], a refusal of the vault or no answer) never changes the agent's keys.
// A request that the owner denied, or the vault forgot, is forgotten; one that was not
// answered is kept to be waited for again.
func Pair(ctx context.Context, c Config) (Paired, error) {
	if err := c.check(); err != nil {
		return Paired{}, err
	}
	// What is wrong with what the person typed is said before anything is touched.
	if !crypto.ValidPairingLabel(c.Label) {
		return Paired{}, ErrBadLabel
	}
	want, err := ParseOwnerFingerprint(c.OwnerFingerprint)
	if err != nil {
		return Paired{}, err
	}
	p := &pairing{Config: c, want: want, start: c.Now()}
	return p.run(ctx)
}

// pairing is one run of [Pair].
type pairing struct {
	Config
	want  string
	start time.Time
	req   crypto.PairingRequest
	id    [crypto.PairingIDSize]byte
}

func (p *pairing) run(ctx context.Context) (Paired, error) {
	if _, ok, err := p.Store.Paired(); err != nil || ok {
		if err != nil {
			return Paired{}, err
		}
		// A run that was stopped between keeping what it was paired with and forgetting
		// its request left the request behind.
		if err := p.Store.ClearPending(); err != nil {
			return Paired{}, err
		}
		return Paired{}, ErrAlreadyPaired
	}

	ans, resumed, err := p.resume(ctx)
	if err != nil {
		return Paired{}, err
	}
	if ans == nil {
		a, err := p.ask(ctx)
		if err != nil {
			return Paired{}, err
		}
		ans = &a
	}
	return p.await(ctx, *ans, resumed)
}

// build is the request of the given time and nonce.
func (p *pairing) build(r Request) error {
	p.req = crypto.PairingRequest{
		Time: r.Time, Nonce: r.Nonce, Signing: p.Keys.VerifyingKey(), Recipient: p.Keys.Recipient(), Label: r.Label,
	}
	id, err := p.req.ID()
	p.id = id
	return err
}

// resume goes on with the request an earlier run wrote down, if there is one and the
// vault still knows it. It returns nil when a new request is to be made.
func (p *pairing) resume(ctx context.Context) (*Answer, bool, error) {
	r, ok, err := p.Store.Pending()
	if err != nil || !ok {
		return nil, false, err
	}
	if r.Label != p.Label {
		// The person asked for another name: the old request is given up, and stays in
		// the vault until it runs out, under the name it had.
		return nil, false, p.Store.ClearPending()
	}
	if err := p.build(r); err != nil {
		return nil, false, err
	}
	a, err := p.Vault.Poll(ctx, p.id)
	switch {
	case errors.Is(err, ErrNotKnown):
		return nil, false, p.Store.ClearPending()
	case err != nil:
		return nil, false, err
	}
	return &a, true, nil
}

// ask makes a new request, writes it down, signs it and sends it.
func (p *pairing) ask(ctx context.Context) (Answer, error) {
	nonce, err := crypto.NewPairingNonce()
	if err != nil {
		return Answer{}, err
	}
	r := Request{Time: p.Now().Unix(), Nonce: nonce, Label: p.Label}
	if err := p.build(r); err != nil {
		return Answer{}, err
	}
	sig, err := crypto.SignPairingRequest(p.Keys.Signing, p.req)
	if err != nil {
		return Answer{}, err
	}
	// Written before it is sent: a run that stops after the vault has the request and
	// before the agent knows it does not lose it. A request the vault never got is a
	// request it does not know, which a later run finds out and asks anew.
	if err := p.Store.SavePending(r); err != nil {
		return Answer{}, err
	}
	return p.Vault.Submit(ctx, p.req, sig)
}

// await polls until the request is answered, and acts on the answer.
func (p *pairing) await(ctx context.Context, ans Answer, resumed bool) (Paired, error) {
	deadline := p.start.Add(p.MaxWait)
	interval := p.PollInterval
	shown, failures := false, 0
	for {
		switch ans.Status {
		case Denied:
			return Paired{}, p.forget(ErrDenied)
		case Approved:
			return p.accept(ans)
		case Waiting:
			if !shown {
				shown = true
				if err := p.show(ans, resumed); err != nil {
					return Paired{}, err
				}
			}
		}

		left := deadline.Sub(p.Now())
		if left <= 0 {
			return Paired{}, ErrWaitedTooLong
		}
		pause := min(interval, left)
		interval = min(interval+interval/2, p.PollMaxInterval)
		if err := p.Wait(ctx, pause); err != nil {
			return Paired{}, err
		}

		a, err := p.Vault.Poll(ctx, p.id)
		var refused *StatusError
		switch {
		case err == nil:
			ans, failures = a, 0
		case errors.Is(err, ErrNotKnown):
			return Paired{}, p.forget(ErrExpired)
		case errors.As(err, &refused) && refused.Status == http.StatusTooManyRequests:
			// Told to slow down: not a failure, only a longer wait, and never past the end
			// of the time this command waits.
			if d := min(refused.RetryAfter, maxRetryWait, deadline.Sub(p.Now())); d > 0 {
				if err := p.Wait(ctx, d); err != nil {
					return Paired{}, err
				}
			}
		case isTransient(err):
			if failures++; failures >= maxFailures {
				return Paired{}, err
			}
		default:
			return Paired{}, err
		}
	}
}

// isTransient says whether a call that failed may be tried again: there was no
// answer, or the vault failed to give one. A vault that answers in a way that is not
// its own form, or about another request, is not.
func isTransient(err error) bool {
	var conn *ConnectionError
	var refused *StatusError
	return errors.As(err, &conn) || (errors.As(err, &refused) && refused.Status >= 500)
}

// forget drops the request, which is over, and returns why. If it cannot be dropped
// the error says that too.
func (p *pairing) forget(why error) error {
	if err := p.Store.ClearPending(); err != nil {
		return fmt.Errorf("%w (and the request could not be forgotten: %w)", why, err)
	}
	return why
}

func (p *pairing) show(ans Answer, resumed bool) error {
	code, err := crypto.PairingCode(p.req, ans.CodeDigits)
	if err != nil {
		return err
	}
	p.Show(Offer{
		ID:          KeyID(p.id),
		Code:        code,
		Fingerprint: keys.ShortFingerprint(p.Keys.VerifyingKey().Fingerprint()),
		Label:       p.Label,
		Resumed:     resumed,
	})
	return nil
}

// accept checks the owner's approval and keeps what the agent was paired with. The
// key that is said to have signed it is compared first with the fingerprint the agent
// was told, because the vault can name any key at all; only then is the signature
// checked with it, for this agent's id, keys and the label as it was sealed.
func (p *pairing) accept(ans Answer) (Paired, error) {
	ap := ans.Approval
	if !strings.HasPrefix(ap.Owner.Fingerprint(), p.want) {
		return Paired{}, ErrOwnerKey
	}
	// The owner's device sets the time. It can be a little before the request, if its
	// clock is behind, and a little after now, if it is ahead; a time far from both is
	// not one this approval can have had.
	if ap.ApprovedAt < p.req.Time-int64(approvalSkew/time.Second) || ap.ApprovedAt > p.Now().Unix()+int64(approvalSkew/time.Second) {
		return Paired{}, ErrBadApproval
	}
	rec := crypto.AgentRecord{
		KeyID: p.id, ApprovedAt: ap.ApprovedAt, Signing: p.req.Signing, Recipient: p.req.Recipient, Label: ap.Label,
	}
	if err := crypto.VerifyAgentRecord(ap.Owner, rec, ap.Signature); err != nil {
		return Paired{}, ErrBadApproval
	}
	paired := Paired{
		KeyID: KeyID(p.id), ApprovedAt: ap.ApprovedAt, Owner: ap.Owner,
		Address: p.Vault.Address(), Certificate: p.Vault.Certificate(),
	}
	if err := p.Store.SavePaired(paired); err != nil {
		return Paired{}, err
	}
	if err := p.Store.ClearPending(); err != nil {
		return paired, fmt.Errorf("the agent is paired, but its request could not be forgotten: %w", err)
	}
	return paired, nil
}
