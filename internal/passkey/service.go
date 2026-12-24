package passkey

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/comasz/q-coffer/internal/store"
)

// Config says which web address passkeys are made for and how long the owner has
// to answer the browser. The server builds it from the settings.
type Config struct {
	// RPID is the host name passkeys are made for, RPName the name the owner's
	// device shows for them, and Origins the web addresses the app is opened at.
	RPID, RPName string
	Origins      []string
	// Timeout is how long the browser is told to wait for the owner.
	Timeout time.Duration
}

// Errors the checks give. They are constants: none of them holds anything the
// browser sent, and none says more than the owner can act on. The reason that the
// log may keep is in [RefusedError].
var (
	// ErrNotAccepted means a login was not accepted: the answer was not the
	// passkey's, was not for this vault or this login, or did not show that the
	// owner was verified on the device.
	ErrNotAccepted = errors.New("the passkey was not accepted")
	// ErrUnknownPasskey is a login with a passkey that is not registered. It is
	// also a refusal ([ErrNotAccepted]).
	ErrUnknownPasskey = fmt.Errorf("%w: it is not one this vault knows", ErrNotAccepted)
	// ErrCloned is a login whose counter did not go up: another device may hold
	// a copy of the passkey. It is also a refusal ([ErrNotAccepted]).
	ErrCloned = fmt.Errorf("%w: its use counter did not go up, so another device may hold a copy of it", ErrNotAccepted)
	// ErrNotRegistered means a passkey could not be registered: what the browser
	// sent was not a passkey of the kind this vault accepts, or did not show that
	// the owner was verified on the device.
	ErrNotRegistered = errors.New("the passkey could not be registered")
)

// RefusedError is a refusal with the reason for the log. The reason is one of a
// fixed set of words, never anything the browser sent.
type RefusedError struct {
	// Kind is [ErrNotAccepted] or [ErrNotRegistered] (or one of the errors that
	// wrap the first).
	Kind error
	// Why is the reason in a few fixed words, for the debug log.
	Why string
}

func (e *RefusedError) Error() string { return e.Kind.Error() }
func (e *RefusedError) Unwrap() error { return e.Kind }

// Kind says which ceremony a [State] belongs to.
type Kind uint8

// The ceremonies.
const (
	KindRegistration Kind = 1
	KindLogin        Kind = 2
)

// State is what the vault keeps between the options it gave the browser and the
// answer: the challenge and what the options said. It is kept in memory by
// [Ceremonies] and used once. A State is opaque: only this package reads it.
type State struct {
	kind    Kind
	owner   store.ID // the owner who is registering; zero for a login
	session webauthn.SessionData
}

// Kind says whether this is a registration or a login.
func (s State) Kind() Kind { return s.kind }

// Owner is the owner key entry that is registering a passkey, and the zero id for
// a login.
func (s State) Owner() store.ID { return s.owner }

// Service makes the options for a registration or a login and checks the answers.
type Service struct {
	wa     *webauthn.WebAuthn
	rpName string
	params []protocol.CredentialParameter
}

// The algorithms the vault accepts for a passkey, in the order it prefers them.
// An authenticator makes a key of the first it can. The three ML-DSA sets are
// post-quantum and come first; no phone makes them yet, so the classical ones
// follow, as the standard recommends (EdDSA, ES256, and RS256 for the Windows
// devices that offer no more). A passkey is only used to log in, in real time, so
// a classical signature cannot be forged later (see SECURITY_MODEL.md).
func algorithms() []protocol.CredentialParameter {
	var out []protocol.CredentialParameter
	for _, a := range []webauthncose.COSEAlgorithmIdentifier{
		webauthncose.AlgMLDSA65, webauthncose.AlgMLDSA87, webauthncose.AlgMLDSA44,
		webauthncose.AlgEdDSA, webauthncose.AlgES256, webauthncose.AlgRS256,
	} {
		out = append(out, protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: a})
	}
	return out
}

// New returns a Service for the configuration, or says in plain words what is
// wrong with it.
func New(c Config) (*Service, error) {
	if c.Timeout < time.Second {
		return nil, errors.New("passkeys: the time to answer must be at least a second")
	}
	if c.RPID == "" || c.RPName == "" {
		return nil, errors.New("passkeys: the host name and the name passkeys are made for are both needed")
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          c.RPID,
		RPDisplayName: c.RPName,
		RPOrigins:     c.Origins,
		// The vault does not ask who made the authenticator: no attestation, so
		// there is nothing to fetch and no certificate to check.
		AttestationPreference: protocol.PreferNoAttestation,
		// A passkey the owner can log in with without typing a name (discoverable),
		// and always with the device's own check of the person: a fingerprint, a
		// face or a PIN.
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: c.Timeout, TimeoutUVD: c.Timeout},
			Registration: webauthn.TimeoutConfig{Timeout: c.Timeout, TimeoutUVD: c.Timeout},
		},
		// No metadata service: nothing here makes a request to anyone.
		MDS: nil,
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	return &Service{wa: wa, rpName: c.RPName, params: algorithms()}, nil
}

// user is the owner as the library sees them: an id that is the owner key entry's
// id (random, and the same for every passkey of one owner), the passkeys that are
// registered, and names that identify nobody.
type user struct {
	id     store.ID
	name   string
	passes []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return u.id[:] }
func (u user) WebAuthnName() string                       { return "owner" }
func (u user) WebAuthnDisplayName() string                { return u.name }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.passes }

func (s *Service) userFor(owner store.ID, passkeys []store.Passkey) user {
	u := user{id: owner, name: s.rpName + " owner " + hex.EncodeToString(owner[:3])}
	for _, p := range passkeys {
		u.passes = append(u.passes, credentialOf(p))
	}
	return u
}

// credentialOf is a stored passkey as the library holds one.
func credentialOf(p store.Passkey) webauthn.Credential {
	return webauthn.Credential{
		ID:        p.CredentialID,
		PublicKey: p.PublicKey,
		Flags: webauthn.CredentialFlags{
			UserPresent: true, UserVerified: true,
			BackupEligible: p.BackupEligible, BackupState: p.BackupState,
		},
		Authenticator: webauthn.Authenticator{SignCount: p.SignCount},
	}
}

// BeginRegistration makes the options for adding a passkey for the owner, as the
// JSON a browser's navigator.credentials.create takes (after
// PublicKeyCredential.parseCreationOptionsFromJSON), and the State to keep. The
// passkeys that exist are excluded, so a device that holds one cannot register
// again.
func (s *Service) BeginRegistration(owner store.ID, existing []store.Passkey) ([]byte, State, error) {
	if owner.IsZero() {
		return nil, State{}, errors.New("passkeys: a registration needs an owner")
	}
	u := s.userFor(owner, existing)
	exclude := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, c := range u.passes {
		exclude = append(exclude, c.Descriptor())
	}
	creation, session, err := s.wa.BeginRegistration(u,
		webauthn.WithCredentialParameters(s.params),
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		return nil, State{}, fmt.Errorf("passkeys: the options could not be made: %w", err)
	}
	options, err := json.Marshal(creation)
	if err != nil {
		return nil, State{}, fmt.Errorf("passkeys: the options could not be written: %w", err)
	}
	return options, State{kind: KindRegistration, owner: owner, session: *session}, nil
}

// Registered is a passkey a registration produced: what the vault stores of it.
type Registered struct {
	CredentialID, PublicKey     []byte
	SignCount                   uint32
	BackupEligible, BackupState bool
}

// FinishRegistration checks the browser's answer to the options of
// [Service.BeginRegistration] (the JSON of the PublicKeyCredential, as the browser
// writes it) and returns the passkey it made. It accepts only a passkey that:
// answers this challenge, from one of the web addresses of the settings and for
// the host name of the settings; shows the owner was present and verified on the
// device; is of an algorithm of the list; and carries no attestation ("none"),
// because the vault asks nobody what device it is. Everything else is a
// [RefusedError] of kind [ErrNotRegistered], and nothing the browser sent is
// repeated in it.
func (s *Service) FinishRegistration(st State, owner store.ID, response []byte) (Registered, error) {
	refuse := func(why string) (Registered, error) {
		return Registered{}, &RefusedError{Kind: ErrNotRegistered, Why: why}
	}
	if st.kind != KindRegistration || st.owner != owner || owner.IsZero() {
		return refuse("not this registration")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return refuse("answer not understood")
	}
	if parsed.Response.AttestationObject.Format != string(protocol.AttestationFormatNone) {
		return refuse("attestation format")
	}
	cred, err := s.wa.CreateCredential(s.userFor(owner, nil), st.session, parsed)
	if err != nil {
		return refuse(why(err))
	}
	if !cred.Flags.UserPresent || !cred.Flags.UserVerified {
		return refuse("owner not verified")
	}
	// The vault's file only keeps a credential id and a key of the sizes the
	// standard gives them, so one that is not is refused here, as a refusal, and
	// not found out when it is stored.
	if n := len(cred.ID); n < store.MinCredentialIDLen || n > store.MaxCredentialIDLen {
		return refuse("credential id size")
	}
	if n := len(cred.PublicKey); n < 8 || n > store.MaxPasskeyKeyLen {
		return refuse("public key size")
	}
	// The key must be one the library can use at the next login, of an algorithm
	// that was offered.
	key, err := webauthncose.ParsePublicKey(cred.PublicKey)
	if err != nil {
		return refuse("public key")
	}
	if !algorithmOffered(s.params, key) {
		return refuse("algorithm")
	}
	return Registered{
		CredentialID: append([]byte(nil), cred.ID...), PublicKey: append([]byte(nil), cred.PublicKey...),
		SignCount: cred.Authenticator.SignCount, BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
	}, nil
}

// algorithmOffered reports whether the key of a passkey is of an algorithm in the
// list the options named.
func algorithmOffered(params []protocol.CredentialParameter, key any) bool {
	alg, ok := coseAlgorithm(key)
	if !ok {
		return false
	}
	for _, p := range params {
		if p.Algorithm == alg {
			return true
		}
	}
	return false
}

// BeginLogin makes the options for a login, as the JSON a browser's
// navigator.credentials.get takes (after PublicKeyCredential.parseRequestOptionsFromJSON),
// and the State to keep. It names no passkey: the device offers the ones it
// holds for this host name, so the options tell nobody which passkeys exist.
func (s *Service) BeginLogin() ([]byte, State, error) {
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, State{}, fmt.Errorf("passkeys: the options could not be made: %w", err)
	}
	options, err := json.Marshal(assertion)
	if err != nil {
		return nil, State{}, fmt.Errorf("passkeys: the options could not be written: %w", err)
	}
	return options, State{kind: KindLogin, session: *session}, nil
}

// Lookup finds the stored passkey with a credential id, or returns an error that
// is [store.ErrNotFound] when there is none. Any other error is a failure of the
// vault, not a refusal of the login.
type Lookup func(credentialID []byte) (store.Passkey, error)

// Login is a login that was accepted.
type Login struct {
	// Passkey is the passkey that was used, as it was stored before this login.
	Passkey store.Passkey
	// SignCount and BackupState are what the device said now, to be stored.
	SignCount   uint32
	BackupState bool
}

// FinishLogin checks the browser's answer to the options of [Service.BeginLogin]
// (the JSON of the PublicKeyCredential) against the passkey it names. It accepts
// only an answer that: is for this challenge, once; comes from one of the web
// addresses of the settings and for the host name of the settings; is signed by
// the registered passkey; shows the owner was present and verified on the device;
// and is from the owner the passkey was registered for. A counter that did not go
// up is refused as [ErrCloned]. Every refusal is a [RefusedError], and an error
// of the lookup that is not "not found" is returned as it is, for the caller to
// treat as a failure of the vault.
func (s *Service) FinishLogin(st State, response []byte, lookup Lookup) (Login, error) {
	refuse := func(kind error, why string) (Login, error) { return Login{}, &RefusedError{Kind: kind, Why: why} }
	if st.kind != KindLogin {
		return refuse(ErrNotAccepted, "not this login")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return refuse(ErrNotAccepted, "answer not understood")
	}
	pk, err := lookup(parsed.RawID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refuse(ErrUnknownPasskey, "unknown passkey")
	case err != nil:
		return Login{}, err
	}
	u := s.userFor(pk.Owner, []store.Passkey{pk})
	_, cred, err := s.wa.ValidatePasskeyLogin(func(_, _ []byte) (webauthn.User, error) { return u, nil }, st.session, parsed)
	if err != nil {
		return refuse(ErrNotAccepted, why(err))
	}
	if cred.Authenticator.CloneWarning {
		return refuse(ErrCloned, "counter")
	}
	return Login{Passkey: pk, SignCount: cred.Authenticator.SignCount, BackupState: cred.Flags.BackupState}, nil
}

// why turns the library's error into one of its short fixed type names, which
// are safe for a log: the library's own text and details can hold what the
// browser sent.
func why(err error) string {
	var e *protocol.Error
	if errors.As(err, &e) && e.Type != "" {
		return e.Type
	}
	return "refused"
}
