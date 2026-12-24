package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/passkey"
	"github.com/comasz/q-coffer/internal/store"
)

// SessionCookie is the cookie a login is kept in. The prefix makes the browser
// accept it only over HTTPS, for this host and the whole site, and from no other
// host: a page on a neighbouring name cannot set or replace it.
const SessionCookie = "__Host-qcoffer-session"

// The answers of the passkey addresses. As elsewhere, none repeats what the
// client sent, and a login that fails for any reason says the same words.
const (
	msgNeedsLogin        = "log in with a passkey first"
	msgLoginRefused      = "the passkey was not accepted"
	msgNoPasskeys        = "no passkey has been added to this vault yet: the owner adds the first one with a signed request" //nolint:gosec // an answer in plain words, not a credential
	msgStepGone          = "this step has run out or was already used: begin it again"
	msgNeedsCeremony     = "this address needs ?ceremony= with the id the vault gave when the step began"
	msgForeignOrigin     = "this request does not come from a web address that this vault's app is opened at"
	msgNotRegistered     = "the passkey could not be registered: it must come from a device that checked who is there, for this vault's address, and without attestation"
	msgTooManyPasskeys   = "this vault already holds as many passkeys as it is set to keep: remove one first" //nolint:gosec // an answer in plain words, not a credential
	msgAlreadyRegistered = "this device already has a passkey in this vault"
	msgNoSuchPasskey     = "there is no such passkey"
	msgNoAuditLog        = "the audit log cannot be written, so nothing was done"
	msgPasskeysOff       = "passkey login is not set up on this vault" //nolint:gosec // an answer in plain words, not a credential
)

// failureWindow limits how many failed logins are written to the audit log in a
// window of time. A login that fails costs a signature and a write to the log,
// and anybody who can reach the vault can make one fail, so past the limit the
// failures go unrecorded in the log (and are still refused). It is the log that
// is protected, not the login: nothing here locks the owner out.
type failureWindow struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	start  time.Time
	n      int
}

// allow reports whether one more failure may be written at now, and counts it.
func (f *failureWindow) allow(now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n == 0 || !now.Before(f.start.Add(f.window)) || now.Before(f.start) {
		f.start, f.n = now, 0
	}
	if f.n >= f.max {
		return false
	}
	f.n++
	return true
}

func (s *Server) passkeyRoutes() {
	owner := []store.KeyKind{store.KeyOwner}
	s.handle("/v1/passkeys", methods{http.MethodGet: s.session(s.listPasskeys)})
	s.handle("/v1/passkeys/begin", methods{http.MethodPost: s.signed(owner, s.beginPasskey)})
	s.handle("/v1/passkeys/finish", methods{http.MethodPost: s.signed(owner, s.finishPasskey)})
	s.handle("/v1/passkeys/{id}", methods{http.MethodDelete: s.signed(owner, s.removePasskey)})
	s.handle("/v1/login/begin", methods{http.MethodPost: s.beginLogin})
	s.handle("/v1/login/finish", methods{http.MethodPost: s.finishLogin})
	s.handle("/v1/session", methods{http.MethodGet: s.session(s.sessionInfo)})
	s.handle("/v1/logout", methods{http.MethodPost: s.session(s.logout)})
}

// SessionHandler answers a request that came with a login. The token is the
// cookie's value, for the one handler that ends the login; no other should touch it.
type SessionHandler func(w http.ResponseWriter, r *http.Request, sess passkey.Session, token string)

// session wraps h so that it only runs for a request that came with the cookie of
// a login that is still in force. A login opens only the addresses that are
// wrapped with it: it never opens a signed address, and a signature never opens
// this one. A request that changes something (any method but GET and HEAD) must
// also say, in its Origin header, that it comes from a web address the app is
// opened at, which a page on any other site cannot do for the owner's browser.
//
// Not what a login is for, and so not done here: it does not add to what the
// vault holds, grant anything or reveal a value. Everything like that needs the
// owner's signature on the record, which no cookie can give.
func (s *Server) session(h SessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.fromOurOrigin(r) {
			writeError(w, http.StatusForbidden, msgForeignOrigin)
			return
		}
		var token string
		var seen int
		for _, c := range r.Cookies() {
			if c.Name == SessionCookie {
				token, seen = c.Value, seen+1
			}
		}
		// Two cookies of the name are not a login: nothing says which one the
		// browser meant, and a second can only have been put there on purpose.
		if seen != 1 {
			s.log.Debug("a request had no single login cookie")
			writeError(w, http.StatusUnauthorized, msgNeedsLogin)
			return
		}
		sess, ok := s.sessions.Lookup(token, s.now())
		if !ok {
			s.log.Debug("a request had a login cookie that is not in force")
			writeError(w, http.StatusUnauthorized, msgNeedsLogin)
			return
		}
		h(w, r, sess, token)
	}
}

// fromOurOrigin reports whether the request says it comes from one of the web
// addresses of the settings: exactly one Origin header, equal to one of them.
func (s *Server) fromOurOrigin(r *http.Request) bool {
	v := r.Header.Values("Origin")
	return len(v) == 1 && s.origins[v[0]]
}

// ready answers 503 itself when the passkey addresses cannot work: there is no
// vault to keep the passkeys in or no audit log to write to. A passkey address
// never runs without both.
func (s *Server) ready(w http.ResponseWriter) bool {
	if s.store == nil || s.audit == nil {
		writeError(w, http.StatusServiceUnavailable, msgPasskeysOff)
		return false
	}
	return true
}

// ceremonyParam reads the id of a begun step from the address.
func ceremonyParam(r *http.Request) (store.ID, bool) {
	v := r.URL.Query()["ceremony"]
	if len(v) != 1 {
		return store.ID{}, false
	}
	id, err := store.ParseID(v[0])
	if err != nil || id.IsZero() {
		return store.ID{}, false
	}
	return id, true
}

// stepBody is the answer that begins a registration or a login: the id of the step,
// which the browser gives back with its answer, when the step runs out, and the
// options for the browser (the JSON of the argument to
// navigator.credentials.create or get).
type stepBody struct {
	Ceremony string          `json:"ceremony"`
	Expires  int64           `json:"expires"`
	Options  json.RawMessage `json:"options"`
}

func (s *Server) writeStep(w http.ResponseWriter, id store.ID, options []byte, now time.Time) {
	writeJSON(w, http.StatusOK, stepBody{
		Ceremony: id.String(), Expires: now.Add(s.set.Passkeys.CeremonyTimeout.D()).Unix(), Options: options,
	})
}

// record writes an event to the audit log, and says why not when it cannot.
func (s *Server) record(ctx context.Context, ev audit.Event) error {
	_, err := s.audit.Append(ctx, ev)
	return err
}

func (s *Server) ownerEvent(owner store.ID, action audit.Action, result audit.Result, passkeyID store.ID) audit.Event {
	return audit.Event{ActorKind: crypto.ActorOwner, Actor: owner, Action: action, Result: result, Item: passkeyID}
}

// beginPasskey starts adding a passkey. Only a request signed with the owner's
// key gets here: a login does not add to the ways of logging in.
func (s *Server) beginPasskey(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.ready(w) {
		return
	}
	ctx := r.Context()
	have, err := s.store.Passkeys(ctx)
	if err != nil {
		s.fail(w, "the passkeys could not be read", err)
		return
	}
	if len(have) >= s.set.Passkeys.MaxPasskeys {
		writeError(w, http.StatusConflict, msgTooManyPasskeys)
		return
	}
	options, st, err := s.pk.BeginRegistration(c.Key, have)
	if err != nil {
		s.fail(w, "the options for a passkey could not be made", err)
		return
	}
	now := s.now()
	id, err := s.ceremonies.Put(st, now)
	if err != nil {
		s.fail(w, "a step could not be kept", err)
		return
	}
	s.writeStep(w, id, options, now)
}

// registeredBody is the answer to a passkey that was added.
type registeredBody struct {
	ID string `json:"id"`
}

// finishPasskey adds the passkey the browser made, if it checks out. The line in
// the audit log is written before the passkey is stored, so a passkey is never
// stored without a line.
func (s *Server) finishPasskey(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.ready(w) {
		return
	}
	id, ok := ceremonyParam(r)
	if !ok {
		writeError(w, http.StatusBadRequest, msgNeedsCeremony)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	now := s.now()
	st, ok := s.ceremonies.Take(id, passkey.KindRegistration, c.Key, now)
	if !ok {
		writeError(w, http.StatusGone, msgStepGone)
		return
	}
	ctx := r.Context()
	got, err := s.pk.FinishRegistration(st, c.Key, body)
	var refused *passkey.RefusedError
	if errors.As(err, &refused) {
		s.log.Debug("a passkey was not registered", "why", refused.Why)
		ev := s.ownerEvent(c.Key, audit.PasskeyAdded, audit.Denied, store.ID{})
		ev.Request = c.Request
		_ = s.record(ctx, ev) // the refusal stands whether or not this line could be written
		writeError(w, http.StatusBadRequest, msgNotRegistered)
		return
	}
	if err != nil {
		s.fail(w, "a passkey could not be checked", err)
		return
	}
	if _, err := s.store.PasskeyByCredential(ctx, got.CredentialID); err == nil {
		writeError(w, http.StatusConflict, msgAlreadyRegistered)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.fail(w, "the passkeys could not be read", err)
		return
	}
	pkID, err := store.NewID()
	if err != nil {
		s.fail(w, "an id could not be made", err)
		return
	}
	ev := s.ownerEvent(c.Key, audit.PasskeyAdded, audit.OK, pkID)
	ev.Request = c.Request
	if err := s.record(ctx, ev); err != nil {
		s.log.Error("the audit log could not be written", "error", err)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	err = s.store.AddPasskey(ctx, store.Passkey{
		ID: pkID, Owner: c.Key, CredentialID: got.CredentialID, PublicKey: got.PublicKey, SignCount: got.SignCount,
		BackupEligible: got.BackupEligible, BackupState: got.BackupState, AddedAt: now,
	}, s.set.Passkeys.MaxPasskeys)
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, registeredBody{ID: pkID.String()})
		return
	case errors.Is(err, store.ErrExists):
		writeError(w, http.StatusConflict, msgAlreadyRegistered)
	case errors.Is(err, store.ErrTooManyPasskeys):
		writeError(w, http.StatusConflict, msgTooManyPasskeys)
	default:
		s.log.Error("a passkey could not be stored", "error", err)
		writeError(w, http.StatusInternalServerError, msgInternalError)
	}
	// The line said it was added and it was not: say so too.
	failed := s.ownerEvent(c.Key, audit.PasskeyAdded, audit.Failed, pkID)
	failed.Request = c.Request
	_ = s.record(ctx, failed)
}

// removedBody is the answer to a passkey that was removed.
type removedBody struct {
	ID          string `json:"id"`
	LoginsEnded int    `json:"logins_ended"`
	Left        int    `json:"passkeys_left"`
}

// removePasskey takes a passkey away, and ends every login that was made with it.
func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.ready(w) {
		return
	}
	id, err := store.ParseID(r.PathValue("id"))
	if err != nil || id.IsZero() {
		writeError(w, http.StatusNotFound, msgNoSuchPasskey)
		return
	}
	ctx := r.Context()
	if _, err := s.store.Passkey(ctx, id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, msgNoSuchPasskey)
		return
	} else if err != nil {
		s.fail(w, "a passkey could not be read", err)
		return
	}
	ev := s.ownerEvent(c.Key, audit.PasskeyRemoved, audit.OK, id)
	ev.Request = c.Request
	if err := s.record(ctx, ev); err != nil {
		s.log.Error("the audit log could not be written", "error", err)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	// The logins end first: if the removal then fails, the owner logs in again.
	ended := s.sessions.EndPasskey(id)
	if err := s.store.RemovePasskey(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("a passkey could not be removed", "error", err)
		writeError(w, http.StatusInternalServerError, msgInternalError)
		failed := s.ownerEvent(c.Key, audit.PasskeyRemoved, audit.Failed, id)
		failed.Request = c.Request
		_ = s.record(ctx, failed)
		return
	}
	left, _ := s.store.Passkeys(ctx)
	writeJSON(w, http.StatusOK, removedBody{ID: id.String(), LoginsEnded: ended, Left: len(left)})
}

// passkeyBody is what the owner sees of a passkey: no key, no credential id.
type passkeyBody struct {
	ID             string `json:"id"`
	Added          int64  `json:"added"`
	LastUsed       int64  `json:"last_used"` // 0 before the first login
	BackupEligible bool   `json:"backup_eligible"`
	BackupState    bool   `json:"backup_state"`
}

// listPasskeys lists the passkeys, for a login.
func (s *Server) listPasskeys(w http.ResponseWriter, r *http.Request, _ passkey.Session, _ string) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, msgPasskeysOff)
		return
	}
	have, err := s.store.Passkeys(r.Context())
	if err != nil {
		s.fail(w, "the passkeys could not be read", err)
		return
	}
	out := make([]passkeyBody, 0, len(have))
	for _, p := range have {
		b := passkeyBody{ID: p.ID.String(), Added: p.AddedAt.Unix(), BackupEligible: p.BackupEligible, BackupState: p.BackupState}
		if !p.LastUsedAt.IsZero() {
			b.LastUsed = p.LastUsedAt.Unix()
		}
		out = append(out, b)
	}
	writeJSON(w, http.StatusOK, struct {
		Passkeys []passkeyBody `json:"passkeys"`
	}{out})
}

// beginLogin starts a login. Anyone who can reach the vault may begin one, and
// nothing is learned from it but the options (which name no passkey) and whether
// the owner has added a passkey at all.
func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request) {
	if !s.ready(w) {
		return
	}
	if !s.fromOurOrigin(r) {
		writeError(w, http.StatusForbidden, msgForeignOrigin)
		return
	}
	have, err := s.store.Passkeys(r.Context())
	if err != nil {
		s.fail(w, "the passkeys could not be read", err)
		return
	}
	if len(have) == 0 {
		writeError(w, http.StatusConflict, msgNoPasskeys)
		return
	}
	options, st, err := s.pk.BeginLogin()
	if err != nil {
		s.fail(w, "the options for a login could not be made", err)
		return
	}
	now := s.now()
	id, err := s.ceremonies.Put(st, now)
	if err != nil {
		s.fail(w, "a step could not be kept", err)
		return
	}
	s.writeStep(w, id, options, now)
}

// loggedInBody is the answer to a login. The token is not in it: it is in the
// cookie, which a page cannot read.
type loggedInBody struct {
	Expires int64  `json:"expires"`
	Passkey string `json:"passkey"`
}

// finishLogin checks the browser's answer. The order is the point: the origin and
// the step first (nothing is written), then the answer, then the counter of the
// passkey, then the line in the audit log and only then the login. A login is never
// granted without its line, and a failed one never has a cookie.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request) {
	if !s.ready(w) {
		return
	}
	if !s.fromOurOrigin(r) {
		writeError(w, http.StatusForbidden, msgForeignOrigin)
		return
	}
	id, ok := ceremonyParam(r)
	if !ok {
		writeError(w, http.StatusBadRequest, msgNeedsCeremony)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	now := s.now()
	// The step is used up now, whatever the answer is.
	st, ok := s.ceremonies.Take(id, passkey.KindLogin, store.ID{}, now)
	if !ok {
		writeError(w, http.StatusGone, msgStepGone)
		return
	}
	ctx := r.Context()
	var found *store.Passkey
	login, err := s.pk.FinishLogin(st, body, func(credentialID []byte) (store.Passkey, error) {
		p, err := s.store.PasskeyByCredential(ctx, credentialID)
		if err == nil {
			found = &p
		}
		return p, err
	})
	var refused *passkey.RefusedError
	switch {
	case errors.As(err, &refused):
		s.log.Debug("a login was not accepted", "why", refused.Why)
		s.refuseLogin(ctx, w, found, now)
		return
	case err != nil:
		s.fail(w, "a login could not be checked", err)
		return
	}
	s.grantLogin(ctx, w, login, now)
}

// grantLogin is what happens to an answer that checks out: the device's counter
// is written down, then the line for the audit log, and only then the login.
func (s *Server) grantLogin(ctx context.Context, w http.ResponseWriter, login passkey.Login, now time.Time) {
	pk := login.Passkey
	// The device's counter is written down before anything else is done with the
	// answer: one that did not go up is a copy of the key, or the same answer
	// twice, and is refused as such. The check was made when the answer was
	// read, and is made again here inside the write, so that two answers that
	// arrive together cannot both be taken. (The one with the lower counter of
	// two real logins that overlap is refused too, and the owner logs in again.)
	switch err := s.store.RecordPasskeyUse(ctx, pk.ID, login.SignCount, login.BackupState, now); {
	case err == nil:
	case errors.Is(err, store.ErrConflict):
		s.log.Debug("a login was not accepted", "why", "counter")
		s.refuseLogin(ctx, w, &pk, now)
		return
	default:
		s.fail(w, "a login could not be written down", err)
		return
	}
	if err := s.record(ctx, s.ownerEvent(pk.Owner, audit.OwnerLoggedIn, audit.OK, pk.ID)); err != nil {
		s.log.Error("the audit log could not be written", "error", err)
		writeError(w, http.StatusServiceUnavailable, msgNoAuditLog)
		return
	}
	token, sess, err := s.sessions.Start(pk.Owner, pk.ID, now)
	if err != nil {
		s.fail(w, "a login could not be started", err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/",
		MaxAge: int(s.sessions.Lifetime() / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, loggedInBody{Expires: sess.Expires.Unix(), Passkey: pk.ID.String()})
}

// refuseLogin answers a login that was not accepted, always in the same words.
// When it was a known passkey that failed, the failure is written to the audit
// log, unless that has been done as often as the settings allow in this window.
func (s *Server) refuseLogin(ctx context.Context, w http.ResponseWriter, pk *store.Passkey, now time.Time) {
	if pk != nil {
		if s.failures.allow(now) {
			if err := s.record(ctx, s.ownerEvent(pk.Owner, audit.OwnerLoggedIn, audit.Denied, pk.ID)); err != nil {
				s.log.Error("a failed login could not be written to the audit log", "error", err)
			}
		} else {
			s.log.Debug("a failed login was not written to the audit log: the limit of this window was reached")
		}
	}
	writeError(w, http.StatusUnauthorized, msgLoginRefused)
}

// sessionBody is what a login says about itself.
type sessionBody struct {
	Passkey string `json:"passkey"`
	Started int64  `json:"started"`
	Expires int64  `json:"expires"`
}

func (s *Server) sessionInfo(w http.ResponseWriter, _ *http.Request, sess passkey.Session, _ string) {
	writeJSON(w, http.StatusOK, sessionBody{Passkey: sess.Passkey.String(), Started: sess.Started.Unix(), Expires: sess.Expires.Unix()})
}

// logout ends the login and tells the browser to drop the cookie.
func (s *Server) logout(w http.ResponseWriter, _ *http.Request, _ passkey.Session, token string) {
	s.sessions.End(token)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, struct {
		LoggedOut bool `json:"logged_out"`
	}{true})
}
