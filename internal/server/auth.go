package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// AuthHeader is the header that carries the signature of a request. There is no
// other way to prove who is asking: no bearer token, no cookie and no password
// opens a protected address for an agent or a device.
const AuthHeader = "Q-Coffer-Auth"

// authVersion is the version of the header's form. It is the first thing in the
// header, and any other value is refused before anything else is read.
const authVersion = "1"

// The answers for a request that is not accepted. They say what the client can
// do about it and nothing the client sent. A request that fails because of the
// key or the signature always gets the same words, so the answer does not tell a
// client which keys the vault knows.
const (
	msgNeedsSignature = "this address needs a signed request: sign it with the key of the agent or device that sends it"
	msgBadSignature   = "the signature of this request was not accepted"
	msgStaleClock     = "this request is dated too far from the vault's clock: check the clock on this computer, or sign the request again"
	msgReplayed       = "this request was already used: sign a new one"
	msgNotAllowed     = "this key is not allowed to use this address"
	msgBusy           = "the vault is remembering as many signed requests as it can, and cannot take another yet: wait a few minutes"
)

// Caller is who a signed request came from, once the request has been checked.
type Caller struct {
	// Key is the id of the key entry that signed the request, and Kind what that
	// key is: the owner's, an agent's or a device's.
	Key  store.ID
	Kind store.KeyKind
	// Signing is the verifying key the request was checked with: the key of the
	// entry Key, as the vault holds it.
	Signing crypto.VerifyingKey
	// Request is the hash that names the signed request ([crypto.RequestHash]):
	// what goes into the audit log beside the action it caused.
	Request [crypto.AuditHashSize]byte
}

// SignedHandler answers a request that has been checked. The body has been read
// (and its hash was signed): r.Body holds it again, for [readBody].
type SignedHandler func(w http.ResponseWriter, r *http.Request, c Caller)

// authFields are the parts of the header.
type authFields struct {
	key       store.ID
	time      int64
	nonce     [crypto.RequestNonceSize]byte
	signature []byte
}

var b64 = base64.RawURLEncoding

// formatAuth writes the header's value: the version, the id of the key, the time,
// the nonce and the signature, separated by dots. Nothing in it needs quoting:
// the id is hex, the time is digits, and the other two are URL-safe base64.
func formatAuth(f authFields) string {
	return authVersion + "." + f.key.String() + "." + strconv.FormatInt(f.time, 10) + "." +
		b64.EncodeToString(f.nonce[:]) + "." + b64.EncodeToString(f.signature)
}

// parseAuth reads the header's value, in exactly the form formatAuth writes it
// and no other: one spelling, so that what is checked is what was signed.
func parseAuth(v string) (authFields, bool) {
	var f authFields
	parts := splitDots(v)
	if len(parts) != 5 || parts[0] != authVersion {
		return f, false
	}
	id, err := store.ParseID(parts[1])
	if err != nil || id.IsZero() {
		return f, false
	}
	f.key = id
	t, ok := parseDecimal(parts[2])
	if !ok || t < 1 {
		return f, false
	}
	f.time = t
	n, ok := decodeB64(parts[3])
	if !ok || len(n) != crypto.RequestNonceSize {
		return f, false
	}
	copy(f.nonce[:], n)
	sig, ok := decodeB64(parts[4])
	if !ok || len(sig) == 0 {
		return f, false
	}
	f.signature = sig
	return f, true
}

// splitDots splits on dots without allocating more than the parts.
func splitDots(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			parts = append(parts, s[start:i])
			start = i + 1
			if len(parts) > 5 {
				return nil
			}
		}
	}
	return append(parts, s[start:])
}

// parseDecimal reads a number written with digits only, without a sign, a
// leading zero or an overflow. The empty text is not a number.
func parseDecimal(s string) (int64, bool) {
	if len(s) > 19 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// decodeB64 reads unpadded URL-safe base64 in its one canonical spelling. The
// library skips line breaks inside the text and accepts unused bits that are not
// zero, either of which would give a second text for the same bytes, so what it
// decodes is written again and must equal the text.
func decodeB64(s string) ([]byte, bool) {
	b, err := b64.Strict().DecodeString(s)
	if err != nil || b64.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// signed wraps h so that it only runs for a request that is signed by a key the
// vault holds, of one of the kinds given, and that was not seen before. The
// order is fixed: the header, the key, the body, the signature and the time (all
// of which need nothing written), then the kind of key, and only then the nonce
// is written down, so that a request that fails any check leaves nothing behind
// and only a genuine one can add to the list of nonces.
//
// There is no way to reach h without the whole of it. A vault made without a
// store answers 503 to every signed address.
func (s *Server) signed(kinds []store.KeyKind, h SignedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.store == nil {
			writeError(w, http.StatusServiceUnavailable, msgInternalError)
			return
		}
		deny := func(status int, msg string, why string) {
			// The reason is one of a few fixed words, never anything the client sent.
			s.log.Debug("a signed request was not accepted", "why", why)
			w.Header().Set("WWW-Authenticate", AuthHeader)
			writeError(w, status, msg)
		}
		values := r.Header.Values(AuthHeader)
		if len(values) != 1 {
			deny(http.StatusUnauthorized, msgNeedsSignature, "no single header")
			return
		}
		f, ok := parseAuth(values[0])
		if !ok {
			deny(http.StatusUnauthorized, msgNeedsSignature, "header not in form")
			return
		}
		ctx := r.Context()
		key, err := s.store.PublicKey(ctx, f.key)
		switch {
		case errors.Is(err, store.ErrNotFound):
			deny(http.StatusUnauthorized, msgBadSignature, "unknown key")
			return
		case err != nil:
			s.fail(w, "the key of a signed request could not be read", err)
			return
		case key.Signing.IsZero():
			deny(http.StatusUnauthorized, msgBadSignature, "key cannot sign")
			return
		}

		body, ok := readBody(w, r)
		if !ok {
			return
		}
		rec := crypto.RequestRecord{
			Signer: f.key, Time: f.time, Nonce: f.nonce,
			Method: r.Method, Host: strings.ToLower(r.Host), Target: r.RequestURI, Body: body,
		}
		now := s.now()
		switch err := crypto.VerifyRequest(key.Signing, rec, f.signature, now, s.set.Requests.MaxClockSkew.D()); {
		case err == nil:
		case errors.Is(err, crypto.ErrRequestStale):
			deny(http.StatusUnauthorized, msgStaleClock, "stale")
			return
		default:
			deny(http.StatusUnauthorized, msgBadSignature, "bad signature")
			return
		}
		if !hasKind(kinds, key.Kind) {
			writeError(w, http.StatusForbidden, msgNotAllowed)
			return
		}
		switch err := s.store.UseRequestNonce(ctx, f.key, f.nonce, now, s.set.Requests.NonceTTL.D(), s.set.Requests.MaxNonces); {
		case err == nil:
		case errors.Is(err, store.ErrReplayed):
			deny(http.StatusUnauthorized, msgReplayed, "replayed")
			return
		case errors.Is(err, store.ErrTooManyNonces):
			w.Header().Set("Retry-After", strconv.Itoa(int(s.set.Requests.NonceTTL.D().Seconds())))
			writeError(w, http.StatusServiceUnavailable, msgBusy)
			return
		default:
			s.fail(w, "the nonce of a signed request could not be written down", err)
			return
		}
		hash, err := crypto.RequestHash(rec, f.signature)
		if err != nil {
			s.fail(w, "a signed request could not be named", err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h(w, r, Caller{Key: f.key, Kind: key.Kind, Signing: key.Signing, Request: hash})
	}
}

// fail answers with the fixed message for a failure inside the vault. The log
// line says what was being done, in words of the program's own, and holds nothing
// of the request (the error is the store's or the library's, which never repeat
// what they were given).
func (s *Server) fail(w http.ResponseWriter, what string, err error) {
	s.log.Error(what, "error", err)
	writeError(w, http.StatusInternalServerError, msgInternalError)
}

func hasKind(kinds []store.KeyKind, k store.KeyKind) bool {
	for _, c := range kinds {
		if c == k {
			return true
		}
	}
	return false
}
