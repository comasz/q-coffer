package crypto

import (
	"crypto/sha512"
	"encoding/binary"
	"math"
	"time"
)

// RequestNonceSize is the size of the nonce of a signed request, in bytes.
const RequestNonceSize = 16

// RequestSignerSize is the size of the id of the key that signs a request.
const RequestSignerSize = 16

// MaxRequestHost and MaxRequestTarget are the longest host and target a signed
// request may name, in bytes.
const (
	MaxRequestHost   = 255
	MaxRequestTarget = 2048
)

// RequestRecord is what an agent or a device signs for one request to the
// vault, so that nothing like a bearer token ever exists: a copy of the request
// is useless for any other request, and a copy of the same request is useless
// twice. The signature covers the key that signs, the time, a random nonce, the
// method, the address of the vault the request is for, the target (the path and the
// query, as they go on the wire) and SHA-512 of the whole body.
//
// The vault's address (the Host header, port included) is in it so that a
// request meant for one vault cannot be shown to another that the same key is
// paired with.
type RequestRecord struct {
	// Signer is the id of the signer's entry in the vault's list of public keys.
	// It must not be all zeros. It is in the signed bytes so that the signature
	// names the key it belongs to.
	Signer [RequestSignerSize]byte
	// Time is when the request was made, in seconds since 1970. It must be
	// positive. Whoever checks the signature compares it with their own clock.
	Time int64
	// Nonce is 16 random bytes made for this request ([NewRequestNonce]). It
	// must not be all zeros. Remembering the nonces already seen, for as long as
	// a request can pass the time check, is the checking side's job: a signature
	// cannot say whether it was shown before.
	Nonce [RequestNonceSize]byte
	// Method is the HTTP method: GET, HEAD, POST, PUT, PATCH or DELETE.
	Method string
	// Host is the Host header the request is sent with, in lower case: the name
	// of the vault and its port if the request names one, an IPv6 address in
	// brackets. The port is part of it, so that two vaults on one computer, which
	// share a name and differ in the port, cannot be given each other's requests.
	Host string
	// Target is the request target as sent: a path that starts with a slash, and
	// then the query if there is one. Printable ASCII only, with no space.
	Target string
	// Body is the body of the request, or nil. Only its hash is signed.
	Body []byte
}

// The bytes that are signed. Every field before the method has a fixed size and
// place, and the last three are written after their own lengths, so two requests
// that differ in any field differ in the signed bytes and no field can lend a
// byte to its neighbour.
//
//	offset size  field
//	0      1     the format (1)
//	1      1     the kind of record (4: one request)
//	2      16    the signer's key id
//	18     8     the time, big endian
//	26     16    the nonce
//	42     64    SHA-512 of the whole body
//	106    1+n   the method: its length, then its bytes
//	       1+m   the Host header: its length, then its bytes
//	       2+k   the target: its length (big endian), then its bytes
//
// The purpose ("q-coffer/v1/request") is the context string of the signature.
const (
	requestFormat byte = 1
	requestKind   byte = 4 // item record 1, grant 2, audit entry 3

	requestFixedLen = 2 + RequestSignerSize + 8 + RequestNonceSize + sha512.Size
)

// requestHashDomain starts the hash that names a signed request. It keeps that
// hash from ever being the same as another SHA-512 hash that q-coffer makes of
// the same bytes.
const requestHashDomain = "q-coffer/v1/request-hash\x00"

// requestMethods are the methods the API has.
var requestMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// validRequestHost reports whether h is a Host header as the vault reads it:
// lower-case letters, digits, dots, hyphens, colons and the brackets round an
// IPv6 address, 1 to 255 bytes.
func validRequestHost(h string) bool {
	if len(h) < 1 || len(h) > MaxRequestHost {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' {
			return false
		}
	}
	return true
}

// validRequestTarget reports whether t is a path that starts with a slash,
// followed by an optional query, in printable ASCII with no space and no
// fragment, at most 2048 bytes.
func validRequestTarget(t string) bool {
	if len(t) < 1 || len(t) > MaxRequestTarget || t[0] != '/' {
		return false
	}
	for i := 0; i < len(t); i++ {
		if c := t[i]; c <= ' ' || c >= 0x7f || c == '#' {
			return false
		}
	}
	return true
}

// fields checks what any request needs, signed or checked.
func (r RequestRecord) fields() error {
	switch {
	case r.Signer == [RequestSignerSize]byte{}, r.Nonce == [RequestNonceSize]byte{}, r.Time < 1:
		return ErrBadRequest
	case !requestMethods[r.Method], !validRequestHost(r.Host), !validRequestTarget(r.Target):
		return ErrBadRequest
	}
	return nil
}

// encode returns the bytes that are signed for the request.
func (r RequestRecord) encode() ([]byte, error) {
	if err := r.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, requestFixedLen+4+len(r.Method)+len(r.Host)+len(r.Target))
	out = append(out, requestFormat, requestKind)
	out = append(out, r.Signer[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(r.Time)) //nolint:gosec // checked to be 1 or more
	out = append(out, r.Nonce[:]...)
	body := sha512.Sum512(r.Body)
	out = append(out, body[:]...)
	for _, s := range []string{r.Method, r.Host} {
		out = append(out, byte(len(s))) //nolint:gosec // at most 255, checked
		out = append(out, s...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(r.Target))) //nolint:gosec // at most 2048, checked
	return append(out, r.Target...), nil
}

// NewRequestNonce returns a fresh random nonce for a request.
func NewRequestNonce() ([RequestNonceSize]byte, error) {
	var n [RequestNonceSize]byte
	b, err := RandomBytes(RequestNonceSize)
	if err != nil {
		return n, err
	}
	copy(n[:], b)
	return n, nil
}

// SignRequest signs one request for the purpose [PurposeRequest] and returns the
// signature. It is what an agent or a device does, with its own key, for each
// request it sends. It refuses a request that is not complete or not well formed
// ([ErrBadRequest]: see [RequestRecord]) and a nil or destroyed key ([ErrNoKey]);
// on any error nothing is returned. It does not look at the time: a request
// dated wrongly fails at the vault. It is safe for concurrent use.
func SignRequest(key *SigningKey, r RequestRecord) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	return Sign(key, PurposeRequest, msg)
}

// VerifyRequest checks that signature is the signature of the key on exactly
// this request, and that the request is dated within skew of now. It returns nil
// if so and an error otherwise, never a partial answer. There is no way to check
// a request without saying what time it is, so no caller can forget to look at
// it.
//
// key must be the verifying key the vault holds for r.Signer, from its own list
// of keys, never one that came with the request. The order of the checks is: the
// request is complete ([ErrBadRequest]), the signature ([ErrNoKey],
// [ErrMalformedSignature], [ErrUnsupportedFormat], [ErrBadSignature]), then the
// time ([ErrRequestStale]). The signature comes before the time so that a forged
// request is never reported as merely old. A request is fresh when its time is
// at most skew seconds before or after now (a negative skew is taken as none),
// and the zero time is never fresh.
//
// A valid answer says that the holder of the key made exactly this request at
// about this time. It does not say it was not shown before: the caller must
// remember the nonces it has seen for at least twice the skew, and refuse a
// nonce that comes again ([RequestRecord.Nonce]); it does not say that the key
// may do what the request asks, either. It is safe for concurrent use.
func VerifyRequest(key VerifyingKey, r RequestRecord, signature []byte, now time.Time, skew time.Duration) error {
	msg, err := r.encode()
	if err != nil {
		return err
	}
	if err := Verify(key, PurposeRequest, msg, signature); err != nil {
		return err
	}
	if skew < 0 {
		skew = 0
	}
	if now.IsZero() {
		return ErrRequestStale
	}
	// Fresh means now - skew <= Time <= now + skew, written so that no sum can
	// overflow (Time is 1 or more, and the skew is a number of seconds).
	at, lim := now.Unix(), int64(skew/time.Second)
	if at < r.Time-lim || (r.Time <= math.MaxInt64-lim && at > r.Time+lim) {
		return ErrRequestStale
	}
	return nil
}

// RequestHash returns the SHA-512 hash that names a signed request: of a fixed
// label, the signed bytes and the signature. It is what the audit log keeps in
// [AuditEntry.Request], so an entry points at one exact request, and the
// signature is inside it, so the hash cannot be recomputed for a second valid
// signature of the same request.
//
// It does not check the signature (use [VerifyRequest] for that); it refuses a
// request that is not complete ([ErrBadRequest]) and a signature that is not the
// shape of one ([ErrMalformedSignature], [ErrUnsupportedFormat]). It is safe for
// concurrent use.
func RequestHash(r RequestRecord, signature []byte) ([AuditHashSize]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return [AuditHashSize]byte{}, err
	}
	if _, err := openSignature(signature); err != nil {
		return [AuditHashSize]byte{}, err
	}
	h := sha512.New()
	h.Write([]byte(requestHashDomain))
	h.Write(msg)
	h.Write(signature)
	var out [AuditHashSize]byte
	h.Sum(out[:0])
	return out, nil
}
