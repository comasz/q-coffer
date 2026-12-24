package crypto

import (
	"crypto/sha512"
	"encoding/base64"
	"errors"
)

// SessionTokenSize is the number of random bytes in a session token.
const SessionTokenSize = 32

// SessionTokenLen is the length of a session token as text: the unpadded
// URL-safe base64 of [SessionTokenSize] bytes.
const SessionTokenLen = 43

// sessionDomain is written before the bytes of a token when its id is made, so
// that the id is never the SHA-512 hash that something else in q-coffer makes of
// the same bytes.
const sessionDomain = "q-coffer/v1/session\x00"

// ErrBadSessionToken means the text is not a session token that this program
// made: it has the wrong length, is not written in the one canonical form, or
// has other characters in it. The error never contains the text.
var ErrBadSessionToken = errors.New("this is not a session cookie that q-coffer made")

// SessionID names a session. It is the SHA-512 hash of a session token (with a
// label in front), so the vault can find a session from the cookie that comes
// with a request, and keep nothing that a cookie could be made from.
type SessionID [AuditHashSize]byte

// NewSessionToken makes a session token, 32 random bytes written as 43 characters
// that fit in a cookie, and the id that goes with it. The token goes to the
// browser, once, in a cookie; the vault keeps the id only. Nobody can get the token
// back from the id, and a token is as good as the password it replaces for as long
// as the session lasts, so it must never be logged, stored or put in an error.
func NewSessionToken() (token string, id SessionID, err error) {
	raw, err := RandomBytes(SessionTokenSize)
	if err != nil {
		return "", SessionID{}, err
	}
	defer clear(raw)
	return base64.RawURLEncoding.EncodeToString(raw), sessionID(raw), nil
}

// SessionTokenID returns the id of a session token, which is what the vault looks
// a session up by. It accepts exactly the text [NewSessionToken] writes: 43
// characters of URL-safe base64 with no padding, no line breaks and the unused
// bits of the last character zero, so there is one text for one token and a
// changed spelling is no second way in. It does not say whether a session exists.
func SessionTokenID(token string) (SessionID, error) {
	if len(token) != SessionTokenLen {
		return SessionID{}, ErrBadSessionToken
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != SessionTokenSize || base64.RawURLEncoding.EncodeToString(raw) != token {
		return SessionID{}, ErrBadSessionToken
	}
	defer clear(raw)
	return sessionID(raw), nil
}

func sessionID(raw []byte) SessionID {
	h := sha512.New()
	h.Write([]byte(sessionDomain))
	h.Write(raw)
	var id SessionID
	h.Sum(id[:0])
	return id
}
