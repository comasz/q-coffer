package crypto

import (
	"crypto/sha512"
	"encoding/binary"
	"math"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"
)

// Sizes and bounds of the pairing records.
const (
	// PairingNonceSize is the size of the nonce of a pairing request, in bytes.
	PairingNonceSize = 16
	// PairingIDSize is the size of the id that names a pairing request, in bytes.
	PairingIDSize = 16
	// MaxPairingLabel is the longest label an agent may give itself, in bytes.
	MaxPairingLabel = 64
	// MinPairingCodeDigits and MaxPairingCodeDigits bound the length of the code
	// that the agent and the owner compare (the setting pairing.code_digits).
	MinPairingCodeDigits = 6
	MaxPairingCodeDigits = 12
)

// ValidPairingLabel reports whether s is a label an agent may give itself, such
// as "Claude Code on MacBook": 1 to 64 bytes of valid UTF-8 made of letters,
// marks, numbers, punctuation, symbols and the ordinary space, with no space at
// either end. Control characters, invisible formatting characters (zero-width and
// direction marks), line and paragraph separators and every space but the ordinary
// one are not allowed, so that what the owner is shown is plain text without the
// characters that move or reorder what is around it. Letters of right-to-left
// scripts are allowed, and beside digits or punctuation they can change the order
// in which those are shown, so a screen shows the label apart from the code and
// the fingerprint. A mark (an accent, a variation selector) must follow a
// character it can combine with, not the start of the label or a space, where it
// would attach itself to whatever is shown before the label; and at least one
// character must show, so a label of the fillers that some scripts have for
// blanks, or of marks alone, is refused.
//
// This does not stop one label looking like another: letters of other scripts
// that look alike, or a filler among other text, are allowed. The label is what the
// agent says about itself. It is shown to the owner next to the code and the key's
// fingerprint, and it proves nothing; what the owner decides by is the code and the
// fingerprint.
func ValidPairingLabel(s string) bool {
	if len(s) < 1 || len(s) > MaxPairingLabel || !utf8.ValidString(s) {
		return false
	}
	if s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	// shows: some character that can be seen. combines: the last character is one
	// that a mark may follow.
	var shows, combines bool
	for _, r := range s {
		switch {
		case r == ' ':
			combines = false
		case unicode.IsMark(r):
			if !combines {
				return false
			}
		case unicode.IsLetter(r), unicode.IsNumber(r), unicode.IsPunct(r), unicode.IsSymbol(r):
			combines = true
			shows = shows || !blankLooking(r)
		default:
			return false
		}
	}
	return shows
}

// blankLooking says whether r is one of the characters that are letters or symbols
// by their category and show as nothing: the Braille blank and the fillers of
// Hangul.
func blankLooking(r rune) bool {
	switch r {
	case 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0:
		return true
	}
	return false
}

// PairingRequest is what an agent signs to ask the owner to pair it: its two
// public keys, a time, a nonce and a label. It is signed with the agent's own
// signing key, so it shows that whoever sent it holds that key, and nothing more:
// anybody can make a request with a key of their own. What makes a request the
// right one is the owner comparing its code (and, for more care, the key's
// fingerprint) with what the agent shows on its own screen.
//
// A request names no vault and no owner: the agent does not know the owner's key
// yet, and learns it from the owner's approval.
type PairingRequest struct {
	// Time is when the agent made the request, in seconds since 1970. It must be
	// positive. Whoever takes the request compares it with their own clock.
	Time int64
	// Nonce is 16 random bytes made for this request ([NewPairingNonce]). It must
	// not be all zeros. It makes two requests of one agent differ, and so their
	// codes.
	Nonce [PairingNonceSize]byte
	// Signing is the agent's ML-DSA-65 verifying key, the public half of the key
	// that signs the request. It is what the owner's approval will name.
	Signing VerifyingKey
	// Recipient is the agent's age hybrid recipient: what the owner will seal the
	// agent's secrets to.
	Recipient Recipient
	// Label is what the agent calls itself, as [ValidPairingLabel] allows.
	Label string
}

// The bytes that are signed. Every field before the label has a fixed size and a
// fixed place, and the label is written after its own length, so two requests
// that differ in any field differ in the signed bytes and no field can lend a
// byte to its neighbour.
//
//	offset size  field
//	0      1     the record format (1)
//	1      1     the kind of record (7: a pairing request)
//	2      8     the time, big endian
//	10     16    the nonce
//	26     64    SHA-512 of the binary form of the agent's verifying key
//	90     64    SHA-512 of the text of the agent's recipient
//	154    1+n   the label: its length, then its bytes
//
// The purpose ("q-coffer/v1/pairing") is the context string of the signature, not
// part of these bytes.
const (
	pairingFormat      byte = 1
	pairingRequestKind byte = 7 // item record 1, grant 2, audit entry 3, request 4, recipient 5, item removal 6

	pairingRequestFixedLen = 2 + 8 + PairingNonceSize + 2*sha512.Size
)

// pairingIDDomain and pairingCodeDomain start the hashes that name a request and
// make its code, so that neither can ever equal another SHA-512 hash that
// q-coffer makes of the same bytes.
const (
	pairingIDDomain   = "q-coffer/v1/pairing-id\x00"
	pairingCodeDomain = "q-coffer/v1/pairing-code\x00"
)

// fields checks what any request needs, signed or checked.
func (r PairingRequest) fields() error {
	if r.Time < 1 || r.Nonce == ([PairingNonceSize]byte{}) || r.Signing.IsZero() || r.Recipient.IsZero() || !ValidPairingLabel(r.Label) {
		return ErrBadPairingRequest
	}
	return nil
}

// encode returns the bytes that are signed for the request.
func (r PairingRequest) encode() ([]byte, error) {
	if err := r.fields(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, pairingRequestFixedLen+1+len(r.Label))
	out = append(out, pairingFormat, pairingRequestKind)
	out = binary.BigEndian.AppendUint64(out, uint64(r.Time)) //nolint:gosec // checked to be 1 or more
	out = append(out, r.Nonce[:]...)
	key := sha512.Sum512(r.Signing.Bytes())
	recipient := sha512.Sum512([]byte(r.Recipient.String()))
	out = append(out, key[:]...)
	out = append(out, recipient[:]...)
	out = append(out, byte(len(r.Label))) //nolint:gosec // at most 64, checked
	return append(out, r.Label...), nil
}

// NewPairingNonce returns a fresh random nonce for a pairing request.
func NewPairingNonce() ([PairingNonceSize]byte, error) {
	var n [PairingNonceSize]byte
	b, err := RandomBytes(PairingNonceSize)
	if err != nil {
		return n, err
	}
	copy(n[:], b)
	return n, nil
}

// SignPairingRequest signs the request for the purpose [PurposePairing] with the
// agent's own key and returns the signature. It refuses a request that is not
// complete ([ErrBadPairingRequest]: see [PairingRequest]), a nil or destroyed key
// ([ErrNoKey]), and a key that is not the one the request names
// ([ErrBadPairingRequest]), so that a request can never carry a signature by
// another key than the one the owner is asked to approve. On any error nothing is
// returned. It does not look at the time. It is safe for concurrent use.
func SignPairingRequest(key *SigningKey, r PairingRequest) ([]byte, error) {
	msg, err := r.encode()
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrNoKey
	}
	if key.VerifyingKey() != r.Signing {
		return nil, ErrBadPairingRequest
	}
	return Sign(key, PurposePairing, msg)
}

// VerifyPairingRequest checks that signature is the signature of the key the
// request names, made by [SignPairingRequest], on exactly this request, and that
// the request is dated within skew of now. It returns nil if so and an error
// otherwise, never a partial answer. There is no way to check a request without
// saying what time it is.
//
// The key is the one in the request, so a good answer says only that whoever sent
// it holds the private half of the key it names: proof of possession, not trust.
// The order is: the request is complete ([ErrBadPairingRequest]), the signature
// ([ErrNoKey], [ErrMalformedSignature], [ErrUnsupportedFormat], [ErrBadSignature]),
// then the time ([ErrPairingStale]). A request is fresh when its time is at most
// skew before or after now (a negative skew is taken as none), and the zero time
// is never fresh. It is safe for concurrent use.
func VerifyPairingRequest(r PairingRequest, signature []byte, now time.Time, skew time.Duration) error {
	msg, err := r.encode()
	if err != nil {
		return err
	}
	if err := Verify(r.Signing, PurposePairing, msg, signature); err != nil {
		return err
	}
	if skew < 0 {
		skew = 0
	}
	// The zero time is in year 1, which is before any request time and any skew
	// can reach, so it is never fresh and needs no test of its own.
	at, lim := now.Unix(), int64(skew/time.Second)
	if at < r.Time-lim || (r.Time <= math.MaxInt64-lim && at > r.Time+lim) {
		return ErrPairingStale
	}
	return nil
}

// ID returns the id that names the request: the first 16 bytes of SHA-512 of a
// fixed label and the signed bytes. It does not depend on the signature, so the
// same request signed twice (signatures are randomised) has one id, and a
// request that is sent again is the same request. It says nothing secret and is
// no proof of anything. It refuses a request that is not complete.
func (r PairingRequest) ID() ([PairingIDSize]byte, error) {
	var id [PairingIDSize]byte
	msg, err := r.encode()
	if err != nil {
		return id, err
	}
	sum := sha512.Sum512(append([]byte(pairingIDDomain), msg...))
	copy(id[:], sum[:PairingIDSize])
	return id, nil
}

// PairingCode returns the code of the request: a number of the given number of
// digits (6 to 12, the setting pairing.code_digits), written with leading zeros,
// made from SHA-512 of a fixed label and the signed bytes. The agent shows it on
// its own screen and the owner's device shows it again from the request it
// received, so an owner who finds the same digits in both knows they are looking
// at the request the agent made. It is not secret, and it is not a password: it
// does not open anything.
//
// It is derived, not chosen, so that nobody can pick the code of a request, and a
// request that is changed in any field has another code. What it does not do is
// stop somebody who can make many requests from finding one with the same code:
// six digits are a million tries of a few milliseconds each. The key's
// fingerprint is the check that cannot be made that way, and the owner is shown
// it too. It refuses a request that is not complete ([ErrBadPairingRequest]) and
// a number of digits outside the bounds ([ErrBadCodeLength]).
func PairingCode(r PairingRequest, digits int) (string, error) {
	if digits < MinPairingCodeDigits || digits > MaxPairingCodeDigits {
		return "", ErrBadCodeLength
	}
	msg, err := r.encode()
	if err != nil {
		return "", err
	}
	sum := sha512.Sum512(append([]byte(pairingCodeDomain), msg...))
	n := binary.BigEndian.Uint64(sum[:8])
	// Reducing a 64-bit number to at most 12 digits favours the lowest numbers by
	// less than one part in 10^7, which matters to nothing here: the code is a
	// name to compare, never a key.
	mod := uint64(1)
	for range digits {
		mod *= 10
	}
	text := strconv.FormatUint(n%mod, 10)
	for len(text) < digits {
		text = "0" + text
	}
	return text, nil
}
