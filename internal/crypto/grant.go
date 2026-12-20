package crypto

import (
	"crypto/sha512"
	"encoding/binary"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxGrantList is the most hosts, and the most commands, one grant can name. It
// is a fact about the signed format (a count is one byte, and a grant is a
// short record), not a setting: the settings can only set a lower limit.
const MaxGrantList = 64

// AgentHashSize is the size of [Grant.Agent], the hash of an agent's key.
const AgentHashSize = sha512.Size

// Grant is the owner's permission for one agent to use one item, in the way and
// for the time it says. The owner signs it with [SignGrant]; the vault and the
// agent's helper check it with [VerifyGrant] before they hand out or use the
// secret. Only the owner's key can make a grant that checks out, so an agent can
// ask for one but never give itself one, and a server can keep or withhold a
// grant but never make or widen one.
//
// A grant is for an item, not for one version of it: the agent has to check
// each version it uses against its own item record.
type Grant struct {
	// ItemID is the item the agent may use. It must not be all zeros.
	ItemID [ItemIDSize]byte
	// Agent identifies the agent by its signing key, as [AgentKeyHash] gives it.
	// The agent proves it is that agent by signing its requests with the key.
	Agent [AgentHashSize]byte
	// Serial numbers the grants the owner has made for this agent and this item:
	// 1 for the first, then 2, 3 and so on, and a replacement, a narrower one
	// too, always has a higher number. A reader that remembers the highest
	// serial it has seen refuses an older grant, which is how a server that
	// keeps showing the grant from before the owner narrowed or ended it is
	// noticed. A reader that has never seen the pair cannot tell.
	Serial uint64
	// IssuedAt is when the owner made the grant, in seconds since 1970.
	IssuedAt int64
	// ExpiresAt is when the grant ends, in seconds since 1970. It must be after
	// IssuedAt, and must be 0 when NoExpiry is set. The grant is good before
	// this second and not at it or after.
	ExpiresAt int64
	// NoExpiry says the grant never ends. It is a separate, explicit choice, so
	// that a grant whose expiry was never filled in (zero) is refused and never
	// taken for one that lasts forever.
	NoExpiry bool
	// Reveal lets the agent read the value itself. Off unless the owner chose it.
	Reveal bool
	// AskEveryTime means each use needs a fresh approval from the owner. The
	// signature only says so: the caller has to ask.
	AskEveryTime bool
	// Hosts are the HTTPS host names the secret may be sent to: lower-case
	// names such as "api.example.com", in strictly ascending order, with no
	// port, no wildcard and no repeats. Empty means no host.
	Hosts []string
	// Commands are the programs the secret may be given to as an environment
	// variable: a bare name such as "gh" or an absolute path, in strictly
	// ascending order, with no repeats. Empty means no program.
	Commands []string
}

// AgentKeyHash returns what a [Grant] holds to name an agent: the SHA-512 hash
// of the binary form of the agent's verifying key. It returns [ErrNoKey] for the
// zero key. Hashing the key, not trusting a name, means the grant belongs to
// whoever holds that private key, whatever the server calls them.
func AgentKeyHash(k VerifyingKey) ([sha512.Size]byte, error) {
	if k.IsZero() {
		return [sha512.Size]byte{}, ErrNoKey
	}
	return sha512.Sum512(k.Bytes()), nil
}

// The bytes that are signed. Every number has a fixed size and every list entry
// starts with its length, so no field can lend a byte to its neighbour: two
// grants that differ in any field differ in the signed bytes (a test tries the
// cases that break a record written without lengths, such as a byte that moves
// from one host to the next).
//
//	offset size  field
//	0      1     the record format (1)
//	1      1     the kind of record (2: a grant)
//	2      1     flags: bit 0 reveal, bit 1 ask every time, bit 2 no expiry
//	3      8     the serial, big endian
//	11     8     issued at, big endian
//	19     8     expires at, big endian (0 for no expiry)
//	27     16    the item id
//	43     64    the agent key hash
//	107    1     the number of hosts, then each: 1 byte length, the host
//	...    1     the number of commands, then each: 1 byte length, the command
//
// The purpose ("q-coffer/v1/grant") is the context string of the signature, not
// part of these bytes.
const (
	grantFormat byte = 1
	grantKind   byte = 2 // a grant (1 is an item version)

	grantFlagReveal   byte = 1 << 0
	grantFlagAsk      byte = 1 << 1
	grantFlagNoExpiry byte = 1 << 2

	maxGrantHostLen    = 253
	maxGrantCommandLen = 255
)

// fields checks everything a grant needs, whether it is being signed or checked.
func (g Grant) fields() error {
	if g.ItemID == ([ItemIDSize]byte{}) || g.Agent == ([sha512.Size]byte{}) ||
		g.Serial < 1 || g.IssuedAt < 0 {
		return ErrBadGrant
	}
	if g.NoExpiry != (g.ExpiresAt == 0) || (!g.NoExpiry && g.ExpiresAt <= g.IssuedAt) {
		return ErrBadGrant
	}
	if !validList(g.Hosts, validGrantHost) || !validList(g.Commands, validGrantCommand) {
		return ErrBadGrant
	}
	return nil
}

// validList reports whether the entries are all valid, in strictly ascending
// order (so none is repeated), and not more than [MaxGrantList].
func validList(list []string, valid func(string) bool) bool {
	if len(list) > MaxGrantList {
		return false
	}
	for i, s := range list {
		if !valid(s) || (i > 0 && list[i-1] >= s) {
			return false
		}
	}
	return true
}

// validGrantHost accepts a host name in the one form that is compared exactly:
// 1 to 253 bytes of lower-case letters, digits, hyphens and dots, in labels of
// 1 to 63 that do not start or end with a hyphen. No port, no wildcard, no
// trailing dot, no upper case and no non-ASCII (an international name is written
// in its "xn--" form), so that two spellings of one host are never both
// accepted and no spelling can match more than one host.
func validGrantHost(h string) bool {
	if len(h) == 0 || len(h) > maxGrantHostLen {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// validGrantCommand accepts a program the way it is compared exactly: a bare
// name with no separator, or an absolute path (starting with "/" or a drive such
// as "C:\"), of 1 to 255 bytes of valid UTF-8 with no control characters, no
// space at either end, and no empty, "." or ".." part. A bare name has no colon
// either, so "C:tool" (a path on Windows that depends on the current folder) is
// not one. A relative path such as "./gh" or "bin/gh" is refused, because what it names depends on where the
// agent happens to be.
func validGrantCommand(c string) bool {
	if len(c) == 0 || len(c) > maxGrantCommandLen || !utf8.ValidString(c) || strings.TrimSpace(c) != c {
		return false
	}
	for _, r := range c {
		if unicode.IsControl(r) {
			return false
		}
	}
	rest := c
	switch {
	case strings.HasPrefix(c, "/"):
		rest = c[1:]
	case len(c) >= 3 && isASCIILetter(c[0]) && c[1] == ':' && (c[2] == '\\' || c[2] == '/'):
		rest = c[3:]
	case strings.ContainsAny(c, `/\`):
		return false // relative
	}
	if rest == c { // a bare name: "." and ".." are not programs, and "C:tool" is a path
		return rest != "." && rest != ".." && !strings.Contains(rest, ":")
	}
	// An absolute path: no part may be empty, "." or "..".
	for part := range strings.SplitSeq(strings.ReplaceAll(rest, `\`, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func isASCIILetter(b byte) bool { return (b|0x20) >= 'a' && (b|0x20) <= 'z' }

// encode returns the bytes that are signed for the grant.
func (g Grant) encode() ([]byte, error) {
	if err := g.fields(); err != nil {
		return nil, err
	}
	var flags byte
	if g.Reveal {
		flags |= grantFlagReveal
	}
	if g.AskEveryTime {
		flags |= grantFlagAsk
	}
	if g.NoExpiry {
		flags |= grantFlagNoExpiry
	}
	out := make([]byte, 0, 128)
	out = append(out, grantFormat, grantKind, flags)
	out = binary.BigEndian.AppendUint64(out, g.Serial)
	out = binary.BigEndian.AppendUint64(out, uint64(g.IssuedAt))  //nolint:gosec // checked to be 0 or more
	out = binary.BigEndian.AppendUint64(out, uint64(g.ExpiresAt)) //nolint:gosec // checked to be 0 or more
	out = append(out, g.ItemID[:]...)
	out = append(out, g.Agent[:]...)
	for _, list := range [][]string{g.Hosts, g.Commands} {
		out = append(out, byte(len(list))) //nolint:gosec // at most MaxGrantList
		for _, s := range list {
			out = append(out, byte(len(s))) //nolint:gosec // at most 255, checked
			out = append(out, s...)
		}
	}
	return out, nil
}

// SignGrant signs a grant for the purpose [PurposeGrant] and returns the
// signature. It is what the owner's device does when the owner gives an agent
// access, changes it, or ends it with a newer grant. It refuses a grant that is
// not complete or not well formed ([ErrBadGrant]: see [Grant]) and a nil or
// destroyed key ([ErrNoKey]); on any error nothing is returned. It does not
// look at the clock, so an expiry already in the past can be signed (the check
// is [VerifyGrant]'s). It is safe for concurrent use.
func SignGrant(key *SigningKey, g Grant) ([]byte, error) {
	msg, err := g.encode()
	if err != nil {
		return nil, err
	}
	return Sign(key, PurposeGrant, msg)
}

// VerifyGrant checks that signature is the owner's signature on exactly this
// grant, and that the grant is in force at now. It returns nil if so and an
// error otherwise, never a partial answer. There is no way to check a grant
// without saying what time it is, so no caller can forget to look at the expiry.
//
// owner must be the owner's verifying key from somewhere the caller already
// trusts, never a key that came with the grant. skew is how far ahead of now a
// grant may be dated, for the difference between two clocks (a negative skew is
// taken as none). The order of the checks is: the grant is complete
// ([ErrBadGrant]), the signature ([ErrNoKey], [ErrMalformedSignature],
// [ErrUnsupportedFormat], [ErrBadSignature]), then the time
// ([ErrGrantNotYetValid], [ErrGrantExpired]). The signature comes before the
// time, so that a forged grant is never reported as merely out of date. The zero
// time is never in force.
//
// A valid answer says the owner signed this grant and it has not run out. It does
// not say it is the newest grant for this agent and item: an older one, shown
// again, still verifies, and only a caller that remembers the highest serial it
// has seen can refuse it. It also does not say who is asking: the caller must
// have the agent prove it holds the key behind [Grant.Agent]. It is safe for
// concurrent use.
func VerifyGrant(owner VerifyingKey, g Grant, signature []byte, now time.Time, skew time.Duration) error {
	msg, err := g.encode()
	if err != nil {
		return err
	}
	if err := Verify(owner, PurposeGrant, msg, signature); err != nil {
		return err
	}
	if skew < 0 {
		skew = 0
	}
	at := now.Unix()
	if now.IsZero() || g.IssuedAt > at+int64(skew/time.Second) {
		return ErrGrantNotYetValid
	}
	if !g.NoExpiry && g.ExpiresAt <= at {
		return ErrGrantExpired
	}
	return nil
}

// ValidGrantHost reports whether h is a host name as a [Grant] writes it:
// lower-case letters, digits, hyphens and dots, no port, no wildcard, no
// trailing dot, in labels of 1 to 63 characters, at most 253 in all. It exists
// so that a caller can tell the owner which entry is wrong; [SignGrant] makes
// the same check.
func ValidGrantHost(h string) bool { return validGrantHost(h) }

// ValidGrantCommand reports whether c is a program as a [Grant] writes it: a
// bare name or an absolute path, with no control characters. It exists so that
// a caller can tell the owner which entry is wrong; [SignGrant] makes the same
// check.
func ValidGrantCommand(c string) bool { return validGrantCommand(c) }
