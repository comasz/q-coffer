package crypto

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"filippo.io/age"
)

// Identity is a hybrid post-quantum private key (ML-KEM-768 combined with
// X25519), the secret half of a [Recipient]. It decrypts what was encrypted to
// its recipient.
//
// An Identity never converts itself to text by accident. Printing it with fmt,
// logging it with log/slog and encoding it as JSON, TOML or any other text
// format all give a short placeholder or an error, never the key. The only
// ways to get the key out are [Identity.Export] and [Identity.ExportFile], which
// are meant for storing it in the keychain, the recovery kit or an export.
//
// The zero Identity holds no key. An Identity is safe for concurrent use and
// must not be copied after first use.
type Identity struct {
	key  atomic.Pointer[age.HybridIdentity] // nil once destroyed
	rcpt Recipient                          // public half, safe to keep and to show
}

var (
	_ fmt.Stringer             = (*Identity)(nil)
	_ fmt.Formatter            = (*Identity)(nil)
	_ slog.LogValuer           = (*Identity)(nil)
	_ encoding.TextMarshaler   = (*Identity)(nil)
	_ encoding.TextMarshaler   = Recipient{}
	_ encoding.TextUnmarshaler = (*Recipient)(nil)
)

// errNotText is what encoders such as encoding/json report when an Identity is
// put in a value they encode.
var errNotText = errors.New("a private key is never turned into text implicitly; use Export when it really is needed")

// NewIdentity generates a new identity from the operating system's random
// number generator.
func NewIdentity() (*Identity, error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fmt.Errorf("could not generate a key: %w", err)
	}
	return newIdentity(key), nil
}

func newIdentity(key *age.HybridIdentity) *Identity {
	i := &Identity{rcpt: Recipient{text: key.Recipient().String()}}
	i.key.Store(key)
	return i
}

// ParseIdentity reads one private key. data is either the bare key line
// ("AGE-SECRET-KEY-PQ-1...") or an age identity file such as the one age-keygen
// writes, where blank lines and lines starting with # are ignored, and so are
// the "# public key:" hints, because the public key always comes from the
// private key itself.
//
// The rules are those of age, applied strictly: exactly one key line, in
// capital letters, with nothing added. Classic X25519 keys ([ErrClassicKey])
// and SSH or plugin keys ([ErrUnsupportedKey]) are refused even when they
// appear next to a valid hybrid key, and so is a file with more than one key
// ([ErrMultipleIdentities]) or none ([ErrNoIdentity]). The returned error never
// contains any of data.
//
// ParseIdentity does not keep data, so the caller may erase it afterwards.
func ParseIdentity(data []byte) (*Identity, error) {
	line, err := findIdentityLine(data)
	if err != nil {
		return nil, err
	}
	key, err := age.ParseHybridIdentity(string(line))
	if err != nil {
		// The library's message can quote part of the key, so it is dropped.
		return nil, ErrMalformedKey
	}
	return newIdentity(key), nil
}

// findIdentityLine returns the single key line of an identity file. It walks
// data in place, so no copy of the key is made on the way.
func findIdentityLine(data []byte) ([]byte, error) {
	var (
		found   []byte
		count   int
		refusal error
	)
	for rest := data; len(rest) > 0; {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		count++
		if err := checkIdentityLine(line); err != nil && refusal == nil {
			refusal = err
		}
		if count == 1 {
			found = line
		}
	}
	switch {
	case refusal != nil:
		return nil, refusal
	case count == 0:
		return nil, ErrNoIdentity
	case count > 1:
		return nil, ErrMultipleIdentities
	}
	return found, nil
}

// checkIdentityLine returns nil when the line has the shape of a hybrid private
// key, and otherwise the reason it is refused. It looks only at the shape.
func checkIdentityLine(line []byte) error {
	switch {
	case bytes.HasPrefix(line, []byte(identityPrefix)):
		if len(line) != identityLen {
			return ErrMalformedKey
		}
		return nil
	case bytes.HasPrefix(line, []byte("AGE-SECRET-KEY-1")):
		return ErrClassicKey
	case bytes.HasPrefix(line, []byte("AGE-PLUGIN-")), bytes.HasPrefix(line, []byte("-----BEGIN ")):
		return ErrUnsupportedKey
	default:
		return ErrMalformedKey
	}
}

// Recipient returns the public half of the identity. It stays available after
// [Identity.Destroy], because it is not secret.
func (i *Identity) Recipient() Recipient {
	if i == nil {
		return Recipient{}
	}
	return i.rcpt
}

// Export returns the private key in the standard age text format,
// "AGE-SECRET-KEY-PQ-1...", for storing it in the keychain or the recovery kit.
// The caller owns the returned slice, must keep it secret, and should erase it
// with clear when done. Each call returns a new slice.
//
// It returns [ErrNoKey] if the identity was destroyed.
func (i *Identity) Export() ([]byte, error) {
	key := i.loadKey()
	if key == nil {
		return nil, ErrNoKey
	}
	return []byte(key.String()), nil
}

// ExportFile returns the identity as an age identity file, the same layout
// age-keygen writes, so that "age -d -i FILE" accepts it:
//
//	# created: 2026-01-02T15:04:05Z
//	# public key: age1pq1...
//	AGE-SECRET-KEY-PQ-1...
//
// The created line is left out when created is the zero time. The same
// handling and care as for [Identity.Export] apply.
func (i *Identity) ExportFile(created time.Time) ([]byte, error) {
	key := i.loadKey()
	if key == nil {
		return nil, ErrNoKey
	}
	secret := key.String()
	// One allocation, sized up front, so no half-grown copies of the key are
	// left behind.
	out := make([]byte, 0, len(secret)+len(i.rcpt.text)+64)
	if !created.IsZero() {
		out = append(out, "# created: "...)
		out = created.AppendFormat(out, time.RFC3339)
		out = append(out, '\n')
	}
	out = append(out, "# public key: "...)
	out = append(out, i.rcpt.text...)
	out = append(out, '\n')
	out = append(out, secret...)
	out = append(out, '\n')
	return out, nil
}

// Destroy ends all use of the identity: from now on [Identity.Export] and
// [Identity.ExportFile] return [ErrNoKey], and the key is released. It is safe
// to call more than once and from several goroutines.
//
// This is a best-effort measure. Go cannot erase the copies of a key held
// inside the age and standard-library key objects, or in the strings they
// create, so Destroy stops the key being used rather than guaranteeing it is
// gone from memory.
func (i *Identity) Destroy() {
	if i != nil {
		i.key.Store(nil)
	}
}

func (i *Identity) loadKey() *age.HybridIdentity {
	if i == nil {
		return nil
	}
	return i.key.Load()
}

// String returns a placeholder that names the key by a short fingerprint. It
// never contains the key.
func (i *Identity) String() string {
	if i.loadKey() == nil {
		return "[q-coffer identity: destroyed]"
	}
	return "[q-coffer identity " + i.rcpt.Fingerprint()[:16] + "]"
}

// Format implements fmt.Formatter so that every verb, %v, %+v, %#v, %s, %q,
// %x and the rest, prints the same placeholder as [Identity.String].
func (i *Identity) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, i.String())
}

// LogValue implements slog.LogValuer, so logging an Identity records only the
// placeholder.
func (i *Identity) LogValue() slog.Value {
	return slog.StringValue(i.String())
}

// MarshalText implements encoding.TextMarshaler by always failing, so that an
// Identity inside a value passed to encoding/json, TOML, YAML or XML stops the
// encoding with an error instead of being silently dropped or written out.
func (i *Identity) MarshalText() ([]byte, error) {
	return nil, errNotText
}
