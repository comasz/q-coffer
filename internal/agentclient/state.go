package agentclient

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/server"
)

// The two files an agent keeps in its folder beside its keys. Neither holds a
// secret: the first is what the agent asked, the second is what it was paired with.
const (
	// RequestFile holds the pairing request that is waiting for the owner, so that an
	// agent that is stopped and started again goes on waiting for the same request and
	// is not told later that it was approved while it asked again.
	RequestFile = "pairing-request"
	// PairedFile holds what the agent was paired with: the owner's key, the vault's
	// address and certificate, and the id of the agent's own key entry.
	PairedFile = "paired"
)

// The formats of the two files. Each is a format byte, a kind byte and fixed
// fields, so that no field can lend a byte to its neighbour and every file has
// one spelling. They are written by this package only and read strictly.
const (
	stateFormat      byte = 1
	stateRequestKind byte = 1
	statePairedKind  byte = 2

	// maxStateFile is the most that is read from a state file: a certificate, a key
	// and an address come to about 10 KB, so a longer file is not one of ours.
	maxStateFile = 32 << 10
	// maxCertificate is the most a certificate in PEM form may be.
	maxCertificate = 16 << 10
	// maxAddress is the longest address of a vault: a host name of 253 bytes, a port
	// and the scheme.
	maxAddress = 300
)

// KeyID is the vault's id for the entry of an agent's key. It is the id of the
// pairing request that the owner approved, so the agent knows it before anybody
// answers.
type KeyID [crypto.AgentKeyIDSize]byte

// String is the id as 32 lower-case hex characters, the way the vault writes it.
func (k KeyID) String() string { return hex.EncodeToString(k[:]) }

// IsZero reports whether k is the empty id.
func (k KeyID) IsZero() bool { return k == KeyID{} }

// ParseKeyID reads an id in its one spelling: 32 lower-case hex characters, not all
// zeros.
func ParseKeyID(s string) (KeyID, bool) {
	var k KeyID
	if len(s) != 2*len(k) || s != strings.ToLower(s) {
		return k, false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return KeyID{}, false
	}
	copy(k[:], b)
	return k, !k.IsZero()
}

// Request is the pairing request an agent made and has not had an answer to. It is
// what the agent needs, with its keys, to make the same request again: the code and
// the id are worked out from it, so the agent shows the owner the same code after a
// restart. The signature is not kept, because nothing needs it again: a request is
// sent once, and a new one is signed when the old one is forgotten.
type Request struct {
	// Time is when the request was made, in seconds since 1970.
	Time int64
	// Nonce is the random value that makes the request one of its own.
	Nonce [crypto.PairingNonceSize]byte
	// Label is what the agent calls itself.
	Label string
}

// Paired is what an agent was paired with, and must not be talked out of: the
// owner's verifying key that checks what the vault tells it, the vault's address and
// certificate, and the id of its own key entry.
type Paired struct {
	// KeyID is the id of the agent's key entry in the vault.
	KeyID KeyID
	// ApprovedAt is when the owner approved the agent, in seconds since 1970, as the
	// owner's record says.
	ApprovedAt int64
	// Owner is the key the owner's record was checked with, and which the agent was
	// told to expect by some other way than from the vault.
	Owner crypto.VerifyingKey
	// Address is the vault's address in its canonical form ([NormalizeAddress]).
	Address string
	// Certificate is the vault's certificate in PEM form: the one certificate the
	// agent trusts for this vault.
	Certificate []byte
}

// errState is what a file of the wrong form says of itself: a file that is damaged
// and one that a newer q-coffer made look the same to a reader that does not know
// the newer format, so the message says both. Like the messages of the keys it names
// the file and holds nothing of it.
var errState = errors.New("is not a file of this agent's pairing that this version reads")

func stateError(path string) error {
	return fmt.Errorf("%s %w: if a newer q-coffer made it, update q-coffer; if it is damaged, move it away and the agent will ask to be paired again (it is never replaced on its own)", path, errState)
}

// marshalRequest writes a request: the format and the kind, the time, the nonce,
// and the label after its length.
func marshalRequest(r Request) ([]byte, error) {
	if r.Time < 1 || r.Nonce == ([crypto.PairingNonceSize]byte{}) || !crypto.ValidPairingLabel(r.Label) {
		return nil, errors.New("this pairing request is not whole")
	}
	b := []byte{stateFormat, stateRequestKind}
	b = binary.BigEndian.AppendUint64(b, uint64(r.Time)) //nolint:gosec // checked to be 1 or more
	b = append(b, r.Nonce[:]...)
	b = append(b, byte(len(r.Label))) //nolint:gosec // at most 64, checked
	return append(b, r.Label...), nil
}

// parseRequest reads exactly what marshalRequest writes: it takes the fields from
// their places and writes them again, and the file is the request only if that gives
// the same bytes, format and kind byte and label length included. A time that is not
// positive and a label that is not plain text cannot be written, so they cannot be
// read either.
func parseRequest(b []byte) (Request, error) {
	const head = 2 + 8 + crypto.PairingNonceSize
	var r Request
	if len(b) < head+1 {
		return r, errState
	}
	r.Time = int64(binary.BigEndian.Uint64(b[2:10])) //nolint:gosec // a time that wraps is not positive, and is refused when written again
	copy(r.Nonce[:], b[10:head])
	r.Label = string(b[head+1:])
	again, err := marshalRequest(r)
	if err != nil || !bytes.Equal(again, b) {
		return Request{}, errState
	}
	return r, nil
}

// marshalPaired writes what an agent was paired with.
func marshalPaired(p Paired) ([]byte, error) {
	addr, err := NormalizeAddress(p.Address)
	if err != nil || addr != p.Address || p.KeyID.IsZero() || p.ApprovedAt < 1 || p.Owner.IsZero() ||
		len(p.Certificate) == 0 || len(p.Certificate) > maxCertificate {
		return nil, errors.New("this is not whole: the agent was not paired with it")
	}
	if _, err := server.ClientTLSConfig(p.Certificate); err != nil {
		return nil, err
	}
	b := []byte{stateFormat, statePairedKind}
	b = append(b, p.KeyID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(p.ApprovedAt)) //nolint:gosec // checked to be 1 or more
	b = append(b, p.Owner.Bytes()...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Address))) //nolint:gosec // at most maxAddress
	b = append(b, p.Address...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Certificate))) //nolint:gosec // at most maxCertificate
	return append(b, p.Certificate...), nil
}

// parsePaired reads exactly what marshalPaired writes. The fields are taken from
// their places, the owner's key is read as a key, and the whole is written again:
// the file is what the agent was paired with only if that gives the same bytes. So
// an address in a second spelling, a certificate that cannot be trusted, a key id of
// zeros, data after the end and a format or kind byte of another file are all refused,
// and nothing is ever corrected.
func parsePaired(b []byte) (Paired, error) {
	const keyLen = crypto.VerifyingKeySize
	const head = 2 + crypto.AgentKeyIDSize + 8
	var p Paired
	if len(b) < head+keyLen+2 {
		return p, errState
	}
	copy(p.KeyID[:], b[2:2+crypto.AgentKeyIDSize])
	p.ApprovedAt = int64(binary.BigEndian.Uint64(b[2+crypto.AgentKeyIDSize : head])) //nolint:gosec // a time that wraps is not positive, and is refused when written again
	owner, err := crypto.ParseVerifyingKey(b[head : head+keyLen])
	if err != nil {
		return Paired{}, errState
	}
	p.Owner = owner
	addr, rest, ok := lengthPrefixed(b[head+keyLen:])
	if !ok {
		return Paired{}, errState
	}
	cert, _, ok := lengthPrefixed(rest)
	if !ok {
		return Paired{}, errState
	}
	p.Address = string(addr)
	p.Certificate = bytes.Clone(cert)
	again, err := marshalPaired(p)
	if err != nil || !bytes.Equal(again, b) {
		return Paired{}, errState
	}
	return p, nil
}

// lengthPrefixed takes a field that is written after its own length in two bytes.
func lengthPrefixed(b []byte) (field, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, nil, false
	}
	return b[2 : 2+n], b[2+n:], true
}

// NormalizeAddress reads the address of a vault and returns it in the one form the
// agent keeps and signs: https, a host name or an address in lower case, and a port
// if one was given, with nothing else: no user name, no path, no query and no
// fragment. A vault is reached over TLS with the hybrid key exchange and nowhere
// else, so any other scheme is refused.
func NormalizeAddress(s string) (string, error) {
	bad := errors.New("the address of the vault must be like https://vault.example.com:8443, with no user name, path or query, and https is the only scheme")
	if s == "" || len(s) > maxAddress {
		return "", bad
	}
	for _, r := range s {
		if r <= ' ' || r >= 0x7f {
			return "", bad
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "#") {
		return "", bad
	}
	host, port := u.Hostname(), u.Port()
	if host == "" || (port != "" && !validPort(port)) || strings.HasSuffix(u.Host, ":") {
		return "", bad
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
		default:
			return "", bad
		}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return "https://" + host, nil
}

// validPort reports whether s is a port as a plain number of 1 to 65535.
func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

// Store is the agent's pairing state in its folder. The folder is the one that holds
// the agent's keys ([keys.Dir.Path]) and is private: every file is written whole or
// not at all, never over one that is there, and read only when it is a plain file.
type Store struct {
	dir string
}

// files and syncFolder are how the store writes and flushes, which a test replaces
// to make a write fail or to see that the folder is flushed.
var (
	files      privatefs.Ops
	syncFolder = privatefs.SyncFolder
)

// OpenStore opens the agent's folder for its state. It makes the folder if it is
// not there and refuses one that other users can open.
func OpenStore(dir string) (*Store, error) {
	if err := privatefs.EnsureFolder(dir, "the agent's keys and pairing"); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// read reads a state file, and says whether it is there. Anything there that is not
// a plain file of the right size is an error and never "not there".
func (s *Store) read(name string) ([]byte, bool, error) {
	b, err := privatefs.ReadFile(s.path(name), maxStateFile, 0)
	switch {
	case err == nil:
		return b, true, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	}
	return nil, false, err
}

// Paired returns what the agent was paired with, and whether it was.
func (s *Store) Paired() (Paired, bool, error) {
	b, ok, err := s.read(PairedFile)
	if err != nil || !ok {
		return Paired{}, false, err
	}
	p, err := parsePaired(b)
	if err != nil {
		return Paired{}, false, stateError(s.path(PairedFile))
	}
	return p, true, nil
}

// SavePaired keeps what the agent was paired with. It never replaces: an agent is
// paired once, and another vault is another agent in another folder. The error says
// so with [ErrAlreadyPaired].
func (s *Store) SavePaired(p Paired) error {
	b, err := marshalPaired(p)
	if err != nil {
		return err
	}
	return s.write(PairedFile, b, ErrAlreadyPaired)
}

// Pending returns the request that is waiting for an answer, and whether there is one.
func (s *Store) Pending() (Request, bool, error) {
	b, ok, err := s.read(RequestFile)
	if err != nil || !ok {
		return Request{}, false, err
	}
	r, err := parseRequest(b)
	if err != nil {
		return Request{}, false, stateError(s.path(RequestFile))
	}
	return r, true, nil
}

// SavePending writes down the request that is about to be sent. It never replaces
// one: a request that is there is waiting for an answer, and [ErrRequestPending]
// says so.
func (s *Store) SavePending(r Request) error {
	b, err := marshalRequest(r)
	if err != nil {
		return err
	}
	return s.write(RequestFile, b, ErrRequestPending)
}

// ClearPending forgets the request that was waiting: it was answered, or the vault
// no longer has it. Nothing there is nothing to forget.
func (s *Store) ClearPending() error {
	if err := os.Remove(s.path(RequestFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s could not be removed: %w", s.path(RequestFile), err)
	}
	return syncFolder(s.dir)
}

func (s *Store) write(name string, b []byte, exists error) error {
	err := files.WriteNew(s.path(name), b, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return exists
	}
	return err
}

// Errors of the state.
var (
	// ErrAlreadyPaired means the folder holds what an agent was paired with.
	ErrAlreadyPaired = errors.New("this agent is paired already: to pair it with another vault, use another folder for its keys")
	// ErrRequestPending means the folder holds a request that waits for an answer.
	ErrRequestPending = errors.New("a pairing request of this agent is waiting for an answer already: another qcoffer may be asking, or one was stopped")
)
