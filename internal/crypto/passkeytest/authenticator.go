// Package passkeytest is a pretend phone for tests: an authenticator that makes
// passkeys and answers logins the way the WebAuthn standard says a real one does,
// with the bytes a browser would pass on. Only tests import it.
//
// It is written from the standard and shares no code with go-webauthn, the library
// the vault checks its answers with, so a test that passes shows that the two
// agree on the standard and not merely on each other. It makes passkeys with the
// post-quantum ML-DSA-65 and with EdDSA, the two kinds that Go's standard library
// can make without the classical curves that q-coffer's own code does not import.
//
// Everything it makes is random and thrown away with the test. Its zero value is
// an authenticator that behaves: it has a few fields that make it misbehave in
// the ways a test needs to see refused.
package passkeytest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Algorithm is the kind of key an authenticator makes.
type Algorithm int

// The kinds of key. The zero value is the post-quantum one.
const (
	MLDSA65 Algorithm = iota // COSE algorithm -49, key type AKP
	EdDSA                    // COSE algorithm -8, key type OKP, curve Ed25519
)

// COSE algorithm numbers.
const (
	coseMLDSA65 = -49
	coseEdDSA   = -8
)

// The errors a browser gives the page when the authenticator cannot do what it
// was asked.
var (
	ErrNoAlgorithm = errors.New("the authenticator cannot make a key of any kind the page allows")
	ErrExcluded    = errors.New("the authenticator already holds a passkey from the exclude list")
	ErrNoPasskey   = errors.New("the authenticator holds no passkey for this site")
)

// Authenticator is one device with its passkeys.
type Authenticator struct {
	// Origin is the web address the browser says the page is at, such as
	// https://localhost:8443.
	Origin string
	// Algorithm is the kind of key it makes.
	Algorithm Algorithm

	// The fields below make it misbehave. The zero values are the good ones.

	// NoUserVerification and NoUserPresence leave the UV and UP flags off, as an
	// authenticator that never asked the person, or a script, does.
	NoUserVerification bool
	NoUserPresence     bool
	// NoCounter keeps the use counter at 0, as passkeys that a cloud account keeps.
	NoCounter bool
	// BackupEligible and BackupState are the flags of a passkey that may be, and
	// has been, copied to the account's other devices.
	BackupEligible, BackupState bool
	// RPID, if set, is the relying party id the authenticator hashes, whatever the
	// page asked for.
	RPID string
	// OtherChallenge signs another challenge than the one the page was given.
	OtherChallenge bool
	// BadSignature flips a bit of every signature.
	BadSignature bool
	// UserHandle, if set, is answered at login instead of the one the passkey was
	// made for; NoUserHandle leaves it out.
	UserHandle   []byte
	NoUserHandle bool
	// AttestationFormat is "none" (the zero value) or "packed", which carries a
	// self attestation that the vault must not accept.
	AttestationFormat string
	// Selected is the credential id to answer a login with when there is a choice;
	// otherwise the first passkey for the site is used.
	Selected []byte
	// WrongType writes "webauthn.get" into a registration and the other way round.
	WrongType bool
	// CrossOrigin says in the client data that the page was inside another page.
	CrossOrigin bool
	// IgnoreParams makes a key of its own kind whether or not the page's list of
	// algorithms names it, as a device that does not read the list.
	IgnoreParams bool
	// IgnoreExclude makes a passkey although the page's exclude list names one the
	// device holds, as a device that does not read the list; FixedCredentialID
	// gives every passkey it makes that id (a broken device).
	IgnoreExclude     bool
	FixedCredentialID []byte
	// StartCounter is the use counter a new passkey starts at (most devices
	// start at 0, some at a number of their own).
	StartCounter uint32

	creds []*credential
}

type credential struct {
	id         []byte
	rpID       string
	userHandle []byte
	alg        Algorithm
	edKey      ed25519.PrivateKey
	mlKey      *mldsa.PrivateKey
	cose       []byte
	counter    uint32
}

// Credentials returns the credential id of every passkey the device holds, oldest
// first.
func (a *Authenticator) Credentials() [][]byte {
	out := make([][]byte, len(a.creds))
	for i, c := range a.creds {
		out[i] = append([]byte(nil), c.id...)
	}
	return out
}

// SetCounter sets the use counter of a passkey, as another device that holds a
// copy of it would have moved it.
func (a *Authenticator) SetCounter(credentialID []byte, n uint32) error {
	c := a.find(credentialID)
	if c == nil {
		return ErrNoPasskey
	}
	c.counter = n
	return nil
}

// Clone returns another device that holds copies of the same passkeys: the same
// keys and, from now on, counters of its own. It is how a stolen or copied key
// shows itself.
func (a *Authenticator) Clone() *Authenticator {
	b := *a
	b.creds = make([]*credential, len(a.creds))
	for i, c := range a.creds {
		cp := *c
		b.creds[i] = &cp
	}
	return &b
}

func (a *Authenticator) find(id []byte) *credential {
	for _, c := range a.creds {
		if string(c.id) == string(id) {
			return c
		}
	}
	return nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// creationOptions is what a page passes to navigator.credentials.create, as the
// vault writes it.
type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Params []struct {
			Type string `json:"type"`
			Alg  int    `json:"alg"`
		} `json:"pubKeyCredParams"`
		Exclude []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
		Selection struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
		Attestation string `json:"attestation"`
	} `json:"publicKey"`
}

// requestOptions is what a page passes to navigator.credentials.get.
type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		Allow     []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
		UserVerification string `json:"userVerification"`
	} `json:"publicKey"`
}

// Create makes a passkey for the options the vault gave (the JSON of
// navigator.credentials.create's argument) and returns what the browser hands
// back to the page, as JSON.
func (a *Authenticator) Create(options []byte) ([]byte, error) {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("the options are not JSON: %w", err)
	}
	p := o.PublicKey
	for _, x := range p.Exclude {
		id, err := unb64(x.ID)
		if err != nil {
			return nil, err
		}
		for _, c := range a.creds {
			if c.rpID == p.RP.ID && string(c.id) == string(id) && !a.IgnoreExclude {
				return nil, ErrExcluded
			}
		}
	}
	var alg Algorithm
	var cose int
	switch a.Algorithm {
	case MLDSA65:
		alg, cose = MLDSA65, coseMLDSA65
	default:
		alg, cose = EdDSA, coseEdDSA
	}
	var allowed bool
	for _, x := range p.Params {
		allowed = allowed || (x.Type == "public-key" && x.Alg == cose)
	}
	if !allowed && !a.IgnoreParams {
		return nil, ErrNoAlgorithm
	}
	user, err := unb64(p.User.ID)
	if err != nil || len(user) == 0 {
		return nil, errors.New("the options have no user handle")
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if a.FixedCredentialID != nil {
		id = append([]byte(nil), a.FixedCredentialID...)
	}
	c := &credential{id: id, rpID: p.RP.ID, userHandle: user, alg: alg, counter: a.StartCounter}
	switch alg {
	case MLDSA65:
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, err
		}
		c.mlKey = k
		// COSE_Key for an AKP key: {1: 7 (AKP), 3: -49, -1: public key}
		c.cose = cbor(cMap(3), cInt(1), cInt(7), cInt(3), cInt(coseMLDSA65), cInt(-1), cBytes(k.PublicKey().Bytes()))
	default:
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		c.edKey = k
		// COSE_Key for an Ed25519 key: {1: 1 (OKP), 3: -8, -1: 6 (Ed25519), -2: x}
		c.cose = cbor(cMap(4), cInt(1), cInt(1), cInt(3), cInt(coseEdDSA), cInt(-1), cInt(6), cInt(-2), cBytes(k.Public().(ed25519.PublicKey)))
	}
	rpID := p.RP.ID
	if a.RPID != "" {
		rpID = a.RPID
	}
	data := a.authData(rpID, c.counter, c)
	clientData := a.clientData("webauthn.create", p.Challenge)
	var stmt []byte
	format := "none"
	switch a.AttestationFormat {
	case "", "none":
		stmt = cbor(cMap(0))
	case "packed":
		format = "packed"
		hash := sha256.Sum256(clientData)
		sig, err := c.sign(append(append([]byte(nil), data...), hash[:]...), false)
		if err != nil {
			return nil, err
		}
		stmt = cbor(cMap(2), cText("alg"), cInt(int64(cose)), cText("sig"), cBytes(sig))
	default:
		return nil, errors.New("the pretend phone makes no such attestation")
	}
	object := cbor(cMap(3), cText("fmt"), cText(format), cText("attStmt"), stmt, cText("authData"), cBytes(data))
	a.creds = append(a.creds, c)

	type response struct {
		ClientDataJSON     string   `json:"clientDataJSON"`
		AttestationObject  string   `json:"attestationObject"`
		AuthenticatorData  string   `json:"authenticatorData"`
		Transports         []string `json:"transports"`
		PublicKeyAlgorithm int      `json:"publicKeyAlgorithm"`
	}
	out := struct {
		ID                      string            `json:"id"`
		RawID                   string            `json:"rawId"`
		Type                    string            `json:"type"`
		AuthenticatorAttachment string            `json:"authenticatorAttachment"`
		Response                response          `json:"response"`
		ClientExtensionResults  map[string]string `json:"clientExtensionResults"`
	}{
		ID: b64(id), RawID: b64(id), Type: "public-key", AuthenticatorAttachment: "platform",
		Response: response{
			ClientDataJSON: b64(clientData), AttestationObject: b64(object), AuthenticatorData: b64(data),
			Transports: []string{"internal"}, PublicKeyAlgorithm: cose,
		},
		ClientExtensionResults: map[string]string{},
	}
	return json.Marshal(out)
}

// Get answers a login for the options the vault gave (the JSON of
// navigator.credentials.get's argument) and returns what the browser hands back
// to the page, as JSON.
func (a *Authenticator) Get(options []byte) ([]byte, error) {
	var o requestOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("the options are not JSON: %w", err)
	}
	p := o.PublicKey
	var c *credential
	for _, x := range a.creds {
		if x.rpID != p.RPID || (a.Selected != nil && string(x.id) != string(a.Selected)) {
			continue
		}
		if len(p.Allow) > 0 {
			var listed bool
			for _, l := range p.Allow {
				id, err := unb64(l.ID)
				listed = listed || (err == nil && string(id) == string(x.id))
			}
			if !listed {
				continue
			}
		}
		c = x
		break
	}
	if c == nil {
		return nil, ErrNoPasskey
	}
	if !a.NoCounter {
		c.counter++
	}
	rpID := p.RPID
	if a.RPID != "" {
		rpID = a.RPID
	}
	data := a.authData(rpID, c.counter, nil)
	challenge := p.Challenge
	clientData := a.clientData("webauthn.get", challenge)
	hash := sha256.Sum256(clientData)
	sig, err := c.sign(append(append([]byte(nil), data...), hash[:]...), a.BadSignature)
	if err != nil {
		return nil, err
	}
	handle := c.userHandle
	if a.UserHandle != nil {
		handle = a.UserHandle
	}
	type response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle,omitempty"`
	}
	r := response{ClientDataJSON: b64(clientData), AuthenticatorData: b64(data), Signature: b64(sig)}
	if !a.NoUserHandle {
		r.UserHandle = b64(handle)
	}
	out := struct {
		ID                      string            `json:"id"`
		RawID                   string            `json:"rawId"`
		Type                    string            `json:"type"`
		AuthenticatorAttachment string            `json:"authenticatorAttachment"`
		Response                response          `json:"response"`
		ClientExtensionResults  map[string]string `json:"clientExtensionResults"`
	}{
		ID: b64(c.id), RawID: b64(c.id), Type: "public-key", AuthenticatorAttachment: "platform",
		Response: r, ClientExtensionResults: map[string]string{},
	}
	return json.Marshal(out)
}

// clientData is the JSON the browser writes about the page and the challenge. The
// challenge is the text the page was given: it is already base64url.
func (a *Authenticator) clientData(kind, challenge string) []byte {
	if a.WrongType {
		if kind == "webauthn.get" {
			kind = "webauthn.create"
		} else {
			kind = "webauthn.get"
		}
	}
	if a.OtherChallenge {
		raw, _ := unb64(challenge)
		if len(raw) > 0 {
			raw[0] ^= 1
		}
		challenge = b64(raw)
	}
	b, _ := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, challenge, a.Origin, a.CrossOrigin})
	return b
}

// authData is the authenticator data of the standard: the hash of the relying
// party id, the flags, the counter and, at registration, the new passkey.
func (a *Authenticator) authData(rpID string, counter uint32, attested *credential) []byte {
	hash := sha256.Sum256([]byte(rpID))
	var flags byte
	if !a.NoUserPresence {
		flags |= 0x01
	}
	if !a.NoUserVerification {
		flags |= 0x04
	}
	if a.BackupEligible {
		flags |= 0x08
	}
	if a.BackupState {
		flags |= 0x10
	}
	if attested != nil {
		flags |= 0x40
	}
	out := append([]byte(nil), hash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, counter)
	if attested != nil {
		out = append(out, make([]byte, 16)...)                             // the model of the device is not told (attestation none)
		out = binary.BigEndian.AppendUint16(out, uint16(len(attested.id))) //nolint:gosec // a credential id has 32 bytes here
		out = append(out, attested.id...)
		out = append(out, attested.cose...)
	}
	return out
}

func (c *credential) sign(msg []byte, bad bool) ([]byte, error) {
	var sig []byte
	switch c.alg {
	case MLDSA65:
		var err error
		sig, err = c.mlKey.Sign(nil, msg, &mldsa.Options{})
		if err != nil {
			return nil, err
		}
	default:
		sig = ed25519.Sign(c.edKey, msg)
	}
	if bad {
		sig[len(sig)/2] ^= 1
	}
	return sig, nil
}

// A tiny CBOR writer for the few shapes the standard uses: unsigned and negative
// integers, byte strings, text strings and maps.

type cborItem []byte

func cbor(items ...cborItem) []byte {
	var out []byte
	for _, i := range items {
		out = append(out, i...)
	}
	return out
}

func head(major byte, n uint64) cborItem {
	switch {
	case n < 24:
		return cborItem{major<<5 | byte(n)}
	case n < 1<<8:
		return cborItem{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16(cborItem{major<<5 | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32(cborItem{major<<5 | 26}, uint32(n)) //nolint:gosec // nothing here is longer than 64 KiB
	}
}

func cInt(n int64) cborItem {
	if n >= 0 {
		return head(0, uint64(n))
	}
	return head(1, uint64(-1-n))
}

func cBytes(b []byte) cborItem { return append(head(2, uint64(len(b))), b...) }
func cText(s string) cborItem  { return append(head(3, uint64(len(s))), s...) }
func cMap(n int) cborItem      { return head(5, uint64(n)) } //nolint:gosec // n is a small count written in this file
