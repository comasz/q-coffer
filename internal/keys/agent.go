package keys

import (
	"context"
	"errors"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

// Agent is an agent's private keys: the age identity that opens what the owner
// seals to the agent, and the ML-DSA-65 key that signs its pairing request and
// every request it makes to the vault. They are the same two keys as the owner's,
// made and kept the same way; only the folder they live in, and the names in it,
// differ (see [OpenAgentDir]).
type Agent struct {
	// Identity is the age hybrid identity and Signing the signing key. Neither is
	// ever written to a log, an error or the vault.
	Identity *crypto.Identity
	Signing  *crypto.SigningKey
}

// NewAgent makes an agent's two keys.
func NewAgent() (*Agent, error) {
	p, err := NewOwner()
	if err != nil {
		return nil, err
	}
	return &Agent{Identity: p.Identity, Signing: p.Signing}, nil
}

// Recipient is the public half of the age identity.
func (a *Agent) Recipient() crypto.Recipient { return a.Identity.Recipient() }

// VerifyingKey is the public half of the signing key.
func (a *Agent) VerifyingKey() crypto.VerifyingKey { return a.Signing.VerifyingKey() }

// Destroy ends all use of both keys.
func (a *Agent) Destroy() {
	if a != nil {
		a.Identity.Destroy()
		a.Signing.Destroy()
	}
}

// pair is the same two keys as the type the folder code works with. It shares the
// keys and copies nothing, so destroying either destroys both.
func (a *Agent) pair() *Owner { return &Owner{Identity: a.Identity, Signing: a.Signing} }

// OpenAgentDir is [OpenDir] for the folder of an agent's keys: it makes the folder
// if it is not there, or checks that the one that is there can be used, and writes
// no key. The keys are kept as the owner's are, and under the same settings (see
// [WithKeychain]): one file wrapped with a key in the keychain, or two plain files on
// a computer with no keychain at all. The names of the files and of the keychain
// entry are the agent's own, so the folder of an agent and the folder of an owner
// can never be mistaken for each other.
func OpenAgentDir(path string, opts ...DirOption) (*Dir, error) {
	return openDir(path, agentRole, opts)
}

// HasAgent reports whether any file of an agent's keys is there, whatever it holds.
func (d *Dir) HasAgent() (bool, error) {
	if d.role != agentRole {
		return false, d.wrongRole("HasAgent", agentRole)
	}
	return d.has()
}

// SaveAgent writes the agent's keys, as [Dir.SaveOwner] writes the owner's: in the
// keychain's wrapping, or in plain files, or in the keychain's wrapping when there
// is one and in plain files when there is none at all, whole or not at all and never
// over keys that are there ([ErrAgentKeysExist]). It says which way it kept them.
// created is written into a plain identity file as a comment.
func (d *Dir) SaveAgent(ctx context.Context, a *Agent, created time.Time) (Protection, error) {
	if d.role != agentRole {
		return NotKept, d.wrongRole("SaveAgent", agentRole)
	}
	if a == nil {
		return NotKept, errors.New("there are no agent keys to save")
	}
	return d.save(ctx, a.pair(), created)
}

// LoadAgent reads the agent's keys, from whichever of the two kinds the folder
// holds, as [Dir.LoadOwner] reads the owner's. Anything that is not exactly what
// SaveAgent writes is an error that says which file, and nothing is repaired or
// replaced.
func (d *Dir) LoadAgent(ctx context.Context) (*Agent, error) {
	if d.role != agentRole {
		return nil, d.wrongRole("LoadAgent", agentRole)
	}
	p, err := d.load(ctx)
	if err != nil {
		return nil, err
	}
	return &Agent{Identity: p.Identity, Signing: p.Signing}, nil
}

// RemoveAgent removes the agent's key files and the entry in the keychain that
// holds the key that wrapped them. It is for taking back what a pairing that did
// not finish had just made, and for nothing else.
func (d *Dir) RemoveAgent(ctx context.Context) error {
	if d.role != agentRole {
		return d.wrongRole("RemoveAgent", agentRole)
	}
	return d.remove(ctx)
}
