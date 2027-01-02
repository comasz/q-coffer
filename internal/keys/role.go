package keys

import (
	"errors"
	"fmt"
)

// role says whose private keys a [Dir] holds. The owner's keys and an agent's keys
// are the same two keys (an age hybrid identity and an ML-DSA-65 signing key) kept
// the same way, in the same file formats, and a role is only what tells them
// apart: the names of the files, the name of the keychain entry that wraps them,
// and the words of the messages. The separation is on purpose. A wrapped file is
// opened with the entry that its own role's name gives, so a wrapped file of one
// role that is put in the place of the other's finds no entry and does not open:
// an agent's helper can never be handed the owner's keys, or the other way round,
// by copying a file.
type role struct {
	// wrapped, identity and signing are the names of the three files a folder can
	// hold: the one wrapped file, or the two plain ones.
	wrapped, identity, signing string
	// account is the start of the keychain account of the key that wraps the keys;
	// the id of the key follows it.
	account string
	// noun says what the folder holds, in messages: "the owner's keys".
	noun string
	// kind is the word for whose keys they are, in messages that name a file: the
	// "owner" of "an owner identity".
	kind string

	// The errors that say what is wrong with a folder of this role.
	errExists, errBothKinds, errNoKeychain, errDeviceKeyMissing error
}

// ownerRole is the role of the owner's folder. Its errors are the exported ones the
// owner's commands already test for.
var ownerRole = &role{
	wrapped: OwnerWrappedFile, identity: OwnerIdentityFile, signing: OwnerSigningFile,
	account: "owner-keys-", noun: "the owner's keys", kind: "owner",
	errExists: ErrKeysExist, errBothKinds: ErrBothKinds, errNoKeychain: ErrNoKeychain, errDeviceKeyMissing: ErrDeviceKeyMissing,
}

// The files that hold an agent's private keys, named as the owner's are, with the
// agent's own names so that a folder or a backup that holds both says which is which.
const (
	// AgentWrappedFile is the one file that holds an agent's private keys when they
	// are wrapped with a key in the keychain: the same file as [OwnerWrappedFile],
	// with another name, and another account for the key that wraps it.
	AgentWrappedFile = "agent-keys.wrapped"
	// AgentIdentityFile holds the age identity that opens what is sealed to the agent,
	// as an age identity file.
	AgentIdentityFile = "agent-identity.key"
	// AgentSigningFile holds the seed of the agent's ML-DSA-65 key (34 bytes).
	AgentSigningFile = "agent-signing.key"
)

// Errors of an agent's folder, the same as the owner's with the agent's words.
var (
	// ErrAgentKeysExist means the folder already holds an agent's keys. They are
	// never replaced: the owner's approval names them.
	ErrAgentKeysExist = errors.New("this folder already holds an agent's keys, so none were made: they are the ones the owner approved, or is asked to approve. To pair another agent, give another folder. If you are sure that nothing uses these keys, remove the key files yourself")
	// ErrAgentNoKeychain means the agent's keys in the folder are wrapped and the
	// program was not given a keychain to open them with.
	ErrAgentNoKeychain = errors.New("the agent's keys in this folder are wrapped with a key in this computer's keychain, and no keychain was given to open them with")
	// ErrAgentDeviceKeyMissing means the keychain does not have the key that wraps
	// the agent's keys. It is not made again: a new key would not open the old file.
	ErrAgentDeviceKeyMissing = errors.New("the key that wraps the agent's keys is not in this computer's keychain. It was removed or the keychain was reset, or this folder was copied here from another computer, and without it the keys in this folder cannot be opened. The agent has to be paired again, in a new folder, and the owner can revoke this one")
	// ErrAgentBothKinds means the folder holds the agent's keys twice, wrapped and
	// in plain files.
	ErrAgentBothKinds = errors.New("this folder holds the agent's keys twice, wrapped with the keychain and in plain files, and nothing can say which are the agent's: nothing is used or removed. Move the files that are not the agent's out of the folder")
)

// agentRole is the role of an agent's folder.
var agentRole = &role{
	wrapped: AgentWrappedFile, identity: AgentIdentityFile, signing: AgentSigningFile,
	account: "agent-keys-", noun: "the agent's keys", kind: "agent",
	errExists: ErrAgentKeysExist, errBothKinds: ErrAgentBothKinds, errNoKeychain: ErrAgentNoKeychain, errDeviceKeyMissing: ErrAgentDeviceKeyMissing,
}

// plain are the two plain files of a role.
func (r *role) plain() []string { return []string{r.identity, r.signing} }

// wrongRole is the error of a call that was made on a folder of the other role,
// which is a mistake in the program and is refused rather than guessed at.
func (d *Dir) wrongRole(call string, want *role) error {
	return fmt.Errorf("%s is for the folder of %s, and this is the folder of %s", call, want.noun, d.role.noun)
}
