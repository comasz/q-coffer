package audit

import "fmt"

// Action says what happened. The numbers are signed into the log: never change
// one, never reuse one, only add. An entry whose action this version does not
// know is still checked and shown, as "an action this version does not know".
type Action uint16

// The things that are written to the log.
const (
	ItemCreated Action = 1 // the owner added a secret
	ItemRotated Action = 2 // the owner gave a secret a new value
	ItemRemoved Action = 3 // the owner removed a secret

	AgentPairingStarted Action = 10 // an agent asked to be paired (the actor is the request's id: the agent has no key entry yet)
	AgentPaired         Action = 11 // the owner answered a pairing request (the item is the request's id, which is the agent's key entry once it is approved; refused when the owner said no)
	AgentRevoked        Action = 12 // the owner took an agent's access away

	GrantIssued Action = 20 // the owner gave, changed or ended an agent's access to a secret

	SecretUsedHTTP Action = 30 // an agent's request was sent with a secret
	SecretUsedRun  Action = 31 // a program was run with a secret
	SecretRevealed Action = 32 // an agent was shown a secret's value
	AccessAsked    Action = 33 // an agent asked for approval to use a secret

	VaultLocked   Action = 40 // the vault stopped answering agents
	VaultUnlocked Action = 41 // the owner let it answer again
	DeviceAdded   Action = 42 // the owner added a device
	VaultCreated  Action = 43 // the owner's, the recovery and the break-glass keys were made

	BreakGlassRequested Action = 50 // somebody asked to open a break-glass item
	BreakGlassApproved  Action = 51 // an approver said yes
	BreakGlassCancelled Action = 52 // the owner cancelled during the waiting period
	BreakGlassOpened    Action = 53 // the item was shown, once
	BreakGlassDrill     Action = 54 // a practice run of the whole flow

	ServerStarted Action = 60 // the server began answering
	ServerStopped Action = 61 // the server stopped answering in an orderly way

	// Passkeys: the owner's login. For the first two the entry's item is the id of
	// the passkey, and its actor the owner's key entry.
	OwnerLoggedIn  Action = 70 // the owner logged in with a passkey (or somebody tried to)
	PasskeyAdded   Action = 71 // the owner added a passkey
	PasskeyRemoved Action = 72 // the owner removed a passkey
)

// actionText is what each action says, as a short phrase that follows the name
// of whoever did it. An agent's entry reads "paired", the owner's reads the same
// way, and the screen puts the name in front.
var actionText = map[Action]string{
	ItemCreated:         "added a secret",
	ItemRotated:         "gave a secret a new value",
	ItemRemoved:         "removed a secret",
	AgentPairingStarted: "asked to be paired",
	AgentPaired:         "was paired",
	AgentRevoked:        "had its access taken away",
	GrantIssued:         "had its access to a secret set",
	SecretUsedHTTP:      "used a secret in a request",
	SecretUsedRun:       "used a secret to run a program",
	SecretRevealed:      "was shown the value of a secret",
	AccessAsked:         "asked for approval to use a secret",
	VaultLocked:         "locked the vault",
	VaultUnlocked:       "unlocked the vault",
	DeviceAdded:         "added a device",
	VaultCreated:        "set the vault up",
	BreakGlassRequested: "asked to open a break-glass item",
	BreakGlassApproved:  "approved opening a break-glass item",
	BreakGlassCancelled: "cancelled opening a break-glass item",
	BreakGlassOpened:    "opened a break-glass item",
	BreakGlassDrill:     "ran a break-glass drill",
	ServerStarted:       "started",
	ServerStopped:       "stopped",
	OwnerLoggedIn:       "logged in with a passkey",
	PasskeyAdded:        "added a passkey",
	PasskeyRemoved:      "removed a passkey",
}

// Known reports whether this version knows the action.
func (a Action) Known() bool { _, ok := actionText[a]; return ok }

// String says what the action is, in plain words. It never includes a name or a
// value: the log holds neither.
func (a Action) String() string {
	if s, ok := actionText[a]; ok {
		return s
	}
	return fmt.Sprintf("did something this version does not know (action %d)", uint16(a))
}

// Result says how it ended. As with actions, the numbers are signed: only add.
type Result uint8

// How an action can end.
const (
	OK        Result = 1 // it was done
	Denied    Result = 2 // a rule said no: no grant, an expired one, another host, a locked vault
	Failed    Result = 3 // it was allowed but did not work
	Cancelled Result = 4 // somebody called it off, or the time ran out
)

var resultText = map[Result]string{
	OK:        "done",
	Denied:    "refused",
	Failed:    "failed",
	Cancelled: "cancelled",
}

// Known reports whether this version knows the result.
func (r Result) Known() bool { _, ok := resultText[r]; return ok }

// String says how it ended, in plain words.
func (r Result) String() string {
	if s, ok := resultText[r]; ok {
		return s
	}
	return fmt.Sprintf("ended in a way this version does not know (result %d)", uint8(r))
}
