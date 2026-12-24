package audit

import (
	"regexp"
	"strings"
	"testing"
)

// The numbers of actions and results are signed into every entry that was ever
// written, so they must never change. This table is the promise: a change here
// is a decision that has to be made on purpose.
var pinnedActions = map[Action]string{
	1: "ItemCreated", 2: "ItemRotated", 3: "ItemRemoved",
	10: "AgentPairingStarted", 11: "AgentPaired", 12: "AgentRevoked",
	20: "GrantIssued",
	30: "SecretUsedHTTP", 31: "SecretUsedRun", 32: "SecretRevealed", 33: "AccessAsked",
	40: "VaultLocked", 41: "VaultUnlocked", 42: "DeviceAdded", 43: "VaultCreated",
	50: "BreakGlassRequested", 51: "BreakGlassApproved", 52: "BreakGlassCancelled", 53: "BreakGlassOpened", 54: "BreakGlassDrill",
	60: "ServerStarted", 61: "ServerStopped",
	70: "OwnerLoggedIn", 71: "PasskeyAdded", 72: "PasskeyRemoved",
}

func TestActionNumbersAreNeverReused(t *testing.T) {
	consts := map[Action]string{
		ItemCreated: "ItemCreated", ItemRotated: "ItemRotated", ItemRemoved: "ItemRemoved",
		AgentPairingStarted: "AgentPairingStarted", AgentPaired: "AgentPaired", AgentRevoked: "AgentRevoked",
		GrantIssued:    "GrantIssued",
		SecretUsedHTTP: "SecretUsedHTTP", SecretUsedRun: "SecretUsedRun", SecretRevealed: "SecretRevealed", AccessAsked: "AccessAsked",
		VaultLocked: "VaultLocked", VaultUnlocked: "VaultUnlocked", DeviceAdded: "DeviceAdded", VaultCreated: "VaultCreated",
		BreakGlassRequested: "BreakGlassRequested", BreakGlassApproved: "BreakGlassApproved",
		BreakGlassCancelled: "BreakGlassCancelled", BreakGlassOpened: "BreakGlassOpened", BreakGlassDrill: "BreakGlassDrill",
		ServerStarted: "ServerStarted", ServerStopped: "ServerStopped",
		OwnerLoggedIn: "OwnerLoggedIn", PasskeyAdded: "PasskeyAdded", PasskeyRemoved: "PasskeyRemoved",
	}
	if len(consts) != len(pinnedActions) {
		t.Fatalf("%d actions in the code, %d pinned: two share a number, or one is not pinned", len(consts), len(pinnedActions))
	}
	for a, name := range pinnedActions {
		if consts[a] != name {
			t.Errorf("action %d is %q in the code, and was pinned as %q", a, consts[a], name)
		}
		if !a.Known() {
			t.Errorf("action %d (%s) has no text", a, name)
		}
	}
	if len(actionText) != len(pinnedActions) {
		t.Errorf("%d texts for %d actions", len(actionText), len(pinnedActions))
	}
}

func TestResultNumbersAreNeverReused(t *testing.T) {
	want := map[Result]string{OK: "done", Denied: "refused", Failed: "failed", Cancelled: "cancelled"}
	if len(want) != 4 || OK != 1 || Denied != 2 || Failed != 3 || Cancelled != 4 {
		t.Fatal("the results were renumbered")
	}
	for r, text := range want {
		if r.String() != text || !r.Known() {
			t.Errorf("result %d says %q", r, r.String())
		}
	}
	if len(resultText) != len(want) {
		t.Errorf("%d texts for %d results", len(resultText), len(want))
	}
}

func TestUnknownActionsAndResultsAreStillShown(t *testing.T) {
	if Action(0).Known() || Action(9999).Known() || Result(0).Known() || Result(99).Known() {
		t.Fatal("something unknown is known")
	}
	if got := Action(9999).String(); !strings.Contains(got, "9999") || !strings.Contains(got, "does not know") {
		t.Errorf("unknown action: %q", got)
	}
	if got := Result(99).String(); !strings.Contains(got, "99") || !strings.Contains(got, "does not know") {
		t.Errorf("unknown result: %q", got)
	}
}

// The words of the log are plain: no jargon, no placeholders, nothing that looks
// like a name or a value.
func TestTheWordsAreForTheOwner(t *testing.T) {
	plain := regexp.MustCompile(`^[a-z][a-z -]+[a-z]$`)
	for a, text := range actionText {
		if !plain.MatchString(text) {
			t.Errorf("action %d: %q is not a short plain phrase", a, text)
		}
		for _, jargon := range []string{"ML-DSA", "KEM", "age", "hash", "signature", "ciphertext", "nonce"} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(jargon)) && jargon != "age" {
				t.Errorf("action %d: %q uses %q", a, text, jargon)
			}
		}
	}
	for r, text := range resultText {
		if !plain.MatchString(text) {
			t.Errorf("result %d: %q", r, text)
		}
	}
}
