package vault

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/settings"
)

// SignedGrant is a grant and the owner's signature on it, as they are stored
// and sent around. Nobody but the owner's device makes one (see [IssueGrant]),
// and nobody uses one without [Checker.Authorize].
type SignedGrant struct {
	Grant     crypto.Grant
	Signature []byte
}

// GrantPolicy is what the settings say about grants.
type GrantPolicy struct {
	// DefaultExpiry is the lifetime of a grant whose owner did not choose one.
	DefaultExpiry time.Duration
	// MaxExpiry is the longest lifetime the owner can choose, "no expiry"
	// apart. It limits what a device makes, not what it accepts: a grant the
	// owner made under an older, looser setting stays good.
	MaxExpiry time.Duration
	// MaxHosts and MaxCommands are the most hosts and programs a grant may name.
	MaxHosts, MaxCommands int
}

// PolicyFrom takes the grant rules out of the settings.
func PolicyFrom(s settings.Settings) GrantPolicy {
	return GrantPolicy{
		DefaultExpiry: s.Grants.DefaultExpiry.D(),
		MaxExpiry:     s.Grants.MaxExpiry.D(),
		MaxHosts:      s.Grants.MaxHosts,
		MaxCommands:   s.Grants.MaxCommands,
	}
}

// Errors from making a grant. They say what the owner should change, and hold
// none of the data they are about.
var (
	// ErrBadGrantRequest means the request for a grant cannot be made into one.
	ErrBadGrantRequest = errors.New("this grant cannot be made")
	// ErrTooLong means the lifetime asked for is longer than the settings allow.
	ErrTooLong = errors.New("this grant would last longer than the settings allow: choose a shorter time, or \"no expiry\" on purpose")
	// ErrTooMany means more hosts or programs were named than the settings allow.
	ErrTooMany = errors.New("this grant names more hosts or programs than the settings allow")
)

// GrantSpec is what the owner asks for when they give an agent access to an item.
type GrantSpec struct {
	// Agent is the agent's verifying key. The grant belongs to whoever holds the
	// private key.
	Agent crypto.VerifyingKey
	// ItemID is the item.
	ItemID [crypto.ItemIDSize]byte
	// Serial is the number of this grant for this agent and item: one more than
	// the highest the owner's device has made for the pair, or 1 for the first.
	Serial uint64
	// Hosts and Commands are what the secret may be sent to, and given to. Host
	// names are lower-cased and repeats are dropped; nothing is added.
	Hosts, Commands []string
	// Reveal and AskEveryTime are off unless the owner turned them on.
	Reveal, AskEveryTime bool
	// Lifetime is how long the grant lasts, in whole seconds. Zero means the
	// default of the settings.
	Lifetime time.Duration
	// NoExpiry makes a grant that never ends. It is a choice of its own: it
	// cannot be combined with a lifetime, and a lifetime of zero never means it.
	NoExpiry bool
}

// IssueGrant makes and signs a grant for the owner. It runs on the owner's
// device, where the owner's signing key is, and only there: the server has no
// such key, and an agent's key makes a signature that the owner's key does not
// accept. It applies the policy (the default lifetime, the longest lifetime, the
// most hosts and programs), puts the hosts and programs in the order a grant
// needs, and refuses anything the signed format would refuse, saying which
// entry is wrong.
//
// now is when the grant is issued. IssueGrant does not look at an earlier
// grant: the caller picks the serial, and the store that keeps grants must see
// that it only goes up.
func IssueGrant(owner *crypto.SigningKey, spec GrantSpec, now time.Time, policy GrantPolicy) (SignedGrant, error) {
	agent, err := crypto.AgentKeyHash(spec.Agent)
	if err != nil {
		return SignedGrant{}, fmt.Errorf("%w: it needs the agent's key", ErrBadGrantRequest)
	}
	g := crypto.Grant{
		ItemID: spec.ItemID, Agent: agent, Serial: spec.Serial, IssuedAt: now.Unix(),
		Reveal: spec.Reveal, AskEveryTime: spec.AskEveryTime, NoExpiry: spec.NoExpiry,
	}
	switch {
	case spec.Lifetime < 0 || (spec.NoExpiry && spec.Lifetime != 0):
		return SignedGrant{}, fmt.Errorf("%w: a lifetime and \"no expiry\" cannot both be set", ErrBadGrantRequest)
	case spec.NoExpiry:
		g.ExpiresAt = 0
	default:
		life := spec.Lifetime
		if life == 0 {
			life = policy.DefaultExpiry
		}
		if life < time.Second {
			return SignedGrant{}, fmt.Errorf("%w: it must last at least a second", ErrBadGrantRequest)
		}
		if life > policy.MaxExpiry {
			return SignedGrant{}, ErrTooLong
		}
		g.ExpiresAt = g.IssuedAt + int64(life/time.Second)
	}

	hosts := make([]string, 0, len(spec.Hosts))
	for _, h := range spec.Hosts {
		h = asciiLower(h)
		if !crypto.ValidGrantHost(h) {
			return SignedGrant{}, fmt.Errorf("%w: a host must be a plain host name such as api.example.com, with no https://, port, path or wildcard", ErrBadGrantRequest)
		}
		hosts = append(hosts, h)
	}
	commands := make([]string, 0, len(spec.Commands))
	for _, c := range spec.Commands {
		if !crypto.ValidGrantCommand(c) {
			return SignedGrant{}, fmt.Errorf("%w: a program must be a bare name such as gh or a full path such as /usr/bin/gh", ErrBadGrantRequest)
		}
		commands = append(commands, c)
	}
	g.Hosts, g.Commands = sortedUnique(hosts), sortedUnique(commands)
	if len(g.Hosts) > policy.MaxHosts || len(g.Commands) > policy.MaxCommands {
		return SignedGrant{}, ErrTooMany
	}

	sig, err := crypto.SignGrant(owner, g)
	if err != nil {
		if errors.Is(err, crypto.ErrBadGrant) {
			return SignedGrant{}, fmt.Errorf("%w: it needs an item, a serial from 1 and an agent", ErrBadGrantRequest)
		}
		return SignedGrant{}, err
	}
	return SignedGrant{Grant: g, Signature: sig}, nil
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// asciiLower lower-cases the letters A to Z and nothing else. The general
// lower-casing of Unicode would turn the Kelvin sign into a plain "k", and then
// a host that is not api.example.com could pass for it.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// UseKind is the way an agent wants to use a secret.
type UseKind uint8

// The ways to use a secret (see the agent access spec). The zero UseKind is not
// one of them, so a request that never said which way is refused.
const (
	// UseHTTP is an HTTPS request with the secret added (Use.Host).
	UseHTTP UseKind = iota + 1
	// UseRun is a program started with the secret in its environment
	// (Use.Command).
	UseRun
	// UseReveal is the agent reading the value itself.
	UseReveal
)

// Use is what an agent asks to do with a secret.
type Use struct {
	Kind UseKind
	// Host is the host name of the URL, as the HTTP client will connect to it:
	// no scheme, no port. Only for UseHTTP.
	Host string
	// Command is the program as it will be started. Only for UseRun.
	Command string
}

// Refusals from [Checker.Authorize], besides the errors of [crypto.VerifyGrant]
// (which it wraps, so errors.Is finds them).
var (
	// ErrWrongAgent means the grant was made for another agent.
	ErrWrongAgent = errors.New("this grant was made for another agent")
	// ErrWrongItem means the grant was made for another secret.
	ErrWrongItem = errors.New("this grant was made for another secret")
	// ErrSuperseded means the owner made a newer grant for this agent and
	// secret, so this one is not to be used, even though it is genuine.
	ErrSuperseded = errors.New("the owner has made a newer grant for this agent and secret, so this older one is not used")
	// ErrHostNotAllowed means the grant does not allow sending the secret to
	// this host.
	ErrHostNotAllowed = errors.New("this grant does not allow sending the secret to that host")
	// ErrCommandNotAllowed means the grant does not allow giving the secret to
	// this program.
	ErrCommandNotAllowed = errors.New("this grant does not allow giving the secret to that program")
	// ErrRevealNotAllowed means the owner has not allowed this agent to read
	// the value.
	ErrRevealNotAllowed = errors.New("this grant does not let the agent read the value: it can only use it")
	// ErrUnknownUse means the request does not say a way to use the secret that
	// q-coffer knows.
	ErrUnknownUse = errors.New("this is not a way of using a secret that q-coffer knows")
)

// Checker checks an agent's use of a secret against the owner's grant. The
// vault server uses it before it hands out a ciphertext, and the agent helper
// uses it again before it uses the secret, each with its own copy of the
// owner's key.
type Checker struct {
	// Owner is the owner's verifying key, from where the checker already trusts
	// it (the key kept when the vault was made), never from the grant.
	Owner crypto.VerifyingKey
	// Skew is how far ahead of this clock a grant may be dated
	// (settings requests.max_clock_skew).
	Skew time.Duration
}

// Decision is what a good grant lets the agent do next.
type Decision struct {
	// Serial is the serial of the grant that was used. The caller keeps the
	// highest one it has seen for the agent and the item, and passes it as
	// newest next time.
	Serial uint64
	// AskEveryTime means the grant allows this use only with a fresh approval
	// from the owner. Authorize cannot ask; the caller must, and must not go
	// ahead without the answer.
	AskEveryTime bool
}

// Authorize says whether the agent, who has proved that it holds the key
// agent, may make this use of this item at this time under this grant. It
// returns nil error only if all of these hold, and then says what remains to be
// done:
//
//   - the grant is the owner's, whole and in time ([crypto.VerifyGrant]);
//   - it was made for this agent's key and for this item;
//   - it is not older than the newest grant the caller has seen for the pair
//     (newest, 0 if none): a caller with no memory cannot tell, and says 0;
//   - it allows the use: the host or program is on its list, exactly, or reveal
//     is on for reveal.
//
// Whatever the use, the checks come in this order, and the first failure is the
// answer. Nothing here can create, change or widen a grant: the only function
// that makes one is [IssueGrant], which needs the owner's signing key.
//
// A host is compared after the letters A to Z are lower-cased and in no other
// way: no port, no trailing dot, no wildcard and no suffix match, so a name
// that merely ends or starts like an allowed one is not allowed. A program is
// compared exactly, bare name against bare name and path against path.
func (c Checker) Authorize(sg SignedGrant, agent crypto.VerifyingKey, item [crypto.ItemIDSize]byte, use Use, newest uint64, now time.Time) (Decision, error) {
	if err := crypto.VerifyGrant(c.Owner, sg.Grant, sg.Signature, now, c.Skew); err != nil {
		return Decision{}, fmt.Errorf("the grant is not good: %w", err)
	}
	hash, err := crypto.AgentKeyHash(agent)
	if err != nil || hash != sg.Grant.Agent {
		return Decision{}, ErrWrongAgent
	}
	if item != sg.Grant.ItemID {
		return Decision{}, ErrWrongItem
	}
	if sg.Grant.Serial < newest {
		return Decision{}, ErrSuperseded
	}
	switch use.Kind {
	case UseHTTP:
		if !slices.Contains(sg.Grant.Hosts, asciiLower(use.Host)) {
			return Decision{}, ErrHostNotAllowed
		}
	case UseRun:
		if !slices.Contains(sg.Grant.Commands, use.Command) {
			return Decision{}, ErrCommandNotAllowed
		}
	case UseReveal:
		if !sg.Grant.Reveal {
			return Decision{}, ErrRevealNotAllowed
		}
	default:
		return Decision{}, ErrUnknownUse
	}
	return Decision{Serial: sg.Grant.Serial, AskEveryTime: sg.Grant.AskEveryTime}, nil
}
