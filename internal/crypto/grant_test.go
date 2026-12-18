package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// grantErrors are all the errors the grant functions can return. They are
// constants, so none of them can hold any of the data.
var grantErrors = []error{
	ErrBadGrant, ErrGrantExpired, ErrGrantNotYetValid, ErrNoKey,
	ErrMalformedSignature, ErrBadSignature, ErrUnsupportedFormat,
	ErrBadPurpose, ErrEmptyMessage,
}

// A fixed clock for the grant tests, in seconds and as a time.
const grantNow int64 = 1_800_000_000

func grantTime(offset int64) time.Time { return time.Unix(grantNow+offset, 0) }

// grantFixture is the owner's key, an agent's key and a grant that is signed
// correctly: it ends an hour after "now", lets the agent send to two hosts and
// run one program, and has reveal and ask-every-time off.
type grantFixture struct {
	owner *SigningKey
	agent *SigningKey
	grant Grant
	sig   []byte
}

func newGrantFixture(tb testing.TB) grantFixture {
	tb.Helper()
	owner := newTestSigningKey(tb)
	tb.Cleanup(owner.Destroy)
	agent := newTestSigningKey(tb)
	tb.Cleanup(agent.Destroy)
	hash, err := AgentKeyHash(agent.VerifyingKey())
	if err != nil {
		tb.Fatal(err)
	}
	f := grantFixture{owner: owner, agent: agent}
	f.grant = Grant{
		ItemID:    [ItemIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Agent:     hash,
		Serial:    2,
		IssuedAt:  grantNow - 60,
		ExpiresAt: grantNow + 3600,
		Hosts:     []string{"api.example.com", "example.net"},
		Commands:  []string{"/usr/bin/tool", "tool"},
	}
	f.sig, err = SignGrant(owner, f.grant)
	if err != nil {
		tb.Fatalf("SignGrant: %v", err)
	}
	return f
}

func (f grantFixture) verify(g Grant, sig []byte, offset int64) error {
	return VerifyGrant(f.owner.VerifyingKey(), g, sig, grantTime(offset), 0)
}

// modelGrant writes the signed bytes of a grant the way the spec says, without
// using the code under test.
func modelGrant(g Grant) []byte {
	var flags byte
	if g.Reveal {
		flags |= 1
	}
	if g.AskEveryTime {
		flags |= 2
	}
	if g.NoExpiry {
		flags |= 4
	}
	b := []byte{1, 2, flags}
	b = binary.BigEndian.AppendUint64(b, g.Serial)
	b = binary.BigEndian.AppendUint64(b, uint64(g.IssuedAt))  //nolint:gosec // test values are not negative
	b = binary.BigEndian.AppendUint64(b, uint64(g.ExpiresAt)) //nolint:gosec // test values are not negative
	b = append(b, g.ItemID[:]...)
	b = append(b, g.Agent[:]...)
	b = append(b, byte(len(g.Hosts))) //nolint:gosec // small in tests
	for _, h := range g.Hosts {
		b = append(b, byte(len(h))) //nolint:gosec // small in tests
		b = append(b, h...)
	}
	b = append(b, byte(len(g.Commands))) //nolint:gosec // small in tests
	for _, c := range g.Commands {
		b = append(b, byte(len(c))) //nolint:gosec // small in tests
		b = append(b, c...)
	}
	return b
}

func cloneGrant(g Grant) Grant {
	g.Hosts = slices.Clone(g.Hosts)
	g.Commands = slices.Clone(g.Commands)
	return g
}

func TestGrantSignsAndVerifies(t *testing.T) {
	f := newGrantFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := f.verify(f.grant, f.sig, 0); err != nil {
		t.Fatal(err)
	}
	// Two signatures of one grant differ and both are good.
	again, err := SignGrant(f.owner, f.grant)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, f.sig) {
		t.Fatal("two signatures of the same grant are identical: signing is not hedged")
	}
	if err := f.verify(f.grant, again, 0); err != nil {
		t.Fatal(err)
	}
}

func TestGrantSignedBytesAreTheDocumentedLayout(t *testing.T) {
	f := newGrantFixture(t)
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), f.owner.VerifyingKey().Bytes()[headerLen:])
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(g *Grant){
		"as it is":      func(*Grant) {},
		"no lists":      func(g *Grant) { g.Hosts, g.Commands = nil, nil },
		"reveal":        func(g *Grant) { g.Reveal = true },
		"ask":           func(g *Grant) { g.AskEveryTime = true },
		"no expiry":     func(g *Grant) { g.NoExpiry, g.ExpiresAt = true, 0 },
		"everything on": func(g *Grant) { g.Reveal, g.AskEveryTime, g.NoExpiry, g.ExpiresAt = true, true, true, 0 },
		"a path":        func(g *Grant) { g.Commands = []string{"/usr/bin/tool", `C:\Tools\tool.exe`} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g := cloneGrant(f.grant)
			change(&g)
			sig, err := SignGrant(f.owner, g)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(rawPub, modelGrant(g), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/grant"}); err != nil {
				t.Fatalf("the signature does not check out over the documented bytes: %v", err)
			}
		})
	}
	if got := len(modelGrant(Grant{Hosts: []string{}, Commands: []string{}})); got != 109 {
		t.Fatalf("a grant with no lists is %d bytes, the spec says 109", got)
	}
}

// Every field of a good grant, changed to another good value, must break the
// signature: nothing in the grant is outside what the owner signed.
func TestEveryGrantFieldIsSigned(t *testing.T) {
	f := newGrantFixture(t)
	other := f.grant.Agent
	other[0] ^= 1
	changes := map[string]func(g *Grant){
		"item":       func(g *Grant) { g.ItemID[15] ^= 1 },
		"agent":      func(g *Grant) { g.Agent = other },
		"serial":     func(g *Grant) { g.Serial++ },
		"issued":     func(g *Grant) { g.IssuedAt++ },
		"expires":    func(g *Grant) { g.ExpiresAt++ },
		"no expiry":  func(g *Grant) { g.NoExpiry, g.ExpiresAt = true, 0 },
		"reveal":     func(g *Grant) { g.Reveal = true },
		"ask":        func(g *Grant) { g.AskEveryTime = true },
		"host added": func(g *Grant) { g.Hosts = append(g.Hosts, "zzz.example.com") },
		"host gone":  func(g *Grant) { g.Hosts = g.Hosts[:1] },
		"host other": func(g *Grant) { g.Hosts[0] = "api.example.org" },
		"all hosts":  func(g *Grant) { g.Hosts = nil },
		"cmd added":  func(g *Grant) { g.Commands = append(g.Commands, "zzz") },
		"cmd gone":   func(g *Grant) { g.Commands = g.Commands[:1] },
		"cmd other":  func(g *Grant) { g.Commands[1] = "tool2" },
		"all cmds":   func(g *Grant) { g.Commands = nil },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			g := cloneGrant(f.grant)
			change(&g)
			if err := f.verify(g, f.sig, 0); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("changed %s: got %v, want %v", name, err, ErrBadSignature)
			}
		})
	}
}

// The cases that break a record written without lengths: a byte or a whole
// entry that moves from one list or entry to the next must change the signed
// bytes.
func TestGrantListsCannotLendBytesToEachOther(t *testing.T) {
	base := newGrantFixture(t).grant
	pairs := [][2]Grant{
		{{Hosts: []string{"a.example", "b.example"}}, {Hosts: []string{"a.exampleb", "example"}}},
		{{Hosts: []string{"ab", "c"}}, {Hosts: []string{"a", "bc"}}},
		{{Hosts: []string{"tool"}}, {Commands: []string{"tool"}}},
		{{Hosts: []string{"a", "b"}}, {Hosts: []string{"a"}, Commands: []string{"b"}}},
		{{Hosts: []string{"a"}, Commands: []string{"b", "c"}}, {Hosts: []string{"a", "b"}, Commands: []string{"c"}}},
		{{Hosts: []string{"a"}}, {Hosts: []string{"a", "a1"}}},
	}
	for i, p := range pairs {
		var enc [2][]byte
		for j := range p {
			g := cloneGrant(base)
			g.Hosts, g.Commands = p[j].Hosts, p[j].Commands
			var err error
			if enc[j], err = g.encode(); err != nil {
				t.Fatalf("pair %d/%d: %v", i, j, err)
			}
		}
		if bytes.Equal(enc[0], enc[1]) {
			t.Errorf("pair %d: two different grants have the same signed bytes", i)
		}
	}
}

func TestGrantsThatAreNotWellFormedAreRefused(t *testing.T) {
	f := newGrantFixture(t)
	long := strings.Repeat("a", 64)
	many := func(n int, format string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.Replace(format, "#", string(rune('a'+i/26))+string(rune('a'+i%26)), 1)
		}
		return out
	}
	cases := map[string]func(g *Grant){
		"no item":               func(g *Grant) { g.ItemID = [ItemIDSize]byte{} },
		"no agent":              func(g *Grant) { g.Agent = [sha512.Size]byte{} },
		"serial 0":              func(g *Grant) { g.Serial = 0 },
		"negative issued":       func(g *Grant) { g.IssuedAt, g.ExpiresAt = -1, 5 },
		"expiry never set":      func(g *Grant) { g.ExpiresAt = 0 },
		"expiry with no expiry": func(g *Grant) { g.NoExpiry = true },
		"expires when issued":   func(g *Grant) { g.ExpiresAt = g.IssuedAt },
		"expires before":        func(g *Grant) { g.ExpiresAt = g.IssuedAt - 1 },
		"negative expiry":       func(g *Grant) { g.ExpiresAt = -5 },
		"hosts out of order":    func(g *Grant) { g.Hosts = []string{"b.example", "a.example"} },
		"host twice":            func(g *Grant) { g.Hosts = []string{"a.example", "a.example"} },
		"too many hosts":        func(g *Grant) { g.Hosts = many(MaxGrantList+1, "#.example") },
		"commands unordered":    func(g *Grant) { g.Commands = []string{"b", "a"} },
		"command twice":         func(g *Grant) { g.Commands = []string{"a", "a"} },
		"too many commands":     func(g *Grant) { g.Commands = many(MaxGrantList+1, "#") },
		"empty host":            func(g *Grant) { g.Hosts = []string{""} },
		"empty command":         func(g *Grant) { g.Commands = []string{""} },
		"long host":             func(g *Grant) { g.Hosts = []string{long + "." + long + "." + long + "." + long + ".example"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g := cloneGrant(f.grant)
			change(&g)
			if sig, err := SignGrant(f.owner, g); !errors.Is(err, ErrBadGrant) || sig != nil {
				t.Errorf("SignGrant: got %v, %v; want ErrBadGrant and no signature", sig != nil, err)
			}
			if err := f.verify(g, f.sig, 0); !errors.Is(err, ErrBadGrant) {
				t.Errorf("VerifyGrant: got %v, want ErrBadGrant", err)
			}
		})
	}
	// The most that is allowed is allowed.
	g := cloneGrant(f.grant)
	g.Hosts, g.Commands = many(MaxGrantList, "#.example"), many(MaxGrantList, "#")
	if _, err := SignGrant(f.owner, g); err != nil {
		t.Errorf("a grant with %d hosts and commands was refused: %v", MaxGrantList, err)
	}
}

func TestWhichHostsAreAccepted(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	ok := []string{
		"a", "example.com", "api.example.com", "a-b.example.com", "xn--bcher-kva.example", "192.0.2.1",
		"1.example", label63 + ".example", strings.Repeat(label63+".", 3) + strings.Repeat("a", 61),
	}
	for _, h := range ok {
		if !validGrantHost(h) {
			t.Errorf("%q was refused", h)
		}
	}
	bad := []string{
		"", ".", ".example.com", "example.com.", "a..b", "-a.example", "a-.example", "API.example.com",
		"*.example.com", "*", "example.com:443", "example.com/path", "user@example.com", "a b.example",
		"example.com\n", "exämple.com", "bücher.example", "[2001:db8::1]", "2001:db8::1", "a_b.example",
		label63 + "a.example", strings.Repeat(label63+".", 4) + "a", "example.com\x00", "e\u212Ax.example",
	}
	for _, h := range bad {
		if validGrantHost(h) {
			t.Errorf("%q was accepted", h)
		}
	}
}

func TestWhichCommandsAreAccepted(t *testing.T) {
	ok := []string{
		"gh", "tool", "python3.12", "/usr/bin/gh", "/opt/my tools/run", `C:\Program Files\Tool\tool.exe`,
		"C:/tools/tool.exe", "/a", "tool-x_y", "sh -c", strings.Repeat("a", 255),
	}
	for _, c := range ok {
		if !validGrantCommand(c) {
			t.Errorf("%q was refused", c)
		}
	}
	bad := []string{
		"", " gh", "gh ", "\tgh", ".", "..", "./gh", "../gh", "bin/gh", `bin\gh`, "/", "//usr/bin/gh", "/usr//bin/gh",
		"/usr/bin/", "/usr/./bin/gh", "/usr/bin/../gh", `C:\`, `C:\..\tool`, "C:tool", "gh\n", "gh\x00", "g\x7fh",
		"\xff", "g\u0085h", strings.Repeat("a", 256), "~/gh",
	}
	for _, c := range bad {
		if validGrantCommand(c) {
			t.Errorf("%q was accepted", c)
		}
	}
}

func TestOnlyTheOwnersKeyMakesAGrant(t *testing.T) {
	f := newGrantFixture(t)
	// The agent signs a grant for itself, widened as it likes.
	g := cloneGrant(f.grant)
	g.Reveal, g.NoExpiry, g.ExpiresAt, g.Serial = true, true, 0, 99
	g.Hosts = []string{"attacker.example"}
	sig, err := SignGrant(f.agent, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.verify(g, sig, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a grant signed by the agent's own key: got %v, want %v", err, ErrBadSignature)
	}
	// The agent's own public key as "the owner" accepts it, which is why the
	// caller must take the owner's key from where it already trusts it: say so.
	if err := VerifyGrant(f.agent.VerifyingKey(), g, sig, grantTime(0), 0); err != nil {
		t.Fatalf("control: the signature should check out against the key that made it: %v", err)
	}
	// A zero or destroyed key checks nothing.
	if err := VerifyGrant(VerifyingKey{}, f.grant, f.sig, grantTime(0), 0); !errors.Is(err, ErrNoKey) {
		t.Errorf("zero owner key: got %v", err)
	}
	if _, err := SignGrant(nil, f.grant); !errors.Is(err, ErrNoKey) {
		t.Errorf("nil signing key: got %v", err)
	}
	dead := newTestSigningKey(t)
	dead.Destroy()
	if _, err := SignGrant(dead, f.grant); !errors.Is(err, ErrNoKey) {
		t.Errorf("destroyed signing key: got %v", err)
	}
}

func TestAGrantSignatureIsNotAnythingElse(t *testing.T) {
	f := newGrantFixture(t)
	msg, err := f.grant.encode()
	if err != nil {
		t.Fatal(err)
	}
	// The same bytes signed for every other purpose are not a grant.
	for _, p := range []Purpose{PurposeRequest, PurposeAudit, PurposePairing, PurposeRelease, PurposeItem} {
		sig, err := Sign(f.owner, p, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.verify(f.grant, sig, 0); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a %v signature passed as a grant: %v", p, err)
		}
	}
	// And a grant's signature is not good for any other purpose.
	for _, p := range []Purpose{PurposeRequest, PurposeAudit, PurposePairing, PurposeRelease, PurposeItem} {
		if err := Verify(f.owner.VerifyingKey(), p, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a grant signature passed as %v: %v", p, err)
		}
	}
	// Nor is an item record's signature (kind 1) a grant, whatever the bytes.
	if len(msg) < 2 || msg[0] != 1 || msg[1] != 2 {
		t.Fatalf("a grant should start with format 1 and kind 2, got % x", msg[:2])
	}
}

func TestDamagedGrantSignaturesAreRefused(t *testing.T) {
	f := newGrantFixture(t)
	cases := map[string][]byte{
		"nil":         nil,
		"empty":       {},
		"cut short":   f.sig[:len(f.sig)-1],
		"added":       append(bytes.Clone(f.sig), 0),
		"one bit":     func() []byte { b := bytes.Clone(f.sig); b[len(b)/2] ^= 1; return b }(),
		"other model": func() []byte { b := bytes.Clone(f.sig); b[1] = 2; return b }(),
	}
	for name, sig := range cases {
		err := f.verify(f.grant, sig, 0)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		requireOneOf(t, err, grantErrors)
	}
}

func TestGrantTime(t *testing.T) {
	f := newGrantFixture(t)
	owner := f.owner.VerifyingKey()
	check := func(g Grant, sig []byte, at int64, skew time.Duration) error {
		return VerifyGrant(owner, g, sig, grantTime(at), skew)
	}
	// Good until the second it ends, and not in it.
	for _, tc := range []struct {
		at   int64
		want error
	}{
		{-60, nil}, {0, nil}, {3599, nil},
		{3600, ErrGrantExpired}, {3601, ErrGrantExpired}, {1 << 40, ErrGrantExpired},
		{-61, ErrGrantNotYetValid}, {-3600, ErrGrantNotYetValid},
	} {
		if err := check(f.grant, f.sig, tc.at, 0); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("at %+d s: got %v, want %v", tc.at, err, tc.want)
		}
	}
	// The sub-second part of the clock does not extend a grant: it still ends
	// in the second it names.
	if err := VerifyGrant(owner, f.grant, f.sig, time.Unix(grantNow+3599, 999_999_999), 0); err != nil {
		t.Errorf("last instant of the last second: %v", err)
	}
	if err := VerifyGrant(owner, f.grant, f.sig, time.Unix(grantNow+3600, 0), 0); !errors.Is(err, ErrGrantExpired) {
		t.Errorf("first instant after: got %v", err)
	}
	// Skew lets a grant that is a little ahead of this clock through, and no more.
	if err := check(f.grant, f.sig, -61, time.Second); err != nil {
		t.Errorf("1 s ahead with 1 s of skew: %v", err)
	}
	if err := check(f.grant, f.sig, -62, time.Second); !errors.Is(err, ErrGrantNotYetValid) {
		t.Errorf("2 s ahead with 1 s of skew: got %v", err)
	}
	if err := check(f.grant, f.sig, -61, -time.Hour); !errors.Is(err, ErrGrantNotYetValid) {
		t.Errorf("negative skew must count as none: got %v", err)
	}
	// Skew never lengthens a grant's end.
	if err := check(f.grant, f.sig, 3600, time.Hour); !errors.Is(err, ErrGrantExpired) {
		t.Errorf("skew extended the expiry: got %v", err)
	}
	// The zero time is never in force.
	if err := VerifyGrant(owner, f.grant, f.sig, time.Time{}, time.Hour); !errors.Is(err, ErrGrantNotYetValid) {
		t.Errorf("zero time: got %v", err)
	}
	// A grant with no expiry is good at any time after it was issued.
	g := cloneGrant(f.grant)
	g.NoExpiry, g.ExpiresAt = true, 0
	sig, err := SignGrant(f.owner, g)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{0, 3600, 100 * 365 * 24 * 3600} {
		if err := check(g, sig, at, 0); err != nil {
			t.Errorf("no expiry, at %+d s: %v", at, err)
		}
	}
	if err := check(g, sig, -61, 0); !errors.Is(err, ErrGrantNotYetValid) {
		t.Errorf("no expiry, before it was issued: got %v", err)
	}
	// An expired grant that was forged is reported as forged, not as expired.
	forged := cloneGrant(f.grant)
	forged.Serial = 9
	if err := check(forged, f.sig, 7200, 0); !errors.Is(err, ErrBadSignature) {
		t.Errorf("forged and expired: got %v, want %v", err, ErrBadSignature)
	}
	// An expiry already in the past can be signed (the check is at use time).
	past := cloneGrant(f.grant)
	past.ExpiresAt = past.IssuedAt + 1
	psig, err := SignGrant(f.owner, past)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(past, psig, 0, 0); !errors.Is(err, ErrGrantExpired) {
		t.Errorf("a grant that ended a minute ago: got %v", err)
	}
}

func TestAgentKeyHash(t *testing.T) {
	if _, err := AgentKeyHash(VerifyingKey{}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("zero key: got %v", err)
	}
	a, b := newTestSigningKey(t), newTestSigningKey(t)
	defer a.Destroy()
	defer b.Destroy()
	ha, err := AgentKeyHash(a.VerifyingKey())
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := AgentKeyHash(b.VerifyingKey())
	if ha == hb || ha == ([sha512.Size]byte{}) {
		t.Fatal("two agents, one hash")
	}
	if want := sha512.Sum512(a.VerifyingKey().Bytes()); ha != want {
		t.Fatal("the hash is not SHA-512 of the key's binary form")
	}
}

func TestGrantFunctionsDoNotChangeTheirArguments(t *testing.T) {
	f := newGrantFixture(t)
	before, sig := cloneGrant(f.grant), bytes.Clone(f.sig)
	_, _ = SignGrant(f.owner, f.grant)
	_ = f.verify(f.grant, f.sig, 0)
	if !slices.Equal(before.Hosts, f.grant.Hosts) || !slices.Equal(before.Commands, f.grant.Commands) ||
		before.Serial != f.grant.Serial || !bytes.Equal(sig, f.sig) {
		t.Fatal("an argument was changed")
	}
}

func FuzzVerifyGrant(f *testing.F) {
	fx := newGrantFixture(f)
	pub := fx.owner.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	g := fx.grant
	add := func(serial uint64, issued, expires int64, flags byte, hosts, commands string, sig []byte, at int64) {
		f.Add(serial, issued, expires, flags, hosts, commands, sig, at)
	}
	hosts, commands := strings.Join(g.Hosts, "\n"), strings.Join(g.Commands, "\n")
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, hosts, commands, fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, hosts, commands, fx.sig, grantNow+3600)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, hosts, commands, fx.sig, grantNow-3600)
	add(g.Serial+1, g.IssuedAt, g.ExpiresAt, 0, hosts, commands, fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 1, hosts, commands, fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, 0, 4, hosts, commands, fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, "b.example\na.example", commands, fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, hosts, "./tool", fx.sig, grantNow)
	add(g.Serial, g.IssuedAt, g.ExpiresAt, 0, hosts, commands, fx.sig[:len(fx.sig)-1], grantNow)
	add(0, 0, 0, 0, "", "", nil, 0)

	f.Fuzz(func(t *testing.T, serial uint64, issued, expires int64, flags byte, hostText, commandText string, sig []byte, at int64) {
		rec := Grant{
			ItemID: g.ItemID, Agent: g.Agent, Serial: serial, IssuedAt: issued, ExpiresAt: expires,
			Reveal: flags&1 != 0, AskEveryTime: flags&2 != 0, NoExpiry: flags&4 != 0,
		}
		if hostText != "" {
			rec.Hosts = strings.Split(hostText, "\n")
		}
		if commandText != "" {
			rec.Commands = strings.Split(commandText, "\n")
		}
		now := time.Unix(at, 0)
		err := VerifyGrant(pub, rec, sig, now, 0)
		if err != nil {
			requireOneOf(t, err, grantErrors)
		}

		// The model: complete and well formed, a good signature over the
		// documented bytes, and in force at the time asked.
		wellFormed := rec.ItemID != [ItemIDSize]byte{} && rec.Agent != [sha512.Size]byte{} && serial >= 1 && issued >= 0 &&
			rec.NoExpiry == (expires == 0) && (rec.NoExpiry || expires > issued) &&
			listOK(rec.Hosts, validGrantHost) && listOK(rec.Commands, validGrantCommand)
		if !wellFormed {
			if !errors.Is(err, ErrBadGrant) {
				t.Fatalf("a grant that is not well formed gave %v", err)
			}
			return
		}
		signed := len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelGrant(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/grant"}) == nil
		switch {
		case !signed:
			if err == nil || errors.Is(err, ErrGrantExpired) || errors.Is(err, ErrGrantNotYetValid) || errors.Is(err, ErrBadGrant) {
				t.Fatalf("an unsigned grant gave %v", err)
			}
		case issued > at:
			if !errors.Is(err, ErrGrantNotYetValid) {
				t.Fatalf("a grant from the future gave %v", err)
			}
		case !rec.NoExpiry && expires <= at:
			if !errors.Is(err, ErrGrantExpired) {
				t.Fatalf("an expired grant gave %v", err)
			}
		default:
			if err != nil {
				t.Fatalf("a good grant in force was refused: %v", err)
			}
			if serial != g.Serial || issued != g.IssuedAt || expires != g.ExpiresAt || flags&7 != 0 ||
				hostText != hosts || commandText != commands {
				t.Fatal("a grant that was never signed was accepted")
			}
		}
	})
}

func listOK(list []string, valid func(string) bool) bool {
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

var (
	hostModel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	absModel     = regexp.MustCompile(`^(/|[A-Za-z]:[\\/])(.+)$`)
	segmentSplit = regexp.MustCompile(`[\\/]`)
)

// modelHost says what a host may be, written as a pattern and not as a loop.
func modelHost(h string) bool { return len(h) <= 253 && hostModel.MatchString(h) }

// modelCommand says what a program may be, in the words of the spec.
func modelCommand(c string) bool {
	if len(c) == 0 || len(c) > 255 || !utf8.ValidString(c) || strings.TrimSpace(c) != c {
		return false
	}
	for _, r := range c {
		if unicode.IsControl(r) {
			return false
		}
	}
	if m := absModel.FindStringSubmatch(c); m != nil {
		for _, part := range segmentSplit.Split(m[2], -1) {
			if part == "" || part == "." || part == ".." {
				return false
			}
		}
		return true
	}
	return !strings.ContainsAny(c, `/\:`) && c != "." && c != ".."
}

func FuzzValidGrantHost(f *testing.F) {
	for _, s := range []string{"api.example.com", "", ".", "A.example", "a..b", "-a", "xn--bcher-kva.example", "e\u212Ax", "*.example.com", "a.example.", "192.0.2.1", "a:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if got, want := ValidGrantHost(h), modelHost(h); got != want {
			t.Fatalf("ValidGrantHost(%q) = %v, the model says %v", h, got, want)
		}
	})
}

func FuzzValidGrantCommand(f *testing.F) {
	for _, s := range []string{"gh", "/usr/bin/gh", `C:\Tools\t.exe`, "", ".", "..", "./gh", "a/b", "/a/../b", "/a//b", "/", "C:t", " gh", "g\x00h", "\xff", "g\u0085h"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, c string) {
		if got, want := ValidGrantCommand(c), modelCommand(c); got != want {
			t.Fatalf("ValidGrantCommand(%q) = %v, the model says %v", c, got, want)
		}
	})
}
