package vault

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/settings"
)

var testNow = time.Unix(1_800_000_000, 0)

var testItem = [crypto.ItemIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func newKey(tb testing.TB) *crypto.SigningKey {
	tb.Helper()
	k, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(k.Destroy)
	return k
}

func testPolicy() GrantPolicy { return PolicyFrom(settings.Default()) }

// world is an owner, two agents and a grant the owner made for the first.
type world struct {
	owner, agent, other *crypto.SigningKey
	checker             Checker
	grant               SignedGrant
}

func newWorld(tb testing.TB, mod func(*GrantSpec)) world {
	tb.Helper()
	w := world{owner: newKey(tb), agent: newKey(tb), other: newKey(tb)}
	w.checker = Checker{Owner: w.owner.VerifyingKey(), Skew: time.Minute}
	spec := GrantSpec{
		Agent: w.agent.VerifyingKey(), ItemID: testItem, Serial: 3,
		Hosts: []string{"api.example.com", "example.net"}, Commands: []string{"tool", "/usr/bin/tool"},
	}
	if mod != nil {
		mod(&spec)
	}
	g, err := IssueGrant(w.owner, spec, testNow, testPolicy())
	if err != nil {
		tb.Fatal(err)
	}
	w.grant = g
	return w
}

func (w world) authorize(use Use, newest uint64, at time.Time) (Decision, error) {
	return w.checker.Authorize(w.grant, w.agent.VerifyingKey(), testItem, use, newest, at)
}

func TestIssueAppliesThePolicyAndTheResultChecksOut(t *testing.T) {
	w := newWorld(t, func(s *GrantSpec) {
		s.Hosts = []string{"B.Example.com", "a.example.com", "b.EXAMPLE.com"} // out of order, repeated, upper case
		s.Commands = []string{"zz", "aa", "zz"}
	})
	g := w.grant.Grant
	if !slices.Equal(g.Hosts, []string{"a.example.com", "b.example.com"}) || !slices.Equal(g.Commands, []string{"aa", "zz"}) {
		t.Fatalf("hosts %v commands %v", g.Hosts, g.Commands)
	}
	if g.IssuedAt != testNow.Unix() || g.ExpiresAt != testNow.Unix()+8*3600 || g.NoExpiry || g.Reveal || g.AskEveryTime {
		t.Fatalf("defaults are not the documented ones: %+v", g)
	}
	if err := crypto.VerifyGrant(w.owner.VerifyingKey(), g, w.grant.Signature, testNow, 0); err != nil {
		t.Fatal(err)
	}
	if got := PolicyFrom(settings.Default()); got.MaxHosts > crypto.MaxGrantList || got.MaxCommands > crypto.MaxGrantList {
		t.Fatalf("the default limits are more than a grant can hold: %+v", got)
	}
}

func TestLifetimes(t *testing.T) {
	p := testPolicy()
	issue := func(mod func(*GrantSpec)) (SignedGrant, error) {
		spec := GrantSpec{Agent: newKey(t).VerifyingKey(), ItemID: testItem, Serial: 1}
		mod(&spec)
		return IssueGrant(newKey(t), spec, testNow, p)
	}
	g, err := issue(func(s *GrantSpec) { s.Lifetime = time.Hour })
	if err != nil || g.Grant.ExpiresAt != testNow.Unix()+3600 {
		t.Fatalf("one hour: %v %+v", err, g.Grant)
	}
	// The longest is allowed, a second more is not.
	if _, err := issue(func(s *GrantSpec) { s.Lifetime = p.MaxExpiry }); err != nil {
		t.Fatalf("the longest lifetime: %v", err)
	}
	if _, err := issue(func(s *GrantSpec) { s.Lifetime = p.MaxExpiry + time.Second }); !errors.Is(err, ErrTooLong) {
		t.Fatalf("one second too long: %v", err)
	}
	// Seconds are whole: a lifetime below one is refused, one and a half is one.
	if _, err := issue(func(s *GrantSpec) { s.Lifetime = 999 * time.Millisecond }); !errors.Is(err, ErrBadGrantRequest) || !strings.Contains(err.Error(), "at least a second") {
		t.Fatalf("under a second: %v", err)
	}
	if g, err := issue(func(s *GrantSpec) { s.Lifetime = 1500 * time.Millisecond }); err != nil || g.Grant.ExpiresAt != testNow.Unix()+1 {
		t.Fatalf("1.5 s: %v %+v", err, g.Grant)
	}
	if _, err := issue(func(s *GrantSpec) { s.Lifetime = -time.Hour }); !errors.Is(err, ErrBadGrantRequest) {
		t.Fatalf("negative: %v", err)
	}
	// "No expiry" is a choice of its own and a lifetime of zero is never it.
	g, err = issue(func(s *GrantSpec) {})
	if err != nil || g.Grant.NoExpiry || g.Grant.ExpiresAt != testNow.Unix()+int64(p.DefaultExpiry/time.Second) {
		t.Fatalf("a lifetime left out must be the default: %v %+v", err, g.Grant)
	}
	g, err = issue(func(s *GrantSpec) { s.NoExpiry = true })
	if err != nil || !g.Grant.NoExpiry || g.Grant.ExpiresAt != 0 {
		t.Fatalf("no expiry: %v %+v", err, g.Grant)
	}
	if _, err := issue(func(s *GrantSpec) { s.NoExpiry, s.Lifetime = true, time.Hour }); !errors.Is(err, ErrBadGrantRequest) {
		t.Fatalf("no expiry and a lifetime: %v", err)
	}
}

func TestIssueRefusesWhatCannotBeGranted(t *testing.T) {
	owner, agent := newKey(t), newKey(t)
	p := testPolicy()
	many := func(n int, f string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.Replace(f, "#", string(rune('a'+i/26))+string(rune('a'+i%26)), 1)
		}
		return out
	}
	cases := map[string]struct {
		mod  func(*GrantSpec)
		want error
	}{
		"no agent":          {func(s *GrantSpec) { s.Agent = crypto.VerifyingKey{} }, ErrBadGrantRequest},
		"no item":           {func(s *GrantSpec) { s.ItemID = [crypto.ItemIDSize]byte{} }, ErrBadGrantRequest},
		"serial 0":          {func(s *GrantSpec) { s.Serial = 0 }, ErrBadGrantRequest},
		"url as host":       {func(s *GrantSpec) { s.Hosts = []string{"https://api.example.com"} }, ErrBadGrantRequest},
		"port":              {func(s *GrantSpec) { s.Hosts = []string{"api.example.com:443"} }, ErrBadGrantRequest},
		"path":              {func(s *GrantSpec) { s.Hosts = []string{"api.example.com/v1"} }, ErrBadGrantRequest},
		"wildcard":          {func(s *GrantSpec) { s.Hosts = []string{"*.example.com"} }, ErrBadGrantRequest},
		"star":              {func(s *GrantSpec) { s.Hosts = []string{"*"} }, ErrBadGrantRequest},
		"empty host":        {func(s *GrantSpec) { s.Hosts = []string{""} }, ErrBadGrantRequest},
		"trailing dot":      {func(s *GrantSpec) { s.Hosts = []string{"api.example.com."} }, ErrBadGrantRequest},
		"kelvin sign":       {func(s *GrantSpec) { s.Hosts = []string{"eKample.com"} }, ErrBadGrantRequest},
		"unicode host":      {func(s *GrantSpec) { s.Hosts = []string{"bücher.example"} }, ErrBadGrantRequest},
		"relative program":  {func(s *GrantSpec) { s.Commands = []string{"./tool"} }, ErrBadGrantRequest},
		"program with dots": {func(s *GrantSpec) { s.Commands = []string{"/usr/../bin/tool"} }, ErrBadGrantRequest},
		"empty program":     {func(s *GrantSpec) { s.Commands = []string{""} }, ErrBadGrantRequest},
		"too many hosts":    {func(s *GrantSpec) { s.Hosts = many(p.MaxHosts+1, "#.example") }, ErrTooMany},
		"too many programs": {func(s *GrantSpec) { s.Commands = many(p.MaxCommands+1, "#") }, ErrTooMany},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			spec := GrantSpec{Agent: agent.VerifyingKey(), ItemID: testItem, Serial: 1}
			c.mod(&spec)
			g, err := IssueGrant(owner, spec, testNow, p)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			// The owner is told which part is wrong, not just that something is.
			switch {
			case len(spec.Hosts) > 0 && errors.Is(c.want, ErrBadGrantRequest) && !strings.Contains(err.Error(), "plain host name"):
				t.Fatalf("a bad host should say so: %v", err)
			case len(spec.Commands) > 0 && errors.Is(c.want, ErrBadGrantRequest) && !strings.Contains(err.Error(), "bare name"):
				t.Fatalf("a bad program should say so: %v", err)
			}
			if g.Signature != nil {
				t.Fatal("a signature came with the error")
			}
		})
	}
	// Exactly the limit is fine, and repeated entries count once.
	spec := GrantSpec{Agent: agent.VerifyingKey(), ItemID: testItem, Serial: 1, Hosts: many(p.MaxHosts, "#.example"), Commands: many(p.MaxCommands, "#")}
	if _, err := IssueGrant(owner, spec, testNow, p); err != nil {
		t.Fatalf("exactly the limit: %v", err)
	}
	spec.Hosts = append(many(p.MaxHosts, "#.example"), many(p.MaxHosts, "#.example")...)
	if _, err := IssueGrant(owner, spec, testNow, p); err != nil {
		t.Fatalf("repeats must count once: %v", err)
	}
	// A destroyed or missing owner key makes nothing.
	dead := newKey(t)
	dead.Destroy()
	spec = GrantSpec{Agent: agent.VerifyingKey(), ItemID: testItem, Serial: 1}
	for _, k := range []*crypto.SigningKey{nil, dead} {
		if g, err := IssueGrant(k, spec, testNow, p); !errors.Is(err, crypto.ErrNoKey) || g.Signature != nil {
			t.Fatalf("no owner key: %v", err)
		}
	}
}

func TestAGoodGrantAuthorizesEachWayOfUse(t *testing.T) {
	w := newWorld(t, func(s *GrantSpec) { s.Reveal = true })
	for name, use := range map[string]Use{
		"http":       {Kind: UseHTTP, Host: "api.example.com"},
		"http upper": {Kind: UseHTTP, Host: "API.Example.COM"},
		"other host": {Kind: UseHTTP, Host: "example.net"},
		"bare":       {Kind: UseRun, Command: "tool"},
		"path":       {Kind: UseRun, Command: "/usr/bin/tool"},
		"reveal":     {Kind: UseReveal},
	} {
		d, err := w.authorize(use, 0, testNow)
		if err != nil || d.Serial != 3 || d.AskEveryTime {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

func TestOnlyTheGrantedHostsAreAllowed(t *testing.T) {
	w := newWorld(t, nil)
	for _, h := range []string{
		"", "example.com", "evil.example.com", "api.example.com.evil.example", "xapi.example.com", "api.example.comx",
		"api.example.com:443", "api.example.com.", "api.example.com/", "https://api.example.com", "api.example.com\n",
		" api.example.com", "*.example.com", "*", "net", "exKmple.net", "api.example.com\x00.evil.example",
		"api%2eexample.com", "api.examplе.com", // the last has a Cyrillic "e"
	} {
		if _, err := w.authorize(Use{Kind: UseHTTP, Host: h}, 0, testNow); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("host %q: got %v, want %v", h, err, ErrHostNotAllowed)
		}
	}
	// A grant with no host allows no host, whatever it allows otherwise.
	none := newWorld(t, func(s *GrantSpec) { s.Hosts = nil; s.Reveal = true })
	for _, h := range []string{"", "example.com", "api.example.com"} {
		if _, err := none.authorize(Use{Kind: UseHTTP, Host: h}, 0, testNow); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("no hosts, host %q: %v", h, err)
		}
	}
}

func TestOnlyTheGrantedProgramsAreAllowed(t *testing.T) {
	w := newWorld(t, nil)
	for _, c := range []string{
		"", "Tool", "tool ", " tool", "tool\n", "./tool", "tool.exe", "/usr/local/bin/tool", "/tmp/tool", "usr/bin/tool",
		"/usr/bin/tool/", "/usr/bin/../bin/tool", "/USR/BIN/TOOL", "sh", "tool; sh", "tool\x00",
	} {
		if _, err := w.authorize(Use{Kind: UseRun, Command: c}, 0, testNow); !errors.Is(err, ErrCommandNotAllowed) {
			t.Errorf("command %q: got %v, want %v", c, err, ErrCommandNotAllowed)
		}
	}
	none := newWorld(t, func(s *GrantSpec) { s.Commands = nil })
	if _, err := none.authorize(Use{Kind: UseRun, Command: "tool"}, 0, testNow); !errors.Is(err, ErrCommandNotAllowed) {
		t.Errorf("a grant with no programs allowed one: %v", err)
	}
}

// Each way of use is allowed only by its own part of the grant.
func TestOneWayOfUseDoesNotAllowAnother(t *testing.T) {
	w := newWorld(t, nil) // hosts and commands, no reveal
	if _, err := w.authorize(Use{Kind: UseReveal}, 0, testNow); !errors.Is(err, ErrRevealNotAllowed) {
		t.Errorf("reveal with reveal off: %v", err)
	}
	// An agent that may use a secret may not read it, however it asks.
	if _, err := w.authorize(Use{Kind: UseReveal, Host: "api.example.com", Command: "tool"}, 0, testNow); !errors.Is(err, ErrRevealNotAllowed) {
		t.Errorf("reveal with a host and a program named: %v", err)
	}
	// Reveal on does not open hosts or programs.
	r := newWorld(t, func(s *GrantSpec) { s.Reveal = true })
	if _, err := r.authorize(Use{Kind: UseHTTP, Host: "evil.example"}, 0, testNow); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("reveal opened a host: %v", err)
	}
	if _, err := r.authorize(Use{Kind: UseRun, Command: "sh"}, 0, testNow); !errors.Is(err, ErrCommandNotAllowed) {
		t.Errorf("reveal opened a program: %v", err)
	}
	// A host name is not a program and a program is not a host.
	if _, err := w.authorize(Use{Kind: UseRun, Command: "example.net"}, 0, testNow); !errors.Is(err, ErrCommandNotAllowed) {
		t.Errorf("a host passed as a program: %v", err)
	}
	if _, err := w.authorize(Use{Kind: UseHTTP, Host: "tool"}, 0, testNow); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("a program passed as a host: %v", err)
	}
	for _, k := range []UseKind{0, 4, 255} {
		if _, err := w.authorize(Use{Kind: k, Host: "api.example.com", Command: "tool"}, 0, testNow); !errors.Is(err, ErrUnknownUse) {
			t.Errorf("use kind %d: %v", k, err)
		}
	}
}

func TestAskEveryTimeIsPassedOn(t *testing.T) {
	w := newWorld(t, func(s *GrantSpec) { s.AskEveryTime, s.Reveal = true, true })
	for _, use := range []Use{{Kind: UseHTTP, Host: "example.net"}, {Kind: UseRun, Command: "tool"}, {Kind: UseReveal}} {
		d, err := w.authorize(use, 0, testNow)
		if err != nil || !d.AskEveryTime {
			t.Errorf("%+v: %+v %v", use, d, err)
		}
	}
	// A refused use never says to ask: there is nothing to ask about.
	if d, err := w.authorize(Use{Kind: UseHTTP, Host: "evil.example"}, 0, testNow); err == nil || d != (Decision{}) {
		t.Errorf("a refused use returned %+v, %v", d, err)
	}
}

func TestAGrantBelongsToOneAgentAndOneItem(t *testing.T) {
	w := newWorld(t, nil)
	use := Use{Kind: UseHTTP, Host: "api.example.com"}
	// Another agent holding the first one's grant.
	if _, err := w.checker.Authorize(w.grant, w.other.VerifyingKey(), testItem, use, 0, testNow); !errors.Is(err, ErrWrongAgent) {
		t.Errorf("another agent: %v", err)
	}
	if _, err := w.checker.Authorize(w.grant, crypto.VerifyingKey{}, testItem, use, 0, testNow); !errors.Is(err, ErrWrongAgent) {
		t.Errorf("no agent key: %v", err)
	}
	// Another item.
	for i := range testItem {
		item := testItem
		item[i] ^= 1
		if _, err := w.checker.Authorize(w.grant, w.agent.VerifyingKey(), item, use, 0, testNow); !errors.Is(err, ErrWrongItem) {
			t.Fatalf("item with byte %d changed: %v", i, err)
		}
	}
	if _, err := w.checker.Authorize(w.grant, w.agent.VerifyingKey(), [crypto.ItemIDSize]byte{}, use, 0, testNow); !errors.Is(err, ErrWrongItem) {
		t.Errorf("zero item: %v", err)
	}
}

func TestAnOlderGrantIsRefusedOnceANewerOneWasSeen(t *testing.T) {
	w := newWorld(t, nil) // serial 3
	use := Use{Kind: UseHTTP, Host: "api.example.com"}
	for newest, ok := range map[uint64]bool{0: true, 1: true, 2: true, 3: true, 4: false, 100: false} {
		_, err := w.authorize(use, newest, testNow)
		if ok && err != nil || !ok && !errors.Is(err, ErrSuperseded) {
			t.Errorf("newest seen %d: %v", newest, err)
		}
	}
}

func TestAGrantEndsWhenItSaysAndNotBefore(t *testing.T) {
	w := newWorld(t, func(s *GrantSpec) { s.Lifetime = time.Hour })
	use := Use{Kind: UseHTTP, Host: "api.example.com"}
	end := testNow.Add(time.Hour)
	if _, err := w.authorize(use, 0, end.Add(-time.Second)); err != nil {
		t.Errorf("a second before the end: %v", err)
	}
	for _, at := range []time.Time{end, end.Add(time.Second), end.Add(1000 * time.Hour)} {
		if _, err := w.authorize(use, 0, at); !errors.Is(err, crypto.ErrGrantExpired) {
			t.Errorf("at %v: %v", at.Sub(testNow), err)
		}
	}
	// Nothing about the use, the agent or the item turns an expired grant good.
	if _, err := w.authorize(Use{Kind: UseRun, Command: "tool"}, 0, end); !errors.Is(err, crypto.ErrGrantExpired) {
		t.Errorf("expired, other use: %v", err)
	}
	// A grant dated far ahead of this clock is not in force yet.
	if _, err := w.authorize(use, 0, testNow.Add(-time.Hour)); !errors.Is(err, crypto.ErrGrantNotYetValid) {
		t.Errorf("an hour early: %v", err)
	}
	// A grant with no expiry is still good in a hundred years.
	forever := newWorld(t, func(s *GrantSpec) { s.NoExpiry = true })
	if _, err := forever.authorize(use, 0, testNow.Add(100*365*24*time.Hour)); err != nil {
		t.Errorf("no expiry: %v", err)
	}
}

// Only the owner grants: a grant that anyone else made, or changed, or widened,
// is refused, whatever it says and whoever holds it.
func TestOnlyTheOwnerGrants(t *testing.T) {
	w := newWorld(t, nil)
	use := Use{Kind: UseHTTP, Host: "evil.example"}

	// The agent makes itself a grant, as wide as it likes.
	hash, _ := crypto.AgentKeyHash(w.agent.VerifyingKey())
	own := crypto.Grant{
		ItemID: testItem, Agent: hash, Serial: 99, IssuedAt: testNow.Unix(), NoExpiry: true, Reveal: true,
		Hosts: []string{"evil.example"}, Commands: []string{"sh"},
	}
	sig, err := crypto.SignGrant(w.agent, own)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []Use{use, {Kind: UseRun, Command: "sh"}, {Kind: UseReveal}} {
		if _, err := w.checker.Authorize(SignedGrant{Grant: own, Signature: sig}, w.agent.VerifyingKey(), testItem, u, 0, testNow); !errors.Is(err, crypto.ErrBadSignature) {
			t.Errorf("a grant the agent signed for itself, %+v: %v", u, err)
		}
	}
	// The same through the issuing function: it signs with whatever key it is
	// given, and the result is only worth something if that is the owner's.
	forged, err := IssueGrant(w.agent, GrantSpec{Agent: w.agent.VerifyingKey(), ItemID: testItem, Serial: 99, NoExpiry: true, Reveal: true, Hosts: []string{"evil.example"}}, testNow, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.checker.Authorize(forged, w.agent.VerifyingKey(), testItem, use, 0, testNow); !errors.Is(err, crypto.ErrBadSignature) {
		t.Errorf("a grant issued with the agent's key: %v", err)
	}

	// The owner's grant, widened by whoever stores it: every field.
	widen := map[string]func(g *crypto.Grant){
		"host":      func(g *crypto.Grant) { g.Hosts = []string{"api.example.com", "evil.example", "example.net"} },
		"command":   func(g *crypto.Grant) { g.Commands = append(g.Commands, "zsh") },
		"reveal":    func(g *crypto.Grant) { g.Reveal = true },
		"no ask":    func(g *crypto.Grant) { g.AskEveryTime = false },
		"no expiry": func(g *crypto.Grant) { g.NoExpiry, g.ExpiresAt = true, 0 },
		"later":     func(g *crypto.Grant) { g.ExpiresAt += 1000 },
		"serial":    func(g *crypto.Grant) { g.Serial = 1000 },
		"item":      func(g *crypto.Grant) { g.ItemID[0] ^= 1 },
	}
	asked := newWorld(t, func(s *GrantSpec) { s.AskEveryTime = true })
	for name, change := range widen {
		g := asked.grant
		g.Grant.Hosts, g.Grant.Commands = slices.Clone(g.Grant.Hosts), slices.Clone(g.Grant.Commands)
		change(&g.Grant)
		item := testItem
		if name == "item" {
			item[0] ^= 1
		}
		if _, err := asked.checker.Authorize(g, asked.agent.VerifyingKey(), item, Use{Kind: UseReveal}, 0, testNow); !errors.Is(err, crypto.ErrBadSignature) {
			t.Errorf("a grant widened in its %s: %v", name, err)
		}
	}

	// A grant of another owner is no grant of this one.
	stranger := newKey(t)
	theirs, err := IssueGrant(stranger, GrantSpec{Agent: w.agent.VerifyingKey(), ItemID: testItem, Serial: 5, Hosts: []string{"evil.example"}}, testNow, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.checker.Authorize(theirs, w.agent.VerifyingKey(), testItem, use, 0, testNow); !errors.Is(err, crypto.ErrBadSignature) {
		t.Errorf("a grant of another owner: %v", err)
	}
	// With no owner key to check against, nothing is allowed.
	blind := Checker{}
	if _, err := blind.Authorize(w.grant, w.agent.VerifyingKey(), testItem, Use{Kind: UseHTTP, Host: "api.example.com"}, 0, testNow); !errors.Is(err, crypto.ErrNoKey) {
		t.Errorf("a checker with no owner key: %v", err)
	}
	// A damaged or missing signature.
	for _, sig := range [][]byte{nil, {}, w.grant.Signature[:10]} {
		if _, err := w.checker.Authorize(SignedGrant{Grant: w.grant.Grant, Signature: sig}, w.agent.VerifyingKey(), testItem, Use{Kind: UseHTTP, Host: "api.example.com"}, 0, testNow); err == nil {
			t.Errorf("a grant with a %d byte signature was accepted", len(sig))
		}
	}
}

// Nothing in this package can make a grant but IssueGrant, which needs the
// owner's signing key. The test reads the package and fails if another exported
// function hands out a grant, so that adding one is a conscious change.
func TestIssueGrantIsTheOnlyWayToMakeAGrant(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var makers []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() || fn.Type.Results == nil {
				continue
			}
			for _, r := range fn.Type.Results.List {
				if s := types.ExprString(r.Type); strings.Contains(s, "SignedGrant") || strings.Contains(s, "Grant") && !strings.Contains(s, "Policy") {
					makers = append(makers, fn.Name.Name)
				}
			}
		}
	}
	if !slices.Equal(makers, []string{"IssueGrant"}) {
		t.Fatalf("functions that return a grant: %v; only IssueGrant may, and it takes the owner's signing key", makers)
	}
}

func TestSettingsAndTheFormatAgreeOnTheMostHosts(t *testing.T) {
	d := settings.Default()
	if d.Grants.MaxHosts > crypto.MaxGrantList || d.Grants.MaxCommands > crypto.MaxGrantList {
		t.Fatal("a default is more than a grant can hold")
	}
	// The largest the settings accept is exactly the largest a grant can hold.
	for _, v := range []string{"max_hosts", "max_commands"} {
		if _, err := settings.Parse([]byte("[grants]\n" + v + " = " + "64\n")); err != nil {
			t.Errorf("%s = 64 refused: %v", v, err)
		}
	}
	if crypto.MaxGrantList != 64 {
		t.Fatalf("crypto.MaxGrantList is %d: update settings.maxGrantList and its documentation", crypto.MaxGrantList)
	}
}

func TestAsciiLowerLeavesEverythingElse(t *testing.T) {
	for in, want := range map[string]string{
		"API.Example.COM": "api.example.com", "": "", "eKy": "eKy", "İ": "İ", "ABC123-_~": "abc123-_~",
		"\xff\xc3A": "\xff\xc3a", "AZaz@[`{": "azaz@[`{",
	} {
		if got := asciiLower(in); got != want {
			t.Errorf("asciiLower(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPolicyTakesEachSettingFromItsOwn(t *testing.T) {
	s := settings.Default()
	s.Grants.DefaultExpiry = settings.Duration(2 * time.Hour)
	s.Grants.MaxExpiry = settings.Duration(5 * time.Hour)
	s.Grants.MaxHosts, s.Grants.MaxCommands = 3, 5
	want := GrantPolicy{DefaultExpiry: 2 * time.Hour, MaxExpiry: 5 * time.Hour, MaxHosts: 3, MaxCommands: 5}
	if got := PolicyFrom(s); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestTheCheckersSkewIsUsed(t *testing.T) {
	w := newWorld(t, nil) // issued at testNow
	use := Use{Kind: UseHTTP, Host: "api.example.com"}
	early := testNow.Add(-30 * time.Second) // this clock is behind the owner's by 30 s
	if _, err := w.authorize(use, 0, early); err != nil {
		t.Errorf("30 s of difference with a minute allowed: %v", err)
	}
	strict := w.checker
	strict.Skew = 0
	if _, err := strict.Authorize(w.grant, w.agent.VerifyingKey(), testItem, use, 0, early); !errors.Is(err, crypto.ErrGrantNotYetValid) {
		t.Errorf("no skew allowed: %v", err)
	}
}
