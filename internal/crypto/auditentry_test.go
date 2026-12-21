package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"
)

// auditErrors are all the errors the audit entry functions can return. They are
// constants, so none of them can hold any of the data.
var auditErrors = []error{
	ErrBadAuditEntry, ErrNoKey, ErrMalformedSignature, ErrUnsupportedFormat,
	ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

type auditFixture struct {
	key   *SigningKey
	entry AuditEntry
	sig   []byte
}

// fakeHash fills a hash with one repeated byte, so a test can tell which hash it
// is looking at.
func fakeHash(b byte) AuditHash {
	var h AuditHash
	for i := range h {
		h[i] = b
	}
	return h
}

// testAuditEntry is a complete entry that is not the first.
func testAuditEntry() AuditEntry {
	return AuditEntry{
		Seq:       7,
		Time:      1_700_000_000,
		ActorKind: ActorAgent,
		Actor:     [AuditIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Action:    300,
		Result:    1,
		Item:      [AuditIDSize]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
		Request:   fakeHash(0x5a),
		Prev:      fakeHash(0xa5),
		Host:      "api.example.com",
		Command:   "/usr/bin/deploy",
	}
}

func newAuditFixture(tb testing.TB) auditFixture {
	tb.Helper()
	key := newTestSigningKey(tb)
	tb.Cleanup(key.Destroy)
	e := testAuditEntry()
	sig, err := SignAuditEntry(key, e)
	if err != nil {
		tb.Fatalf("SignAuditEntry: %v", err)
	}
	return auditFixture{key: key, entry: e, sig: sig}
}

func withEntry(e AuditEntry, change func(*AuditEntry)) AuditEntry {
	change(&e)
	return e
}

// modelAuditEntry writes the signed bytes of an entry the way the spec says,
// without using the code under test.
func modelAuditEntry(e AuditEntry) []byte {
	var b []byte
	b = append(b, 1, 3)
	b = binary.BigEndian.AppendUint64(b, e.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(e.Time)) //nolint:gosec // checked to be 0 or more
	b = append(b, byte(e.ActorKind))
	b = append(b, e.Actor[:]...)
	b = binary.BigEndian.AppendUint16(b, e.Action)
	b = append(b, e.Result)
	b = append(b, e.Item[:]...)
	b = append(b, e.Request[:]...)
	b = append(b, e.Prev[:]...)
	b = append(b, byte(len(e.Host))) //nolint:gosec // at most 255 in the model
	b = append(b, e.Host...)
	b = append(b, byte(len(e.Command))) //nolint:gosec // at most 255 in the model
	return append(b, e.Command...)
}

// modelAuditHash is the link hash as the spec writes it.
func modelAuditHash(e AuditEntry, sig []byte) AuditHash {
	h := sha512.New()
	h.Write([]byte("q-coffer/v1/audit-link\x00"))
	h.Write(modelAuditEntry(e))
	h.Write(sig)
	var out AuditHash
	h.Sum(out[:0])
	return out
}

func TestAuditEntrySignsAndVerifies(t *testing.T) {
	f := newAuditFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyAuditEntry(f.key.VerifyingKey(), f.entry, f.sig); err != nil {
		t.Fatal(err)
	}
	again, err := SignAuditEntry(f.key, f.entry)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyAuditEntry(f.key.VerifyingKey(), f.entry, again); err != nil {
		t.Fatal(err)
	}
}

func TestAuditEntryBytesAreTheSpecifiedLayout(t *testing.T) {
	f := newAuditFixture(t)
	got, err := f.entry.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := modelAuditEntry(f.entry); !bytes.Equal(got, want) {
		t.Fatalf("the entry is not laid out as the spec says:\n got %x\nwant %x", got, want)
	}
	if auditFixedLen != 182 {
		t.Fatalf("the fixed part is %d bytes, the spec says 182", auditFixedLen)
	}
	if want := 182 + 1 + len(f.entry.Host) + 1 + len(f.entry.Command); len(got) != want {
		t.Fatalf("an entry is %d bytes, want %d", len(got), want)
	}
	if err := Verify(f.key.VerifyingKey(), PurposeAudit, got, f.sig); err != nil {
		t.Fatalf("the signature is not over the specified bytes: %v", err)
	}
	// Without a host and a program it is the fixed part and two zero bytes.
	bare := withEntry(f.entry, func(e *AuditEntry) { e.Host, e.Command = "", "" })
	b, err := bare.encode()
	if err != nil || len(b) != 184 || b[182] != 0 || b[183] != 0 {
		t.Fatalf("an entry with no host or program should end in two zero lengths: %d bytes, %v", len(b), err)
	}
}

// Whatever one field gives up, its neighbour must not take: two entries that
// differ anywhere never have the same bytes, and a signature of one is no
// signature of the other.
func TestTwoDifferentAuditEntriesNeverShareBytes(t *testing.T) {
	f := newAuditFixture(t)
	base := f.entry
	flip := func(b *[AuditHashSize]byte, i int) { b[i] ^= 1 }

	mutate := map[string]func(e *AuditEntry){
		"seq up":                func(e *AuditEntry) { e.Seq++ },
		"seq down":              func(e *AuditEntry) { e.Seq-- },
		"seq 256 more":          func(e *AuditEntry) { e.Seq += 256 },
		"time up":               func(e *AuditEntry) { e.Time++ },
		"time 256 more":         func(e *AuditEntry) { e.Time += 256 },
		"actor kind owner":      func(e *AuditEntry) { e.ActorKind = ActorOwner },
		"actor kind device":     func(e *AuditEntry) { e.ActorKind = ActorDevice },
		"actor, first byte":     func(e *AuditEntry) { e.Actor[0] ^= 1 },
		"actor, last byte":      func(e *AuditEntry) { e.Actor[AuditIDSize-1] ^= 1 },
		"action up":             func(e *AuditEntry) { e.Action++ },
		"action 256 more":       func(e *AuditEntry) { e.Action += 256 },
		"result up":             func(e *AuditEntry) { e.Result++ },
		"item, first byte":      func(e *AuditEntry) { e.Item[0] ^= 1 },
		"item, last byte":       func(e *AuditEntry) { e.Item[AuditIDSize-1] ^= 1 },
		"no item":               func(e *AuditEntry) { e.Item = [AuditIDSize]byte{} },
		"request, first byte":   func(e *AuditEntry) { flip(&e.Request, 0) },
		"request, last byte":    func(e *AuditEntry) { flip(&e.Request, AuditHashSize-1) },
		"no request":            func(e *AuditEntry) { e.Request = [AuditHashSize]byte{} },
		"prev, first byte":      func(e *AuditEntry) { e.Prev[0] ^= 1 },
		"prev, last byte":       func(e *AuditEntry) { e.Prev[AuditHashSize-1] ^= 1 },
		"host changed":          func(e *AuditEntry) { e.Host = "api.example.org" },
		"host shorter":          func(e *AuditEntry) { e.Host = "api.example.co" },
		"no host":               func(e *AuditEntry) { e.Host = "" },
		"command changed":       func(e *AuditEntry) { e.Command = "/usr/bin/deplox" },
		"command is a bare one": func(e *AuditEntry) { e.Command = "deploy" },
		"no command":            func(e *AuditEntry) { e.Command = "" },
		// The two text fields sit side by side: a byte that moves from one to the
		// other must change the bytes, which only their lengths can do.
		"a byte moves from the command to the host": func(e *AuditEntry) {
			e.Host, e.Command = "a", "bc"
		},
		"a byte moves back": func(e *AuditEntry) {
			e.Host, e.Command = "ab", "c"
		},
		"host and command swapped": func(e *AuditEntry) { e.Host, e.Command = "bc", "a" },
	}
	seen := map[string]string{}
	baseBytes, err := base.encode()
	if err != nil {
		t.Fatal(err)
	}
	seen[string(baseBytes)] = "the base entry"
	for name, change := range mutate {
		e := withEntry(base, change)
		b, err := e.encode()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if other, dup := seen[string(b)]; dup {
			t.Errorf("%s has the same bytes as %s", name, other)
		}
		seen[string(b)] = name
		if err := VerifyAuditEntry(f.key.VerifyingKey(), e, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: the old signature gave %v, want a bad signature", name, err)
		}
	}
}

func TestAnIncompleteAuditEntryIsRefusedEverywhere(t *testing.T) {
	f := newAuditFixture(t)
	first := withEntry(f.entry, func(e *AuditEntry) { e.Seq, e.Prev = 1, AuditHash{} })
	server := withEntry(f.entry, func(e *AuditEntry) { e.ActorKind, e.Actor = ActorServer, [AuditIDSize]byte{} })
	for _, ok := range []AuditEntry{first, server, withEntry(f.entry, func(e *AuditEntry) { e.Seq = math.MaxInt64 }),
		withEntry(f.entry, func(e *AuditEntry) { e.Time = 0 })} {
		if _, err := SignAuditEntry(f.key, ok); err != nil {
			t.Errorf("a good entry was refused: %v (%+v)", err, ok)
		}
	}

	bad := map[string]AuditEntry{
		"no number":                    withEntry(f.entry, func(e *AuditEntry) { e.Seq = 0 }),
		"a number too large to keep":   withEntry(f.entry, func(e *AuditEntry) { e.Seq = math.MaxInt64 + 1 }),
		"a negative time":              withEntry(f.entry, func(e *AuditEntry) { e.Time = -1 }),
		"no action":                    withEntry(f.entry, func(e *AuditEntry) { e.Action = 0 }),
		"no result":                    withEntry(f.entry, func(e *AuditEntry) { e.Result = 0 }),
		"no kind of actor":             withEntry(f.entry, func(e *AuditEntry) { e.ActorKind = 0 }),
		"a kind of actor nobody knows": withEntry(f.entry, func(e *AuditEntry) { e.ActorKind = 5 }),
		"an agent with no id":          withEntry(f.entry, func(e *AuditEntry) { e.Actor = [AuditIDSize]byte{} }),
		"an owner with no id":          withEntry(f.entry, func(e *AuditEntry) { e.ActorKind, e.Actor = ActorOwner, [AuditIDSize]byte{} }),
		"a server with an id":          withEntry(f.entry, func(e *AuditEntry) { e.ActorKind = ActorServer }),
		"the first entry with a link":  withEntry(first, func(e *AuditEntry) { e.Prev = fakeHash(1) }),
		"a later entry with no link":   withEntry(f.entry, func(e *AuditEntry) { e.Prev = AuditHash{} }),
		"a host with a port":           withEntry(f.entry, func(e *AuditEntry) { e.Host = "api.example.com:443" }),
		"a host in capitals":           withEntry(f.entry, func(e *AuditEntry) { e.Host = "API.example.com" }),
		"a host with a space":          withEntry(f.entry, func(e *AuditEntry) { e.Host = "api example.com" }),
		"a host that is a secret":      withEntry(f.entry, func(e *AuditEntry) { e.Host = "test-value-not-a-real-secret!" }),
		"a too long host":              withEntry(f.entry, func(e *AuditEntry) { e.Host = strings.Repeat("a", 256) }),
		"a command with outer space":   withEntry(f.entry, func(e *AuditEntry) { e.Command = " deploy" }),
		"a command with a newline":     withEntry(f.entry, func(e *AuditEntry) { e.Command = "deploy\nnow" }),
		"a command with a relative path": withEntry(f.entry, func(e *AuditEntry) {
			e.Command = "../bin/deploy"
		}),
		"a too long command": withEntry(f.entry, func(e *AuditEntry) { e.Command = "/" + strings.Repeat("a", 255) }),
	}
	for name, e := range bad {
		if _, err := SignAuditEntry(f.key, e); !errors.Is(err, ErrBadAuditEntry) {
			t.Errorf("sign, %s: got %v, want ErrBadAuditEntry", name, err)
		}
		if err := VerifyAuditEntry(f.key.VerifyingKey(), e, f.sig); !errors.Is(err, ErrBadAuditEntry) {
			t.Errorf("verify, %s: got %v, want ErrBadAuditEntry", name, err)
		}
		if _, err := AuditEntryHash(e, f.sig); !errors.Is(err, ErrBadAuditEntry) {
			t.Errorf("hash, %s: got %v, want ErrBadAuditEntry", name, err)
		}
	}
}

func TestAuditEntrySignatureFailures(t *testing.T) {
	f := newAuditFixture(t)
	pub := f.key.VerifyingKey()

	other := newTestSigningKey(t)
	defer other.Destroy()
	if err := VerifyAuditEntry(other.VerifyingKey(), f.entry, f.sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key: %v", err)
	}

	// Every purpose but the audit one fails for the same bytes and the same key.
	msg, _ := f.entry.encode()
	for _, p := range []Purpose{PurposeGrant, PurposeRequest, PurposePairing, PurposeRelease, PurposeItem} {
		sig, err := Sign(f.key, p, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyAuditEntry(pub, f.entry, sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a signature for purpose %v was accepted as an audit signature: %v", p, err)
		}
	}

	for _, tc := range []struct {
		name string
		sig  []byte
		want error
	}{
		{"nil", nil, ErrMalformedSignature},
		{"cut", f.sig[:len(f.sig)-1], ErrMalformedSignature},
		{"padded", append(bytes.Clone(f.sig), 0), ErrMalformedSignature},
		{"unknown format", append([]byte{2}, f.sig[1:]...), ErrUnsupportedFormat},
		{"unknown algorithm", append([]byte{1, 2}, f.sig[2:]...), ErrUnsupportedFormat},
	} {
		if err := VerifyAuditEntry(pub, f.entry, tc.sig); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	for i := range f.sig {
		if i%97 != 0 && i != len(f.sig)-1 {
			continue
		}
		bad := bytes.Clone(f.sig)
		bad[i] ^= 0x01
		if err := VerifyAuditEntry(pub, f.entry, bad); err == nil {
			t.Errorf("a signature with byte %d changed was accepted", i)
		}
	}
	var none VerifyingKey
	if err := VerifyAuditEntry(none, f.entry, f.sig); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: got %v", err)
	}
	if _, err := SignAuditEntry(nil, f.entry); !errors.Is(err, ErrNoKey) {
		t.Errorf("no signing key: got %v", err)
	}
	dead := newTestSigningKey(t)
	dead.Destroy()
	if _, err := SignAuditEntry(dead, f.entry); !errors.Is(err, ErrNoKey) {
		t.Errorf("a destroyed signing key: got %v", err)
	}
}

func TestAuditEntryHashLinksTheWholeEntryAndItsSignature(t *testing.T) {
	f := newAuditFixture(t)
	got, err := AuditEntryHash(f.entry, f.sig)
	if err != nil {
		t.Fatal(err)
	}
	if want := modelAuditHash(f.entry, f.sig); got != want {
		t.Fatalf("the link is not what the spec says:\n got %x\nwant %x", got, want)
	}
	if got.IsZero() {
		t.Fatal("a link is never all zeros")
	}
	again, _ := AuditEntryHash(f.entry, f.sig)
	if again != got {
		t.Fatal("the same entry and signature must give the same link")
	}

	// A second signature of the same entry is just as valid, and gives another
	// link: the next entry pins the exact signature of this one.
	second, err := SignAuditEntry(f.key, f.entry)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := AuditEntryHash(f.entry, second); h == got {
		t.Error("two signatures of one entry gave the same link")
	}

	// Every field, and every byte of the signature, is in the link.
	seen := map[AuditHash]bool{got: true}
	for name, change := range map[string]func(e *AuditEntry){
		"seq":     func(e *AuditEntry) { e.Seq++ },
		"time":    func(e *AuditEntry) { e.Time++ },
		"actor":   func(e *AuditEntry) { e.Actor[3] ^= 1 },
		"action":  func(e *AuditEntry) { e.Action++ },
		"result":  func(e *AuditEntry) { e.Result++ },
		"item":    func(e *AuditEntry) { e.Item[3] ^= 1 },
		"request": func(e *AuditEntry) { e.Request[3] ^= 1 },
		"prev":    func(e *AuditEntry) { e.Prev[3] ^= 1 },
		"host":    func(e *AuditEntry) { e.Host = "api.example.net" },
		"command": func(e *AuditEntry) { e.Command = "deploy" },
	} {
		h, err := AuditEntryHash(withEntry(f.entry, change), f.sig)
		if err != nil || seen[h] {
			t.Errorf("changing the %s did not change the link (%v)", name, err)
		}
		seen[h] = true
	}
	for _, i := range []int{2, 3, 100, len(f.sig) / 2, len(f.sig) - 1} {
		bad := bytes.Clone(f.sig)
		bad[i] ^= 1
		h, err := AuditEntryHash(f.entry, bad)
		if err != nil || seen[h] {
			t.Errorf("changing signature byte %d did not change the link (%v)", i, err)
		}
		seen[h] = true
	}

	// The label keeps the link apart from a plain hash of the same bytes.
	plain := sha512.New()
	plain.Write(modelAuditEntry(f.entry))
	plain.Write(f.sig)
	if bytes.Equal(plain.Sum(nil), got[:]) {
		t.Error("the link is a plain hash of the entry and signature, without its label")
	}

	for name, sig := range map[string][]byte{
		"nil": nil, "cut": f.sig[:len(f.sig)-1], "padded": append(bytes.Clone(f.sig), 0),
	} {
		if _, err := AuditEntryHash(f.entry, sig); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s signature: got %v", name, err)
		}
	}
	if _, err := AuditEntryHash(f.entry, append([]byte{9, 1}, f.sig[2:]...)); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("unknown format: got %v", err)
	}
}

func TestAuditEntryFunctionsLeaveTheirArgumentsAlone(t *testing.T) {
	f := newAuditFixture(t)
	sig := bytes.Clone(f.sig)
	_ = VerifyAuditEntry(f.key.VerifyingKey(), f.entry, f.sig)
	_, _ = AuditEntryHash(f.entry, f.sig)
	if !bytes.Equal(sig, f.sig) {
		t.Fatal("a signature was changed")
	}
}

func TestAuditEntryErrorsHoldNoData(t *testing.T) {
	f := newAuditFixture(t)
	bad := withEntry(f.entry, func(e *AuditEntry) { e.Host = "test-value-not-a-real-secret!" })
	_, err := SignAuditEntry(f.key, bad)
	if err == nil || strings.Contains(err.Error(), "not-a-real-secret") {
		t.Fatalf("the error must not repeat what it was given: %v", err)
	}
}

func FuzzVerifyAuditEntry(f *testing.F) {
	fx := newAuditFixture(f)
	pub := fx.key.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	e := fx.entry
	add := func(e AuditEntry, sig []byte) {
		f.Add(e.Seq, e.Time, uint8(e.ActorKind), e.Actor[:], e.Action, e.Result, e.Item[:], e.Request[:], e.Prev[:], e.Host, e.Command, sig)
	}
	add(e, fx.sig)
	add(withEntry(e, func(e *AuditEntry) { e.Seq++ }), fx.sig)
	add(withEntry(e, func(e *AuditEntry) { e.Seq, e.Prev = 1, AuditHash{} }), fx.sig)
	add(withEntry(e, func(e *AuditEntry) { e.ActorKind, e.Actor = ActorServer, [AuditIDSize]byte{} }), fx.sig)
	add(withEntry(e, func(e *AuditEntry) { e.Host = "api.example.org" }), fx.sig)
	add(withEntry(e, func(e *AuditEntry) { e.Host, e.Command = "a", "bc" }), fx.sig)
	add(e, fx.sig[:len(fx.sig)-1])
	add(AuditEntry{}, nil)

	f.Fuzz(func(t *testing.T, seq uint64, at int64, kind uint8, actor []byte, action uint16, result uint8,
		item, request, prev []byte, host, command string, sig []byte) {
		var rec AuditEntry
		rec.Seq, rec.Time, rec.ActorKind, rec.Action, rec.Result = seq, at, ActorKind(kind), action, result
		copy(rec.Actor[:], actor)
		copy(rec.Item[:], item)
		copy(rec.Request[:], request)
		copy(rec.Prev[:], prev)
		rec.Host, rec.Command = host, command
		err := VerifyAuditEntry(pub, rec, sig)

		// The model: the entry is complete, and the signature is a good ML-DSA-65
		// signature over the bytes the spec lays out.
		complete := seq >= 1 && seq <= math.MaxInt64 && at >= 0 && action != 0 && result != 0 &&
			kind >= 1 && kind <= 4 && (kind == 4) == (rec.Actor == [AuditIDSize]byte{}) &&
			(seq == 1) == (rec.Prev == AuditHash{}) &&
			(host == "" || ValidGrantHost(host)) && (command == "" || ValidGrantCommand(command))
		wantAccept := complete && len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelAuditEntry(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/audit"}) == nil
		if (err == nil) != wantAccept {
			t.Fatalf("VerifyAuditEntry gave %v, but the model says accepted=%v", err, wantAccept)
		}
		if err != nil {
			requireOneOf(t, err, auditErrors)
		}
		if err == nil && rec != fx.entry {
			t.Fatal("an entry that was never signed was accepted")
		}
	})
}

func FuzzAuditEntryHash(f *testing.F) {
	fx := newAuditFixture(f)
	e := fx.entry
	add := func(e AuditEntry, sig []byte) {
		f.Add(e.Seq, e.Time, uint8(e.ActorKind), e.Actor[:], e.Action, e.Result, e.Item[:], e.Request[:], e.Prev[:], e.Host, e.Command, sig)
	}
	add(e, fx.sig)
	add(e, fx.sig[:len(fx.sig)-1])
	add(e, append(bytes.Clone(fx.sig), 7))
	add(e, append([]byte{2}, fx.sig[1:]...))
	add(withEntry(e, func(e *AuditEntry) { e.Seq = 0 }), fx.sig)
	add(AuditEntry{}, nil)

	f.Fuzz(func(t *testing.T, seq uint64, at int64, kind uint8, actor []byte, action uint16, result uint8,
		item, request, prev []byte, host, command string, sig []byte) {
		var rec AuditEntry
		rec.Seq, rec.Time, rec.ActorKind, rec.Action, rec.Result = seq, at, ActorKind(kind), action, result
		copy(rec.Actor[:], actor)
		copy(rec.Item[:], item)
		copy(rec.Request[:], request)
		copy(rec.Prev[:], prev)
		rec.Host, rec.Command = host, command
		got, err := AuditEntryHash(rec, sig)

		complete := seq >= 1 && seq <= math.MaxInt64 && at >= 0 && action != 0 && result != 0 &&
			kind >= 1 && kind <= 4 && (kind == 4) == (rec.Actor == [AuditIDSize]byte{}) &&
			(seq == 1) == (rec.Prev == AuditHash{}) &&
			(host == "" || ValidGrantHost(host)) && (command == "" || ValidGrantCommand(command))
		wantOK := complete && len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1
		if (err == nil) != wantOK {
			t.Fatalf("AuditEntryHash gave %v, but the model says ok=%v", err, wantOK)
		}
		if err != nil {
			requireOneOf(t, err, auditErrors)
			return
		}
		if want := modelAuditHash(rec, sig); got != want {
			t.Fatalf("the link differs from the model:\n got %x\nwant %x", got, want)
		}
	})
}
