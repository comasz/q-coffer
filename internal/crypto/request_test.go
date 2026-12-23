package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

// requestErrors are all the errors the request functions can return. They are
// constants, so none of them can hold any of the data.
var requestErrors = []error{
	ErrBadRequest, ErrRequestStale, ErrNoKey, ErrMalformedSignature, ErrUnsupportedFormat,
	ErrBadSignature, ErrBadPurpose, ErrEmptyMessage,
}

// requestNow is the clock the request tests use.
var requestNow = time.Unix(1_700_000_000, 0)

const requestSkew = 60 * time.Second

func testRequestRecord() RequestRecord {
	return RequestRecord{
		Signer: [RequestSignerSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Time:   requestNow.Unix(),
		Nonce:  [RequestNonceSize]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
		Method: "POST",
		Host:   "vault.example.com",
		Target: "/v1/items?after=7&limit=10",
		Body:   []byte(`{"note":"test-value-not-a-real-secret"}`),
	}
}

type requestFixture struct {
	key *SigningKey
	rec RequestRecord
	sig []byte
}

func newRequestFixture(tb testing.TB) requestFixture {
	tb.Helper()
	key := newTestSigningKey(tb)
	tb.Cleanup(key.Destroy)
	rec := testRequestRecord()
	sig, err := SignRequest(key, rec)
	if err != nil {
		tb.Fatalf("SignRequest: %v", err)
	}
	return requestFixture{key: key, rec: rec, sig: sig}
}

func withRequest(r RequestRecord, change func(*RequestRecord)) RequestRecord {
	r.Body = bytes.Clone(r.Body)
	change(&r)
	return r
}

// modelRequest writes the signed bytes of a request the way the spec says,
// without using the code under test.
func modelRequest(r RequestRecord) []byte {
	var b []byte
	b = append(b, 1, 4)
	b = append(b, r.Signer[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.Time)) //nolint:gosec // positive in the model
	b = append(b, r.Nonce[:]...)
	h := sha512.Sum512(r.Body)
	b = append(b, h[:]...)
	b = append(b, byte(len(r.Method))) //nolint:gosec // short in the model
	b = append(b, r.Method...)
	b = append(b, byte(len(r.Host))) //nolint:gosec // at most 255 in the model
	b = append(b, r.Host...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.Target))) //nolint:gosec // at most 2048 in the model
	return append(b, r.Target...)
}

func modelRequestHash(r RequestRecord, sig []byte) [AuditHashSize]byte {
	h := sha512.New()
	h.Write([]byte("q-coffer/v1/request-hash\x00"))
	h.Write(modelRequest(r))
	h.Write(sig)
	var out [AuditHashSize]byte
	h.Sum(out[:0])
	return out
}

func TestRequestSignsAndVerifies(t *testing.T) {
	f := newRequestFixture(t)
	if len(f.sig) != signatureLen {
		t.Fatalf("signature is %d bytes, want %d", len(f.sig), signatureLen)
	}
	if err := VerifyRequest(f.key.VerifyingKey(), f.rec, f.sig, requestNow, requestSkew); err != nil {
		t.Fatal(err)
	}
	again, err := SignRequest(f.key, f.rec)
	if err != nil || bytes.Equal(again, f.sig) {
		t.Fatalf("the second signature should be new and good: %v", err)
	}
	if err := VerifyRequest(f.key.VerifyingKey(), f.rec, again, requestNow, requestSkew); err != nil {
		t.Fatal(err)
	}
	// An empty body and a nil body are the same request.
	empty := withRequest(f.rec, func(r *RequestRecord) { r.Body = []byte{} })
	nilBody := withRequest(f.rec, func(r *RequestRecord) { r.Body = nil })
	if !bytes.Equal(mustEncode(t, empty), mustEncode(t, nilBody)) {
		t.Fatal("an empty body and no body must be signed the same way")
	}
}

func mustEncode(tb testing.TB, r RequestRecord) []byte {
	tb.Helper()
	b, err := r.encode()
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func TestRequestBytesAreTheSpecifiedLayout(t *testing.T) {
	rec := testRequestRecord()
	got := mustEncode(t, rec)
	if !bytes.Equal(got, modelRequest(rec)) {
		t.Fatalf("the signed bytes are not the layout in the spec:\n got %x\nwant %x", got, modelRequest(rec))
	}
	if want := requestFixedLen + 1 + len(rec.Method) + 1 + len(rec.Host) + 2 + len(rec.Target); len(got) != want {
		t.Fatalf("length %d, want %d", len(got), want)
	}
	if requestFixedLen != 106 {
		t.Fatalf("the fixed part is %d bytes, the spec says 106", requestFixedLen)
	}
}

// Every field is covered: a request that differs in any one field has other
// signed bytes, so the signature of one does not fit the other.
func TestEveryFieldOfARequestIsSigned(t *testing.T) {
	f := newRequestFixture(t)
	pub := f.key.VerifyingKey()
	changes := map[string]func(*RequestRecord){
		"signer":      func(r *RequestRecord) { r.Signer[15] ^= 1 },
		"time":        func(r *RequestRecord) { r.Time++ },
		"nonce":       func(r *RequestRecord) { r.Nonce[0] ^= 1 },
		"method":      func(r *RequestRecord) { r.Method = "PUT" },
		"host":        func(r *RequestRecord) { r.Host = "vault.example.org" },
		"target path": func(r *RequestRecord) { r.Target = "/v1/other?after=7&limit=10" },
		"target query": func(r *RequestRecord) {
			r.Target = "/v1/items?after=8&limit=10"
		},
		"no query":       func(r *RequestRecord) { r.Target = "/v1/items" },
		"body":           func(r *RequestRecord) { r.Body[0] ^= 1 },
		"body longer":    func(r *RequestRecord) { r.Body = append(r.Body, 0) },
		"body shorter":   func(r *RequestRecord) { r.Body = r.Body[:len(r.Body)-1] },
		"body removed":   func(r *RequestRecord) { r.Body = nil },
		"body to an id":  func(r *RequestRecord) { r.Body = []byte("x") },
		"method to host": func(r *RequestRecord) { r.Method, r.Host = "GET", "post"+r.Host },
	}
	for name, change := range changes {
		other := withRequest(f.rec, change)
		if err := VerifyRequest(pub, other, f.sig, requestNow, requestSkew); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: a changed request gave %v, want ErrBadSignature", name, err)
		}
	}
}

// Two different requests never share their signed bytes, whatever fields the
// bytes are moved between.
func TestNoTwoRequestsShareTheirSignedBytes(t *testing.T) {
	base := testRequestRecord()
	seen := map[string]string{}
	add := func(name string, r RequestRecord) {
		t.Helper()
		b := string(mustEncode(t, r))
		if other, ok := seen[b]; ok {
			t.Errorf("%s and %s have the same signed bytes", name, other)
		}
		seen[b] = name
	}
	add("base", base)
	// Characters move from the host to the target and back, and from the method.
	for i := 1; i < len(base.Host); i++ {
		for _, host := range []string{base.Host[:i]} {
			add("host cut "+host, withRequest(base, func(r *RequestRecord) {
				r.Host, r.Target = host, "/"+base.Host[i:]+base.Target
			}))
		}
	}
	add("get, then host", withRequest(base, func(r *RequestRecord) { r.Method = "GET" }))
	add("head", withRequest(base, func(r *RequestRecord) { r.Method = "HEAD" }))
	add("delete", withRequest(base, func(r *RequestRecord) { r.Method = "DELETE" }))
	add("patch", withRequest(base, func(r *RequestRecord) { r.Method = "PATCH" }))
	add("put", withRequest(base, func(r *RequestRecord) { r.Method = "PUT" }))
	add("target starts differently", withRequest(base, func(r *RequestRecord) { r.Target = "/" + base.Target }))
	add("target with a query mark", withRequest(base, func(r *RequestRecord) { r.Target = "/v1/items?" }))
}

func TestARequestThatIsNotCompleteIsRefused(t *testing.T) {
	f := newRequestFixture(t)
	pub := f.key.VerifyingKey()
	bad := map[string]func(*RequestRecord){
		"no signer":           func(r *RequestRecord) { r.Signer = [RequestSignerSize]byte{} },
		"no nonce":            func(r *RequestRecord) { r.Nonce = [RequestNonceSize]byte{} },
		"zero time":           func(r *RequestRecord) { r.Time = 0 },
		"negative time":       func(r *RequestRecord) { r.Time = -1 },
		"no method":           func(r *RequestRecord) { r.Method = "" },
		"lower-case method":   func(r *RequestRecord) { r.Method = "get" },
		"unknown method":      func(r *RequestRecord) { r.Method = "TRACE" },
		"connect":             func(r *RequestRecord) { r.Method = "CONNECT" },
		"options":             func(r *RequestRecord) { r.Method = "OPTIONS" },
		"no host":             func(r *RequestRecord) { r.Host = "" },
		"upper-case host":     func(r *RequestRecord) { r.Host = "Vault.example.com" },
		"host with a path":    func(r *RequestRecord) { r.Host = "vault.example.com" + "/x" },
		"host with a space":   func(r *RequestRecord) { r.Host = "vault example.com" },
		"host with a bracket": func(r *RequestRecord) { r.Host = "vault.example.com}" },
		"host with at":        func(r *RequestRecord) { r.Host = "a@b" },
		"host with a letter":  func(r *RequestRecord) { r.Host = "vault.exämple.com" },
		"long host":           func(r *RequestRecord) { r.Host = strings.Repeat("a", MaxRequestHost+1) },
		"no target":           func(r *RequestRecord) { r.Target = "" },
		"relative target":     func(r *RequestRecord) { r.Target = "v1/items" },
		"absolute target":     func(r *RequestRecord) { r.Target = "https://vault.example.com/v1" },
		"target with space":   func(r *RequestRecord) { r.Target = "/v1/a b" },
		"target with a line":  func(r *RequestRecord) { r.Target = "/v1/a\r\nX: y" },
		"target with a tab":   func(r *RequestRecord) { r.Target = "/v1/a\tb" },
		"target with a nul":   func(r *RequestRecord) { r.Target = "/v1/a\x00" },
		"target with a high":  func(r *RequestRecord) { r.Target = "/v1/ä" },
		"target with a del":   func(r *RequestRecord) { r.Target = "/v1/\x7f" },
		"target fragment":     func(r *RequestRecord) { r.Target = "/v1/a#b" },
		"long target":         func(r *RequestRecord) { r.Target = "/" + strings.Repeat("a", MaxRequestTarget) },
	}
	for name, change := range bad {
		rec := withRequest(f.rec, change)
		if sig, err := SignRequest(f.key, rec); !errors.Is(err, ErrBadRequest) || sig != nil {
			t.Errorf("%s: SignRequest gave %v, %d bytes", name, err, len(sig))
		}
		if err := VerifyRequest(pub, rec, f.sig, requestNow, requestSkew); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: VerifyRequest gave %v", name, err)
		}
		if _, err := RequestHash(rec, f.sig); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: RequestHash gave %v", name, err)
		}
	}
	// The longest allowed host and target are fine.
	long := withRequest(f.rec, func(r *RequestRecord) {
		r.Host = strings.Repeat("a", MaxRequestHost)
		r.Target = "/" + strings.Repeat("a", MaxRequestTarget-1)
	})
	sig, err := SignRequest(f.key, long)
	if err != nil {
		t.Fatalf("the longest request: %v", err)
	}
	if err := VerifyRequest(pub, long, sig, requestNow, requestSkew); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		if _, err := SignRequest(f.key, withRequest(f.rec, func(r *RequestRecord) { r.Method = m })); err != nil {
			t.Errorf("method %s: %v", m, err)
		}
	}
	for _, h := range []string{"127.0.0.1", "::1", "[::1]:8443", "[2001:db8::1]", "2001:db8::1", "localhost", "localhost:8443", "a-b.example.com"} {
		if _, err := SignRequest(f.key, withRequest(f.rec, func(r *RequestRecord) { r.Host = h })); err != nil {
			t.Errorf("host %s: %v", h, err)
		}
	}
}

func TestRequestTimeWindow(t *testing.T) {
	f := newRequestFixture(t)
	pub := f.key.VerifyingKey()
	at := func(offset int64) RequestRecord {
		return withRequest(f.rec, func(r *RequestRecord) { r.Time = requestNow.Unix() + offset })
	}
	sign := func(r RequestRecord) []byte {
		sig, err := SignRequest(f.key, r)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	for _, c := range []struct {
		name   string
		offset int64
		skew   time.Duration
		want   error
	}{
		{"now", 0, requestSkew, nil},
		{"60 s old", -60, requestSkew, nil},
		{"60 s ahead", 60, requestSkew, nil},
		{"61 s old", -61, requestSkew, ErrRequestStale},
		{"61 s ahead", 61, requestSkew, ErrRequestStale},
		{"a day old", -86400, requestSkew, ErrRequestStale},
		{"a day ahead", 86400, requestSkew, ErrRequestStale},
		{"no skew, now", 0, 0, nil},
		{"no skew, 1 s old", -1, 0, ErrRequestStale},
		{"negative skew is none, now", 0, -time.Hour, nil},
		{"negative skew is none, 1 s", 1, -time.Hour, ErrRequestStale},
		{"half a second of skew is none", 1, 500 * time.Millisecond, ErrRequestStale},
		{"far ahead", math.MaxInt64 - 5, requestSkew, ErrRequestStale},
		{"far ahead with the largest skew", math.MaxInt64, math.MaxInt64, ErrRequestStale},
	} {
		rec := at(c.offset)
		if c.offset > 1<<40 {
			rec.Time = c.offset
		}
		err := VerifyRequest(pub, rec, sign(rec), requestNow, c.skew)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// A request at the very end of time, checked at the very end of time, is
	// fresh: the sums behind the check must not overflow.
	end := withRequest(f.rec, func(r *RequestRecord) { r.Time = math.MaxInt64 })
	if err := VerifyRequest(pub, end, sign(end), time.Unix(math.MaxInt64, 0), requestSkew); err != nil {
		t.Errorf("a request at the end of time: %v", err)
	}
	if err := VerifyRequest(pub, end, sign(end), time.Unix(math.MaxInt64-61, 0), requestSkew); !errors.Is(err, ErrRequestStale) {
		t.Errorf("a request 61 s ahead at the end of time: %v", err)
	}
	// The zero time is never fresh, and nor is a clock that was never set.
	if err := VerifyRequest(pub, f.rec, f.sig, time.Time{}, requestSkew); !errors.Is(err, ErrRequestStale) {
		t.Errorf("zero now: got %v", err)
	}
	// A clock before 1970 does not overflow the check.
	if err := VerifyRequest(pub, f.rec, f.sig, time.Unix(math.MinInt64/2, 0), requestSkew); !errors.Is(err, ErrRequestStale) {
		t.Errorf("a clock long before 1970: got %v", err)
	}
	// A forged and stale request is reported as forged, never as merely old.
	old := at(-3600)
	if err := VerifyRequest(pub, old, f.sig, requestNow, requestSkew); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a forged old request: got %v, want ErrBadSignature", err)
	}
}

func TestARequestSignatureIsGoodForNoOtherPurpose(t *testing.T) {
	f := newRequestFixture(t)
	pub := f.key.VerifyingKey()
	msg := mustEncode(t, f.rec)
	for _, p := range []Purpose{PurposeGrant, PurposeAudit, PurposePairing, PurposeRelease, PurposeItem} {
		other, err := Sign(f.key, p, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRequest(pub, f.rec, other, requestNow, requestSkew); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a signature for %v was taken for a request: %v", p, err)
		}
		// And the other way round: a request signature is not good for them.
		if err := Verify(pub, p, msg, f.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a request signature was taken for %v: %v", p, err)
		}
	}
}

func TestARequestFromAnotherKeyIsRefused(t *testing.T) {
	f := newRequestFixture(t)
	stranger := newTestSigningKey(t)
	defer stranger.Destroy()
	if err := VerifyRequest(stranger.VerifyingKey(), f.rec, f.sig, requestNow, requestSkew); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	if err := VerifyRequest(VerifyingKey{}, f.rec, f.sig, requestNow, requestSkew); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: got %v", err)
	}
	if _, err := SignRequest(nil, f.rec); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil key: got %v", err)
	}
	gone := newTestSigningKey(t)
	gone.Destroy()
	if _, err := SignRequest(gone, f.rec); !errors.Is(err, ErrNoKey) {
		t.Fatalf("destroyed key: got %v", err)
	}
}

func TestEveryChangedBitOfARequestSignatureIsRefused(t *testing.T) {
	f := newRequestFixture(t)
	pub := f.key.VerifyingKey()
	// A sample of positions across the whole signature, each with one flipped bit.
	for i := 0; i < len(f.sig); i += 61 {
		sig := bytes.Clone(f.sig)
		sig[i] ^= 0x10
		if err := VerifyRequest(pub, f.rec, sig, requestNow, requestSkew); err == nil {
			t.Fatalf("a signature changed at byte %d was accepted", i)
		}
	}
	for name, sig := range map[string][]byte{
		"nil": nil, "cut": f.sig[:len(f.sig)-1], "padded": append(bytes.Clone(f.sig), 0),
	} {
		if err := VerifyRequest(pub, f.rec, sig, requestNow, requestSkew); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s signature: got %v", name, err)
		}
	}
}

func TestRequestHash(t *testing.T) {
	f := newRequestFixture(t)
	got, err := RequestHash(f.rec, f.sig)
	if err != nil {
		t.Fatal(err)
	}
	if got != modelRequestHash(f.rec, f.sig) {
		t.Fatal("the hash is not the one the spec writes")
	}
	// The label keeps it from being a plain hash of the same bytes.
	plain := sha512.New()
	plain.Write(modelRequest(f.rec))
	plain.Write(f.sig)
	if bytes.Equal(plain.Sum(nil), got[:]) {
		t.Error("the hash is a plain hash of the request and signature, without its label")
	}
	// A second, equally valid signature of the same request gives another hash.
	again, err := SignRequest(f.key, f.rec)
	if err != nil {
		t.Fatal(err)
	}
	if other, _ := RequestHash(f.rec, again); other == got {
		t.Error("two signatures of one request gave the same hash")
	}
	// Any changed field gives another hash.
	changed := withRequest(f.rec, func(r *RequestRecord) { r.Nonce[3] ^= 1 })
	if other, _ := RequestHash(changed, f.sig); other == got {
		t.Error("a changed request gave the same hash")
	}
	for name, sig := range map[string][]byte{
		"nil": nil, "cut": f.sig[:len(f.sig)-1], "padded": append(bytes.Clone(f.sig), 0),
	} {
		if _, err := RequestHash(f.rec, sig); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s signature: got %v", name, err)
		}
	}
	if _, err := RequestHash(f.rec, append([]byte{9, 1}, f.sig[2:]...)); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("unknown format: got %v", err)
	}
	// It names a request, never an audit link.
	entry := AuditEntry{Seq: 1, Time: 1, ActorKind: ActorServer, Action: 1, Result: 1}
	link, err := AuditEntryHash(entry, f.sig)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(link[:], got[:]) {
		t.Error("a request hash is the same as an audit link")
	}
}

func TestRequestFunctionsLeaveTheirArgumentsAlone(t *testing.T) {
	f := newRequestFixture(t)
	sig, body := bytes.Clone(f.sig), bytes.Clone(f.rec.Body)
	_ = VerifyRequest(f.key.VerifyingKey(), f.rec, f.sig, requestNow, requestSkew)
	_, _ = RequestHash(f.rec, f.sig)
	_, _ = SignRequest(f.key, f.rec)
	if !bytes.Equal(sig, f.sig) || !bytes.Equal(body, f.rec.Body) {
		t.Fatal("an argument was changed")
	}
}

func TestRequestErrorsHoldNoData(t *testing.T) {
	f := newRequestFixture(t)
	bad := withRequest(f.rec, func(r *RequestRecord) { r.Target = "/test-value-not-a-real-secret\n" })
	_, err := SignRequest(f.key, bad)
	if err == nil || strings.Contains(err.Error(), "not-a-real-secret") {
		t.Fatalf("the error must not repeat what it was given: %v", err)
	}
	for _, e := range requestErrors {
		if strings.Contains(e.Error(), "example.com") {
			t.Errorf("an error holds a name: %v", e)
		}
	}
}

func TestNewRequestNonce(t *testing.T) {
	seen := map[[RequestNonceSize]byte]bool{}
	for range 200 {
		n, err := NewRequestNonce()
		if err != nil {
			t.Fatal(err)
		}
		if n == ([RequestNonceSize]byte{}) || seen[n] {
			t.Fatal("a nonce was zero or came twice")
		}
		// All 16 bytes are random: neither half is ever left at zero.
		if bytes.Equal(n[:8], make([]byte, 8)) || bytes.Equal(n[8:], make([]byte, 8)) {
			t.Fatal("half of a nonce is not random")
		}
		seen[n] = true
	}
}

// requestFromFuzz builds a record from the fuzzer's pieces.
func requestFromFuzz(signer, nonce []byte, at int64, method, host, target string, body []byte) RequestRecord {
	var rec RequestRecord
	copy(rec.Signer[:], signer)
	copy(rec.Nonce[:], nonce)
	rec.Time, rec.Method, rec.Host, rec.Target, rec.Body = at, method, host, target, body
	return rec
}

// modelComplete is the rule for a complete request, written again without the
// code under test.
func modelComplete(rec RequestRecord) bool {
	okHost := len(rec.Host) >= 1 && len(rec.Host) <= 255
	for _, c := range []byte(rec.Host) {
		okHost = okHost && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == ':' || c == '[' || c == ']')
	}
	okTarget := len(rec.Target) >= 1 && len(rec.Target) <= 2048 && rec.Target[0] == '/'
	for _, c := range []byte(rec.Target) {
		okTarget = okTarget && c > ' ' && c < 0x7f && c != '#'
	}
	switch rec.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
	default:
		return false
	}
	return rec.Signer != [RequestSignerSize]byte{} && rec.Nonce != [RequestNonceSize]byte{} && rec.Time >= 1 && okHost && okTarget
}

func FuzzVerifyRequest(f *testing.F) {
	fx := newRequestFixture(f)
	pub := fx.key.VerifyingKey()
	rawPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes()[headerLen:])
	if err != nil {
		f.Fatal(err)
	}
	rec := fx.rec
	add := func(r RequestRecord, sig []byte, now int64, skew int64) {
		f.Add(r.Signer[:], r.Nonce[:], r.Time, r.Method, r.Host, r.Target, r.Body, sig, now, skew)
	}
	add(rec, fx.sig, requestNow.Unix(), 60)
	add(rec, fx.sig, requestNow.Unix()+61, 60)
	add(rec, fx.sig, requestNow.Unix()+60, 60)
	add(rec, fx.sig, requestNow.Unix()-60, -5)
	add(rec, fx.sig, 0, 60)
	add(rec, fx.sig, math.MinInt64/2, 60)
	add(withRequest(rec, func(r *RequestRecord) { r.Method = "GET" }), fx.sig, requestNow.Unix(), 60)
	add(withRequest(rec, func(r *RequestRecord) { r.Host = "Vault" }), fx.sig, requestNow.Unix(), 60)
	add(withRequest(rec, func(r *RequestRecord) { r.Target = "/a b" }), fx.sig, requestNow.Unix(), 60)
	add(withRequest(rec, func(r *RequestRecord) { r.Time = math.MaxInt64 }), fx.sig, requestNow.Unix(), math.MaxInt64/2)
	add(rec, fx.sig[:len(fx.sig)-1], requestNow.Unix(), 60)
	add(RequestRecord{}, nil, 0, 0)

	f.Fuzz(func(t *testing.T, signer, nonce []byte, at int64, method, host, target string, body, sig []byte, now, skewSeconds int64) {
		rec := requestFromFuzz(signer, nonce, at, method, host, target, body)
		skewSeconds %= 9_000_000_000 // a Duration holds about 9.2 billion seconds
		skew := time.Duration(skewSeconds) * time.Second
		clock := time.Unix(now, 0)
		err := VerifyRequest(pub, rec, sig, clock, skew)

		// The model: the request is complete, the signature is a good ML-DSA-65
		// signature over the bytes the spec lays out, and the time is within
		// the skew, worked out with numbers that cannot overflow.
		goodSig := modelComplete(rec) && len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1 &&
			mldsa.Verify(rawPub, modelRequest(rec), sig[headerLen:], &mldsa.Options{Context: "q-coffer/v1/request"}) == nil
		diff := new(big.Int).Sub(big.NewInt(at), big.NewInt(clock.Unix()))
		diff.Abs(diff)
		fresh := !clock.IsZero() && diff.Cmp(big.NewInt(max(skewSeconds, 0))) <= 0
		switch {
		case !goodSig && err == nil:
			t.Fatalf("VerifyRequest accepted a request the model refuses")
		case goodSig && fresh && err != nil:
			t.Fatalf("VerifyRequest refused a good fresh request: %v", err)
		case goodSig && !fresh && !errors.Is(err, ErrRequestStale):
			t.Fatalf("VerifyRequest gave %v for a stale request", err)
		}
		if err != nil {
			requireOneOf(t, err, requestErrors)
		}
		if err == nil && (rec.Method != fx.rec.Method || rec.Host != fx.rec.Host || rec.Target != fx.rec.Target ||
			rec.Nonce != fx.rec.Nonce || rec.Signer != fx.rec.Signer || rec.Time != fx.rec.Time || !bytes.Equal(rec.Body, fx.rec.Body)) {
			t.Fatal("a request that was never signed was accepted")
		}
	})
}

func FuzzRequestHash(f *testing.F) {
	fx := newRequestFixture(f)
	rec := fx.rec
	add := func(r RequestRecord, sig []byte) {
		f.Add(r.Signer[:], r.Nonce[:], r.Time, r.Method, r.Host, r.Target, r.Body, sig)
	}
	add(rec, fx.sig)
	add(rec, fx.sig[:len(fx.sig)-1])
	add(rec, append(bytes.Clone(fx.sig), 7))
	add(rec, append([]byte{2}, fx.sig[1:]...))
	add(withRequest(rec, func(r *RequestRecord) { r.Host = "" }), fx.sig)
	add(RequestRecord{}, nil)

	f.Fuzz(func(t *testing.T, signer, nonce []byte, at int64, method, host, target string, body, sig []byte) {
		rec := requestFromFuzz(signer, nonce, at, method, host, target, body)
		got, err := RequestHash(rec, sig)
		wantOK := modelComplete(rec) && len(sig) == signatureLen && sig[0] == 1 && sig[1] == 1
		if (err == nil) != wantOK {
			t.Fatalf("RequestHash gave %v, but the model says ok=%v", err, wantOK)
		}
		if err != nil {
			requireOneOf(t, err, requestErrors)
			return
		}
		if got != modelRequestHash(rec, sig) {
			t.Fatal("the hash is not the one the spec writes")
		}
	})
}
