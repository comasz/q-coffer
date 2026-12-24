package passkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/comasz/q-coffer/internal/crypto/passkeytest"
	"github.com/comasz/q-coffer/internal/store"
)

const testOrigin = "https://localhost:8443"

// A pretend phone is the other side of every test here: it is written from the
// standard and shares no code with the library that checks it.

var testOwner = store.ID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}

func newService(t testing.TB) *Service {
	t.Helper()
	s, err := New(Config{RPID: "localhost", RPName: "q-coffer", Origins: []string{testOrigin}, Timeout: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newPhone(alg passkeytest.Algorithm) *passkeytest.Authenticator {
	return &passkeytest.Authenticator{Origin: testOrigin, Algorithm: alg}
}

var algorithmsUnderTest = map[string]passkeytest.Algorithm{"ML-DSA-65": passkeytest.MLDSA65, "EdDSA": passkeytest.EdDSA}

// register runs a whole registration of one phone and returns the stored form.
func register(t testing.TB, s *Service, phone *passkeytest.Authenticator, existing ...store.Passkey) store.Passkey {
	t.Helper()
	options, st, err := s.BeginRegistration(testOwner, existing)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := phone.Create(options)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.FinishRegistration(st, testOwner, answer)
	if err != nil {
		t.Fatalf("a registration of a good device was refused: %v", err)
	}
	return store.Passkey{
		ID: store.ID{byte(len(existing) + 1), 0xaa}, Owner: testOwner, //nolint:gosec // a handful of passkeys
		CredentialID: got.CredentialID, PublicKey: got.PublicKey, SignCount: got.SignCount,
		BackupEligible: got.BackupEligible, BackupState: got.BackupState,
		AddedAt: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC),
	}
}

func lookupIn(keys ...store.Passkey) Lookup {
	return func(id []byte) (store.Passkey, error) {
		for _, k := range keys {
			if bytes.Equal(k.CredentialID, id) {
				return k, nil
			}
		}
		return store.Passkey{}, store.ErrNotFound
	}
}

func TestRegisteringAndLoggingInWorkForEveryAlgorithm(t *testing.T) {
	for name, alg := range algorithmsUnderTest {
		t.Run(name, func(t *testing.T) {
			s := newService(t)
			phone := newPhone(alg)
			pk := register(t, s, phone)
			if len(pk.CredentialID) != 32 || len(pk.PublicKey) < 8 || pk.SignCount != 0 || pk.BackupEligible || pk.BackupState {
				t.Fatalf("what registration returned: %+v", pk)
			}
			for i := uint32(1); i <= 3; i++ {
				options, st, err := s.BeginLogin()
				if err != nil {
					t.Fatal(err)
				}
				answer, err := phone.Get(options)
				if err != nil {
					t.Fatal(err)
				}
				login, err := s.FinishLogin(st, answer, lookupIn(pk))
				if err != nil {
					t.Fatalf("login %d: %v", i, err)
				}
				if login.Passkey.ID != pk.ID || login.SignCount != i {
					t.Fatalf("login %d: %+v", i, login)
				}
				pk.SignCount = login.SignCount // what the vault stores after a login
			}
		})
	}
}

func TestSeveralPasskeysOfOneOwnerAreToldApart(t *testing.T) {
	s := newService(t)
	a, b := newPhone(passkeytest.MLDSA65), newPhone(passkeytest.EdDSA)
	pa := register(t, s, a)
	pb := register(t, s, b, pa)
	options, st, err := s.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.Get(options)
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.FinishLogin(st, answer, lookupIn(pa, pb))
	if err != nil || login.Passkey.ID != pb.ID {
		t.Fatalf("the login with the second device: %+v %v", login, err)
	}
}

func decode(t testing.TB, options []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(options, &m); err != nil {
		t.Fatal(err)
	}
	pk, ok := m["publicKey"].(map[string]any)
	if !ok {
		t.Fatalf("the options have no publicKey: %s", options)
	}
	return pk
}

func TestTheRegistrationOptionsAskForWhatTheVaultRequires(t *testing.T) {
	s := newService(t)
	existing := register(t, s, newPhone(passkeytest.EdDSA))
	options, _, err := s.BeginRegistration(testOwner, []store.Passkey{existing})
	if err != nil {
		t.Fatal(err)
	}
	pk := decode(t, options)
	if rp := pk["rp"].(map[string]any); rp["id"] != "localhost" || rp["name"] != "q-coffer" {
		t.Errorf("rp = %v", rp)
	}
	user := pk["user"].(map[string]any)
	handle, _ := base64.RawURLEncoding.DecodeString(user["id"].(string))
	if !bytes.Equal(handle, testOwner[:]) {
		t.Errorf("the user handle is not the owner's id: %x", handle)
	}
	if user["name"] != "owner" || !strings.HasPrefix(user["displayName"].(string), "q-coffer owner ") {
		t.Errorf("user = %v", user)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(pk["challenge"].(string))
	if len(challenge) < 32 {
		t.Errorf("the challenge has %d bytes", len(challenge))
	}
	if pk["attestation"] != "none" {
		t.Errorf("attestation = %v", pk["attestation"])
	}
	sel := pk["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" || sel["requireResidentKey"] != true {
		t.Errorf("authenticatorSelection = %v", sel)
	}
	if pk["timeout"] != float64(300000) {
		t.Errorf("timeout = %v", pk["timeout"])
	}
	var algs []int
	for _, p := range pk["pubKeyCredParams"].([]any) {
		algs = append(algs, int(p.(map[string]any)["alg"].(float64)))
	}
	want := []int{-49, -50, -48, -8, -7, -257}
	if fmt.Sprint(algs) != fmt.Sprint(want) {
		t.Errorf("algorithms = %v, want the post-quantum ones first: %v", algs, want)
	}
	excluded := pk["excludeCredentials"].([]any)
	if len(excluded) != 1 || excluded[0].(map[string]any)["id"] != base64.RawURLEncoding.EncodeToString(existing.CredentialID) {
		t.Errorf("excludeCredentials = %v", excluded)
	}
	other, _, _ := s.BeginRegistration(testOwner, nil)
	if bytes.Equal(options, other) || decode(t, other)["challenge"] == pk["challenge"] {
		t.Error("two registrations got the same challenge")
	}
}

func TestTheLoginOptionsNameNoPasskey(t *testing.T) {
	s := newService(t)
	register(t, s, newPhone(passkeytest.MLDSA65))
	options, _, err := s.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	pk := decode(t, options)
	if _, has := pk["allowCredentials"]; has {
		t.Errorf("the options list passkeys, which tells whoever asks which ones exist: %v", pk["allowCredentials"])
	}
	if pk["userVerification"] != "required" || pk["rpId"] != "localhost" || pk["timeout"] != float64(300000) {
		t.Errorf("options = %v", pk)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(pk["challenge"].(string))
	if len(challenge) < 32 {
		t.Errorf("the challenge has %d bytes", len(challenge))
	}
	again, _, _ := s.BeginLogin()
	if decode(t, again)["challenge"] == pk["challenge"] {
		t.Error("two logins got the same challenge")
	}
}

func TestADeviceThatHoldsAPasskeyCannotRegisterAgain(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.EdDSA)
	pk := register(t, s, phone)
	options, _, err := s.BeginRegistration(testOwner, []store.Passkey{pk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Create(options); !errors.Is(err, passkeytest.ErrExcluded) {
		t.Fatalf("the device made a second passkey: %v", err)
	}
}

// refusedRegistration runs a registration with a misbehaving phone and returns
// the error. The phone is made from the good one by mutate.
func refusedRegistration(t *testing.T, s *Service, mutate func(*passkeytest.Authenticator)) error {
	t.Helper()
	phone := newPhone(passkeytest.MLDSA65)
	mutate(phone)
	options, st, err := s.BeginRegistration(testOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := phone.Create(options)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.FinishRegistration(st, testOwner, answer)
	return err
}

// whyWords is what a reason may look like: a few lower-case words or one of the
// library's short type names, so nothing the browser sent can be in it.
var whyWords = regexp.MustCompile(`^[a-z_ ]{1,40}$`)

func requireRefusal(t *testing.T, name string, err error, kind error) {
	t.Helper()
	var r *RefusedError
	if err == nil || !errors.As(err, &r) || !errors.Is(err, kind) {
		t.Errorf("%s: got %v, want a refusal of kind %v", name, err, kind)
		return
	}
	if !whyWords.MatchString(r.Why) {
		t.Errorf("%s: the reason %q could hold something that was sent", name, r.Why)
	}
}

func TestAPasskeyThatIsNotTheOwnersIsNotRegistered(t *testing.T) {
	s := newService(t)
	cases := map[string]func(*passkeytest.Authenticator){
		"another web address":                      func(a *passkeytest.Authenticator) { a.Origin = "https://evil.example" },
		"the same host on another port":            func(a *passkeytest.Authenticator) { a.Origin = "https://localhost:9443" },
		"http":                                     func(a *passkeytest.Authenticator) { a.Origin = "http://localhost:8443" },
		"a look-alike host":                        func(a *passkeytest.Authenticator) { a.Origin = "https://localhost.evil.example:8443" },
		"another relying party":                    func(a *passkeytest.Authenticator) { a.RPID = "example.com" },
		"another challenge":                        func(a *passkeytest.Authenticator) { a.OtherChallenge = true },
		"the owner was not verified":               func(a *passkeytest.Authenticator) { a.NoUserVerification = true },
		"the owner was not present":                func(a *passkeytest.Authenticator) { a.NoUserPresence = true },
		"neither verified nor present":             func(a *passkeytest.Authenticator) { a.NoUserVerification, a.NoUserPresence = true, true },
		"an answer of the other kind":              func(a *passkeytest.Authenticator) { a.WrongType = true },
		"a page inside another page":               func(a *passkeytest.Authenticator) { a.CrossOrigin = true },
		"an attestation the vault did not ask for": func(a *passkeytest.Authenticator) { a.AttestationFormat = "packed" },
		"copied but not copyable":                  func(a *passkeytest.Authenticator) { a.BackupState = true },
	}
	for name, mutate := range cases {
		requireRefusal(t, name, refusedRegistration(t, s, mutate), ErrNotRegistered)
	}
}

func TestAnAlgorithmThatWasNotOfferedIsNotRegistered(t *testing.T) {
	s := newService(t)
	// A device that does not read the list and makes the kind of key it likes. The
	// list the vault offers has both kinds, so the list is narrowed for this test.
	s.params = []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA}}
	err := refusedRegistration(t, s, func(a *passkeytest.Authenticator) { a.IgnoreParams = true })
	requireRefusal(t, "an ML-DSA key when only EdDSA was offered", err, ErrNotRegistered)
	if _, err := s.FinishRegistration(State{}, testOwner, nil); err == nil {
		t.Error("an empty state was accepted")
	}
}

func TestARegistrationAnswerIsForOneRegistrationAndOneOwner(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	options, st, err := s.BeginRegistration(testOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := phone.Create(options)
	if err != nil {
		t.Fatal(err)
	}
	other := store.ID{9, 9, 9}
	_, err = s.FinishRegistration(st, other, answer)
	requireRefusal(t, "another owner", err, ErrNotRegistered)
	_, loginState, _ := s.BeginLogin()
	_, err = s.FinishRegistration(loginState, testOwner, answer)
	requireRefusal(t, "the state of a login", err, ErrNotRegistered)
	// The answer to a different registration does not fit this one either.
	otherOptions, otherState, _ := s.BeginRegistration(testOwner, nil)
	otherAnswer, _ := newPhone(passkeytest.MLDSA65).Create(otherOptions)
	_, err = s.FinishRegistration(st, testOwner, otherAnswer)
	requireRefusal(t, "an answer to another registration", err, ErrNotRegistered)
	if _, err := s.FinishRegistration(otherState, testOwner, otherAnswer); err != nil {
		t.Fatalf("the answer to its own registration: %v", err)
	}
	if _, err := s.FinishRegistration(st, testOwner, answer); err != nil {
		t.Fatalf("the right answer to the right registration: %v", err)
	}
	if _, _, err := s.BeginRegistration(store.ID{}, nil); err == nil {
		t.Error("a registration with no owner was begun")
	}
}

func TestARegistrationRefusesWhatIsNotAnAnswer(t *testing.T) {
	s := newService(t)
	options, st, _ := s.BeginRegistration(testOwner, nil)
	good, _ := newPhone(passkeytest.MLDSA65).Create(options)
	var m map[string]any
	_ = json.Unmarshal(good, &m)
	with := func(f func(map[string]any)) []byte {
		var c map[string]any
		_ = json.Unmarshal(good, &c)
		f(c)
		b, _ := json.Marshal(c)
		return b
	}
	cases := map[string][]byte{
		"nothing":                      nil,
		"not JSON":                     []byte("test-value-not-a-real-secret"),
		"an empty object":              []byte("{}"),
		"a list":                       []byte("[]"),
		"no id":                        with(func(c map[string]any) { delete(c, "id") }),
		"an id that is not the raw id": with(func(c map[string]any) { c["id"] = "AAAA" }),
		"another type":                 with(func(c map[string]any) { c["type"] = "password" }),
		"no client data":               with(func(c map[string]any) { c["response"].(map[string]any)["clientDataJSON"] = "" }),
		"no attestation":               with(func(c map[string]any) { delete(c["response"].(map[string]any), "attestationObject") }),
		"a cut-off attestation": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["attestationObject"].(string))
			r["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw[:len(raw)/2])
		}),
		"a changed attestation": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["attestationObject"].(string))
			raw[0] ^= 0xff // the header of the map that holds it all
			r["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
		}),
		"a changed public key": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["attestationObject"].(string))
			raw[len(raw)-40] ^= 1 // inside the public key, the last thing in the data
			r["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
		}),
		"huge": bytes.Repeat([]byte("{"), 1<<16),
	}
	for name, body := range cases {
		_, err := s.FinishRegistration(st, testOwner, body)
		if name == "a changed public key" && err == nil {
			// A key that is still a key is accepted: the registration is not signed
			// by the new key, so what is stored is the key the device sent. The next
			// test shows a login with the device's real key cannot use it.
			continue
		}
		requireRefusal(t, name, err, ErrNotRegistered)
	}
}

func TestAChangedPublicKeyCannotLogIn(t *testing.T) {
	// "none" attestation signs nothing, so the key in a registration is taken on
	// trust of the connection and the owner's signed request. A changed key is the
	// owner's own problem: it does not match the device, so no login can use it.
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	options, st, _ := s.BeginRegistration(testOwner, nil)
	good, _ := phone.Create(options)
	var c map[string]any
	_ = json.Unmarshal(good, &c)
	r := c["response"].(map[string]any)
	raw, _ := base64.RawURLEncoding.DecodeString(r["attestationObject"].(string))
	raw[len(raw)-40] ^= 1
	r["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
	changed, _ := json.Marshal(c)
	got, err := s.FinishRegistration(st, testOwner, changed)
	if err != nil {
		t.Skipf("the library refuses a changed key at registration: %v", err)
	}
	pk := store.Passkey{ID: store.ID{1}, Owner: testOwner, CredentialID: got.CredentialID, PublicKey: got.PublicKey}
	loginOptions, loginState, _ := s.BeginLogin()
	answer, _ := phone.Get(loginOptions)
	_, err = s.FinishLogin(loginState, answer, lookupIn(pk))
	requireRefusal(t, "a login with a key that is not the device's", err, ErrNotAccepted)
}

func TestARegistrationWithTheLibrarysErrorNeverRepeatsTheAnswer(t *testing.T) {
	s := newService(t)
	options, st, _ := s.BeginRegistration(testOwner, nil)
	good, _ := newPhone(passkeytest.MLDSA65).Create(options)
	var c map[string]any
	_ = json.Unmarshal(good, &c)
	c["response"].(map[string]any)["clientDataJSON"] = base64.RawURLEncoding.EncodeToString([]byte(`{"type":"webauthn.create","challenge":"test-value-not-a-real-secret","origin":"https://test-value-not-a-real-secret.example"}`))
	bad, _ := json.Marshal(c)
	_, err := s.FinishRegistration(st, testOwner, bad)
	if err == nil {
		t.Fatal("accepted")
	}
	if strings.Contains(err.Error(), "test-value") || strings.Contains(fmt.Sprintf("%#v %+v", err, err), "test-value") {
		t.Fatalf("the error repeats what was sent: %v", err)
	}
}

// loginWith runs a login of a registered phone, the phone made to misbehave by
// mutate, and returns the answer of the vault.
func loginWith(t *testing.T, s *Service, pk store.Passkey, phone *passkeytest.Authenticator, mutate func(*passkeytest.Authenticator)) (Login, error) {
	t.Helper()
	if mutate != nil {
		mutate(phone)
	}
	options, st, err := s.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := phone.Get(options)
	if err != nil {
		t.Fatal(err)
	}
	return s.FinishLogin(st, answer, lookupIn(pk))
}

func TestALoginThatIsNotTheOwnersIsNotAccepted(t *testing.T) {
	cases := map[string]func(*passkeytest.Authenticator){
		"another web address":              func(a *passkeytest.Authenticator) { a.Origin = "https://evil.example" },
		"another port":                     func(a *passkeytest.Authenticator) { a.Origin = "https://localhost:9443" },
		"another relying party":            func(a *passkeytest.Authenticator) { a.RPID = "example.com" },
		"another challenge":                func(a *passkeytest.Authenticator) { a.OtherChallenge = true },
		"the owner was not verified":       func(a *passkeytest.Authenticator) { a.NoUserVerification = true },
		"the owner was not present":        func(a *passkeytest.Authenticator) { a.NoUserPresence = true },
		"an answer of the other kind":      func(a *passkeytest.Authenticator) { a.WrongType = true },
		"a changed signature":              func(a *passkeytest.Authenticator) { a.BadSignature = true },
		"the user handle of someone else":  func(a *passkeytest.Authenticator) { a.UserHandle = bytes.Repeat([]byte{7}, 16) },
		"no user handle":                   func(a *passkeytest.Authenticator) { a.NoUserHandle = true },
		"a page inside another page":       func(a *passkeytest.Authenticator) { a.CrossOrigin = true },
		"a passkey that may now be copied": func(a *passkeytest.Authenticator) { a.BackupEligible = true },
		"copied but not copyable":          func(a *passkeytest.Authenticator) { a.BackupState = true },
	}
	for algName, alg := range algorithmsUnderTest {
		for name, mutate := range cases {
			s := newService(t)
			phone := newPhone(alg)
			pk := register(t, s, phone)
			_, err := loginWith(t, s, pk, phone, mutate)
			requireRefusal(t, algName+": "+name, err, ErrNotAccepted)
		}
	}
}

func TestALoginWithAPasskeyThatIsNotKnownIsRefusedAsUnknown(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	register(t, s, phone) // registered with the phone, but not stored in the vault
	_, err := loginWith(t, s, store.Passkey{}, phone, nil)
	requireRefusal(t, "an unknown passkey", err, ErrUnknownPasskey)
	if !errors.Is(err, ErrNotAccepted) {
		t.Error("an unknown passkey is also a refusal")
	}
}

func TestALoginCannotUseAnotherDevicesKeyForAPasskeyItDoesNotHold(t *testing.T) {
	// The attacker holds a passkey of their own and knows the credential id of the
	// owner's (it is not a secret). Their answer names the owner's passkey but is
	// signed with their key.
	s := newService(t)
	owner, attacker := newPhone(passkeytest.MLDSA65), newPhone(passkeytest.MLDSA65)
	ownerKey := register(t, s, owner)
	register(t, s, attacker)
	options, st, _ := s.BeginLogin()
	answer, err := attacker.Get(options)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	_ = json.Unmarshal(answer, &c)
	id := base64.RawURLEncoding.EncodeToString(ownerKey.CredentialID)
	c["id"], c["rawId"] = id, id
	forged, _ := json.Marshal(c)
	_, err = s.FinishLogin(st, forged, lookupIn(ownerKey))
	requireRefusal(t, "a signature of another passkey", err, ErrNotAccepted)
}

func TestACopyOfAPasskeyIsFoundByItsCounter(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.EdDSA)
	pk := register(t, s, phone)
	copyOfIt := phone.Clone()
	// The owner logs in twice; the copy was made before and did not count them.
	for range 2 {
		login, err := loginWith(t, s, pk, phone, nil)
		if err != nil {
			t.Fatal(err)
		}
		pk.SignCount = login.SignCount
	}
	if pk.SignCount != 2 {
		t.Fatalf("the counter is %d", pk.SignCount)
	}
	_, err := loginWith(t, s, pk, copyOfIt, nil) // the copy says 1
	requireRefusal(t, "a copy that counted less", err, ErrCloned)
	if !errors.Is(err, ErrNotAccepted) {
		t.Error("a copy is refused like any other login")
	}
	// The same answer sent twice also carries the same counter.
	options, st, _ := s.BeginLogin()
	answer, _ := phone.Get(options) // counter 3
	first, err := s.FinishLogin(st, answer, lookupIn(pk))
	if err != nil || first.SignCount != 3 {
		t.Fatalf("%+v %v", first, err)
	}
	pk.SignCount = first.SignCount
	_, st2, _ := s.BeginLogin()
	_, err = s.FinishLogin(st2, answer, lookupIn(pk))
	requireRefusal(t, "the same answer again, for another challenge", err, ErrNotAccepted)
}

func TestAPasskeyThatCountsNothingMayLogInEveryTime(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	phone.NoCounter, phone.BackupEligible, phone.BackupState = true, true, true
	pk := register(t, s, phone)
	if !pk.BackupEligible || !pk.BackupState {
		t.Fatalf("the flags of the registration were lost: %+v", pk)
	}
	for i := range 3 {
		login, err := loginWith(t, s, pk, phone, nil)
		if err != nil || login.SignCount != 0 || !login.BackupState {
			t.Fatalf("login %d: %+v %v", i, login, err)
		}
	}
}

func TestALoginStateCannotFinishARegistrationOrTheOtherWayRound(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	pk := register(t, s, phone)
	options, regState, _ := s.BeginRegistration(testOwner, nil)
	answer, _ := newPhone(passkeytest.MLDSA65).Create(options)
	_, err := s.FinishLogin(regState, answer, lookupIn(pk))
	requireRefusal(t, "a registration state at login", err, ErrNotAccepted)
	loginOptions, _, _ := s.BeginLogin()
	loginAnswer, _ := phone.Get(loginOptions)
	_, err = s.FinishLogin(State{}, loginAnswer, lookupIn(pk))
	requireRefusal(t, "no state", err, ErrNotAccepted)
}

func TestALoginAnswerThatIsNotAnAnswerIsRefused(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.EdDSA)
	pk := register(t, s, phone)
	options, st, _ := s.BeginLogin()
	good, _ := phone.Get(options)
	with := func(f func(map[string]any)) []byte {
		var c map[string]any
		_ = json.Unmarshal(good, &c)
		f(c)
		b, _ := json.Marshal(c)
		return b
	}
	cases := map[string][]byte{
		"nothing":                      nil,
		"not JSON":                     []byte("test-value-not-a-real-secret"),
		"an empty object":              []byte("{}"),
		"no id":                        with(func(c map[string]any) { delete(c, "id") }),
		"an id that is not the raw id": with(func(c map[string]any) { c["id"] = "AAAA" }),
		"another type":                 with(func(c map[string]any) { c["type"] = "password" }),
		"no signature":                 with(func(c map[string]any) { delete(c["response"].(map[string]any), "signature") }),
		"an empty signature":           with(func(c map[string]any) { c["response"].(map[string]any)["signature"] = "" }),
		"no authenticator data":        with(func(c map[string]any) { delete(c["response"].(map[string]any), "authenticatorData") }),
		"cut-off authenticator data": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["authenticatorData"].(string))
			r["authenticatorData"] = base64.RawURLEncoding.EncodeToString(raw[:10])
		}),
		"a changed counter": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["authenticatorData"].(string))
			raw[36] ^= 1
			r["authenticatorData"] = base64.RawURLEncoding.EncodeToString(raw)
		}),
		"changed client data": with(func(c map[string]any) {
			r := c["response"].(map[string]any)
			raw, _ := base64.RawURLEncoding.DecodeString(r["clientDataJSON"].(string))
			r["clientDataJSON"] = base64.RawURLEncoding.EncodeToString(append(raw[:len(raw)-1], []byte(`,"x":1}`)...))
		}),
		"huge": bytes.Repeat([]byte("{"), 1<<16),
	}
	for name, body := range cases {
		_, err := s.FinishLogin(st, body, lookupIn(pk))
		requireRefusal(t, name, err, ErrNotAccepted)
	}
	// None of that used up the state: the good answer still works, because a
	// State is the vault's to use once, and Ceremonies is what makes it once.
	if _, err := s.FinishLogin(st, good, lookupIn(pk)); err != nil {
		t.Fatalf("the good answer: %v", err)
	}
}

func TestAFailureOfTheVaultIsNotARefusal(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	pk := register(t, s, phone)
	options, st, _ := s.BeginLogin()
	answer, _ := phone.Get(options)
	broken := errors.New("the vault file could not be read")
	_, err := s.FinishLogin(st, answer, func([]byte) (store.Passkey, error) { return pk, broken })
	if !errors.Is(err, broken) || errors.Is(err, ErrNotAccepted) {
		t.Fatalf("a failure of the lookup was reported as %v", err)
	}
	_ = pk
}

func TestOnlyTheOwnersPasskeyOfTheRightOwnerLogsIn(t *testing.T) {
	// The passkey row says whose it is. A login whose user handle is the right
	// owner's but whose row belongs to another owner is not accepted.
	s := newService(t)
	phone := newPhone(passkeytest.MLDSA65)
	pk := register(t, s, phone)
	pk.Owner = store.ID{0x77, 1}
	_, err := loginWith(t, s, pk, phone, nil)
	requireRefusal(t, "a passkey stored under another owner", err, ErrNotAccepted)
}

func TestNothingLeavesTheComputer(t *testing.T) {
	// The library can fetch certificate revocation lists, OCSP answers and a
	// metadata blob over HTTP. None of it may happen in a registration or a login:
	// the transports of the standard library are replaced by ones that fail.
	var calls int
	trap := roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("no network in tests") })
	oldDefault, oldClient := http.DefaultTransport, http.DefaultClient.Transport
	http.DefaultTransport, http.DefaultClient.Transport = trap, trap
	t.Cleanup(func() { http.DefaultTransport, http.DefaultClient.Transport = oldDefault, oldClient })
	for _, alg := range algorithmsUnderTest {
		s := newService(t)
		phone := newPhone(alg)
		pk := register(t, s, phone)
		if _, err := loginWith(t, s, pk, phone, nil); err != nil {
			t.Fatal(err)
		}
		_ = refusedRegistration(t, s, func(a *passkeytest.Authenticator) { a.AttestationFormat = "packed" })
	}
	if calls != 0 {
		t.Fatalf("%d requests were made", calls)
	}
	_ = context.Background()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTheServiceRefusesAConfigurationThatCannotWork(t *testing.T) {
	good := Config{RPID: "localhost", RPName: "q-coffer", Origins: []string{testOrigin}, Timeout: time.Minute}
	for name, mutate := range map[string]func(*Config){
		"no origin":         func(c *Config) { c.Origins = nil },
		"an address as rp":  func(c *Config) { c.RPID = "127.0.0.1" },
		"no rp":             func(c *Config) { c.RPID = "" },
		"no time to answer": func(c *Config) { c.Timeout = 0 },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
}

func FuzzFinishLogin(f *testing.F) {
	s := newService(f)
	phone := newPhone(passkeytest.EdDSA)
	pk := register(f, s, phone)
	options, st, _ := s.BeginLogin()
	good, _ := phone.Get(options)
	f.Add(good)
	f.Add([]byte(`{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		login, err := s.FinishLogin(st, body, lookupIn(pk))
		if err != nil {
			var r *RefusedError
			if !errors.As(err, &r) || !whyWords.MatchString(r.Why) {
				t.Fatalf("an error that is not a refusal with a fixed reason: %v", err)
			}
			return
		}
		// Accepted: it can only be an answer for this passkey.
		if login.Passkey.ID != pk.ID {
			t.Fatal("accepted for another passkey")
		}
	})
}

func FuzzFinishRegistration(f *testing.F) {
	s := newService(f)
	options, st, _ := s.BeginRegistration(testOwner, nil)
	good, _ := newPhone(passkeytest.MLDSA65).Create(options)
	f.Add(good)
	f.Add([]byte(`{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := s.FinishRegistration(st, testOwner, body)
		if err != nil {
			var r *RefusedError
			if !errors.As(err, &r) || !errors.Is(err, ErrNotRegistered) || !whyWords.MatchString(r.Why) {
				t.Fatalf("an error that is not a refusal with a fixed reason: %v", err)
			}
			return
		}
		if len(got.CredentialID) < store.MinCredentialIDLen || len(got.CredentialID) > store.MaxCredentialIDLen ||
			len(got.PublicKey) < 8 || len(got.PublicKey) > store.MaxPasskeyKeyLen {
			t.Fatalf("a passkey the store would refuse was accepted: %d, %d", len(got.CredentialID), len(got.PublicKey))
		}
	})
}

func TestARegistrationKeepsTheDevicesOwnCounter(t *testing.T) {
	s := newService(t)
	phone := newPhone(passkeytest.EdDSA)
	phone.StartCounter = 7
	pk := register(t, s, phone)
	if pk.SignCount != 7 {
		t.Fatalf("the counter of the registration is %d, the device said 7", pk.SignCount)
	}
	login, err := loginWith(t, s, pk, phone, nil)
	if err != nil || login.SignCount != 8 {
		t.Fatalf("the first login after it: %+v %v", login, err)
	}
	// A device that starts at 7 and answers 7 again has not moved: a copy, or a replay.
	other := phone.Clone()
	if err := other.SetCounter(phone.Credentials()[0], 6); err != nil {
		t.Fatal(err)
	}
	_, err = loginWith(t, s, pk, other, nil) // answers 7, which is not above 7
	requireRefusal(t, "a counter that is not above the registration's", err, ErrCloned)
}

func TestACredentialIDOrKeyTheVaultCannotKeepIsNotRegistered(t *testing.T) {
	s := newService(t)
	for name, id := range map[string][]byte{"7 bytes": bytes.Repeat([]byte{1}, 7), "15 bytes": bytes.Repeat([]byte{1}, 15), "1024 bytes": bytes.Repeat([]byte{1}, 1024)} {
		err := refusedRegistration(t, s, func(a *passkeytest.Authenticator) { a.FixedCredentialID = id })
		requireRefusal(t, "a credential id of "+name, err, ErrNotRegistered)
	}
	// The edges of the range are fine.
	for _, n := range []int{16, 1023} {
		if err := refusedRegistration(t, s, func(a *passkeytest.Authenticator) { a.FixedCredentialID = bytes.Repeat([]byte{1}, n) }); err != nil {
			t.Errorf("a credential id of %d bytes: %v", n, err)
		}
	}
}
