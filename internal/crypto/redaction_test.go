package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// An identity must never reveal its private key by accident. These tests print,
// log and encode it in every way a program commonly does, and look for any
// stretch of the key in the output.

const redactionWindow = 12

func TestIdentityNeverPrintsTheKey(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)

	values := map[string]any{
		"pointer":                    id,
		"in an interface":            any(id),
		"by value":                   reflect.ValueOf(id).Elem().Interface(), // as a program that go vet would stop from writing it
		"in a slice":                 []*Identity{id},
		"in a map":                   map[string]*Identity{"owner": id},
		"in a struct (exported)":     struct{ ID *Identity }{id},
		"in a struct (unexported)":   struct{ id *Identity }{id},
		"in a pointer to a struct":   &struct{ ID *Identity }{id},
		"in a wrapped error":         fmt.Errorf("storing the key %v: %w", id, io.ErrUnexpectedEOF),
		"in a joined error":          errors.Join(io.EOF, fmt.Errorf("%v", id)),
		"in a nested slice of any":   []any{1, "two", id},
		"in an array":                [1]*Identity{id},
		"in a map with identity key": map[*Identity]int{id: 1},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%t", "%e", "%10.3v", "%-100s", "%08d"}

	for name, value := range values {
		for _, verb := range verbs {
			out := fmt.Sprintf(verb, value)
			assertNoWindow(t, fmt.Sprintf("%s printed with %s", name, verb), out, secret, redactionWindow)
		}
		assertNoWindow(t, name+" printed with Sprint", fmt.Sprint(value), secret, redactionWindow)
		assertNoWindow(t, name+" printed with Sprintln", fmt.Sprintln(value), secret, redactionWindow)
	}

	// The placeholder says which key it is, without revealing it.
	if got := fmt.Sprintf("%v", id); !strings.HasPrefix(got, "[q-coffer identity ") || !strings.Contains(got, id.Recipient().Fingerprint()[:16]) {
		t.Fatalf("unexpected placeholder %q", got)
	}
	for _, verb := range verbs {
		if got, want := fmt.Sprintf(verb, id), id.String(); got != want {
			t.Fatalf("%s printed %q, want the same placeholder as String (%q)", verb, got, want)
		}
	}
}

func TestIdentityNeverReachesTheLogs(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)

	t.Run("log", func(t *testing.T) {
		var buf bytes.Buffer
		l := log.New(&buf, "", 0)
		l.Print(id)
		l.Printf("identity %v %+v %#v %s", id, id, id, id)
		l.Println("identity", id)
		assertNoWindow(t, "the log", buf.String(), secret, redactionWindow)
		if buf.Len() == 0 {
			t.Fatal("nothing was logged")
		}
	})

	for name, newHandler := range map[string]func(io.Writer) slog.Handler{
		"slog text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		"slog json": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(newHandler(&buf))
			logger.Info("loaded", "identity", id)
			logger.Info("loaded", slog.Any("identity", id))
			logger.Info("loaded", slog.Group("keys", slog.Any("owner", id)))
			logger.With("identity", id).Info("loaded")
			logger.Info("loaded", "identities", []*Identity{id})
			logger.Info("loaded", "by name", map[string]*Identity{"owner": id})
			logger.Error("failed", "err", fmt.Errorf("could not use %v: %w", id, io.EOF))
			assertNoWindow(t, "the log", buf.String(), secret, redactionWindow)
			if !strings.Contains(buf.String(), "q-coffer identity") {
				t.Fatalf("the identity placeholder is missing from the log: %q", buf.String())
			}
		})
	}
}

func TestIdentityIsRefusedByEncoders(t *testing.T) {
	id := newTestIdentity(t)
	secret := exportString(t, id)

	t.Run("json", func(t *testing.T) {
		for name, value := range map[string]any{
			"identity":     id,
			"struct field": struct{ Key *Identity }{id},
			"map value":    map[string]any{"key": id},
			"slice":        []*Identity{id},
			"struct with tags": struct {
				Key *Identity `json:"key,omitempty"`
			}{id},
		} {
			out, err := json.Marshal(value)
			if !errors.Is(err, errNotText) {
				t.Fatalf("%s: want the not-text refusal, got %v", name, err)
			}
			assertNoWindow(t, name+" JSON output", string(out), secret, redactionWindow)
			assertNoWindow(t, name+" JSON error", err.Error(), secret, redactionWindow)
		}
	})
	t.Run("xml", func(t *testing.T) {
		out, err := xml.Marshal(struct{ Key *Identity }{id})
		if err == nil {
			t.Fatal("xml accepted an identity")
		}
		assertNoWindow(t, "XML output", string(out), secret, redactionWindow)
		assertNoWindow(t, "XML error", err.Error(), secret, redactionWindow)
	})
	t.Run("toml", func(t *testing.T) {
		out, err := toml.Marshal(struct{ Key *Identity }{id})
		if err == nil {
			t.Fatalf("toml accepted an identity and wrote %d bytes", len(out))
		}
		assertNoWindow(t, "TOML output", string(out), secret, redactionWindow)
		assertNoWindow(t, "TOML error", err.Error(), secret, redactionWindow)
	})
	t.Run("gob", func(t *testing.T) {
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(id); err == nil {
			t.Fatal("gob accepted an identity")
		}
		assertNoWindow(t, "gob output", buf.String(), secret, redactionWindow)
	})
	t.Run("MarshalText", func(t *testing.T) {
		out, err := id.MarshalText()
		if err == nil || out != nil {
			t.Fatal("MarshalText must refuse")
		}
	})
}

// Printing the public half is fine, and is how recipients are shown. It must not
// contain any private key material, which the type cannot reach anyway.
func TestRecipientPrintsAsItsText(t *testing.T) {
	id := newTestIdentity(t)
	r := id.Recipient()
	secret := exportString(t, id)

	for _, verb := range []string{"%v", "%s"} {
		out := fmt.Sprintf(verb, r)
		if out != r.String() {
			t.Fatalf("%s printed something other than the recipient text", verb)
		}
		assertNoWindow(t, "the printed recipient", out, secret, redactionWindow)
	}
}

// A signing key must never reveal its seed by accident either. The seed is
// binary, so the checks look for it in every form a program might print it in:
// as the raw bytes, as hex, in the four base64 alphabets (at all three
// alignments, because the text of a slice depends on where it starts), and as a
// list of decimal numbers.

// assertNoSeedPart fails if any run of a few bytes of the seed in exported (the
// header and the seed) appears in text, in any of those forms. It never prints
// the seed.
func assertNoSeedPart(tb testing.TB, what, text string, exported []byte) {
	tb.Helper()
	seed := exported[headerLen:]
	look := func(form, shown string, window int) {
		for i := 0; i+window <= len(shown); i++ {
			if strings.Contains(text, shown[i:i+window]) {
				tb.Fatalf("%s shows part of the signing key (%s form, offset %d)", what, form, i)
			}
		}
	}
	look("raw", string(seed), 6)
	look("hex", hex.EncodeToString(seed), 12)
	look("upper-case hex", strings.ToUpper(hex.EncodeToString(seed)), 12)
	for shift := range 3 {
		for name, enc := range map[string]*base64.Encoding{
			"base64": base64.StdEncoding, "URL base64": base64.URLEncoding,
			"unpadded base64": base64.RawStdEncoding, "unpadded URL base64": base64.RawURLEncoding,
		} {
			look(name, enc.EncodeToString(exported[shift:]), 12)
		}
	}
	numbers := make([]string, len(seed))
	for i, b := range seed {
		numbers[i] = strconv.Itoa(int(b))
	}
	for i := 0; i+6 <= len(numbers); i++ {
		for _, sep := range []string{" ", ",", ", "} {
			if strings.Contains(text, strings.Join(numbers[i:i+6], sep)) {
				tb.Fatalf("%s shows part of the signing key (decimal form, offset %d)", what, i)
			}
		}
	}
}

// recognisableSigningKey returns a signing key whose seed is printable text. A
// seed of random bytes that leaks into a log is escaped by the log's encoder
// beyond what a check can find, so the logging and encoding tests use a seed that
// a leak would show as it is. Any 32 bytes but zeros are a valid seed.
func recognisableSigningKey(tb testing.TB) *SigningKey {
	tb.Helper()
	key, err := ParseSigningKey(append([]byte{formatV1, algMLDSA65}, "0123456789abcdefghijklmnopqrstuv"...))
	if err != nil {
		tb.Fatal(err)
	}
	return key
}

func TestSigningKeyNeverPrintsTheKey(t *testing.T) {
	key := newTestSigningKey(t)
	exported := mustExport(t, key)

	values := map[string]any{
		"pointer":                    key,
		"in an interface":            any(key),
		"by value":                   reflect.ValueOf(key).Elem().Interface(), // as a program that go vet would stop from writing it
		"in a slice":                 []*SigningKey{key},
		"in a map":                   map[string]*SigningKey{"owner": key},
		"in a struct (exported)":     struct{ Key *SigningKey }{key},
		"in a struct (unexported)":   struct{ key *SigningKey }{key},
		"in a pointer to a struct":   &struct{ Key *SigningKey }{key},
		"in a wrapped error":         fmt.Errorf("storing the key %v: %w", key, io.ErrUnexpectedEOF),
		"in a joined error":          errors.Join(io.EOF, fmt.Errorf("%v", key)),
		"in a nested slice of any":   []any{1, "two", key},
		"in an array":                [1]*SigningKey{key},
		"in a map with a key as key": map[*SigningKey]int{key: 1},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%t", "%e", "%10.3v", "%-100s", "%08d"}
	for name, value := range values {
		for _, verb := range verbs {
			assertNoSeedPart(t, fmt.Sprintf("%s printed with %s", name, verb), fmt.Sprintf(verb, value), exported)
		}
		assertNoSeedPart(t, name+" printed with Sprint", fmt.Sprint(value), exported)
		assertNoSeedPart(t, name+" printed with Sprintln", fmt.Sprintln(value), exported)
	}

	// The placeholder says which key it is, without revealing it.
	if got := fmt.Sprintf("%v", key); !strings.HasPrefix(got, "[q-coffer signing key ") || !strings.Contains(got, key.VerifyingKey().Fingerprint()[:16]) {
		t.Fatalf("unexpected placeholder %q", got)
	}
	for _, verb := range verbs {
		if got, want := fmt.Sprintf(verb, key), key.String(); got != want {
			t.Fatalf("%s printed %q, want the same placeholder as String (%q)", verb, got, want)
		}
	}

	// The control: the helper does see the seed when it is there, in every form,
	// so its silence above means something.
	for name, shown := range map[string]string{
		"raw":    string(exported),
		"hex":    hex.EncodeToString(exported[headerLen:]),
		"base64": base64.StdEncoding.EncodeToString(exported),
		"URL":    base64.RawURLEncoding.EncodeToString(exported[1:]),
		"list":   fmt.Sprintf("%v", exported[headerLen:]), // the seed as a list of numbers, not as text
	} {
		var failed bool
		func() {
			probe := &recordingTB{TB: t}
			defer func() { failed = probe.failed; _ = recover() }()
			assertNoSeedPart(probe, name, "before "+shown+" after", exported)
		}()
		if !failed {
			t.Fatalf("the check did not notice the seed written out as %s", name)
		}
	}
}

// recordingTB notes that a test would have failed, and stops it there, instead of
// failing the real test. It lets a test check that a check can fail.
type recordingTB struct {
	testing.TB
	failed bool
}

func (r *recordingTB) Fatalf(string, ...any) {
	r.failed = true
	panic("stop")
}

func TestSigningKeyNeverReachesTheLogs(t *testing.T) {
	key := recognisableSigningKey(t)
	exported := mustExport(t, key)

	t.Run("log", func(t *testing.T) {
		var buf bytes.Buffer
		l := log.New(&buf, "", 0)
		l.Print(key)
		l.Printf("key %v %+v %#v %s", key, key, key, key)
		l.Println("key", key)
		assertNoSeedPart(t, "the log", buf.String(), exported)
		if buf.Len() == 0 {
			t.Fatal("nothing was logged")
		}
	})

	for name, newHandler := range map[string]func(io.Writer) slog.Handler{
		"slog text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		"slog json": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(newHandler(&buf))
			logger.Info("loaded", "key", key)
			logger.Info("loaded", slog.Any("key", key))
			logger.Info("loaded", slog.Group("keys", slog.Any("owner", key)))
			logger.With("key", key).Info("loaded")
			logger.Info("loaded", "keys", []*SigningKey{key})
			logger.Info("loaded", "by name", map[string]*SigningKey{"owner": key})
			logger.Error("failed", "err", fmt.Errorf("could not use %v: %w", key, io.EOF))
			assertNoSeedPart(t, "the log", buf.String(), exported)
			if !strings.Contains(buf.String(), "q-coffer signing key") {
				t.Fatalf("the signing key placeholder is missing from the log: %q", buf.String())
			}
		})
	}
}

func TestSigningKeyIsRefusedByEncoders(t *testing.T) {
	key := recognisableSigningKey(t)
	exported := mustExport(t, key)

	t.Run("json", func(t *testing.T) {
		for name, value := range map[string]any{
			"key":          key,
			"struct field": struct{ Key *SigningKey }{key},
			"map value":    map[string]any{"key": key},
			"slice":        []*SigningKey{key},
			"struct with tags": struct {
				Key *SigningKey `json:"key,omitempty"`
			}{key},
		} {
			out, err := json.Marshal(value)
			if !errors.Is(err, errNotText) {
				t.Fatalf("%s: want the not-text refusal, got %v", name, err)
			}
			assertNoSeedPart(t, name+" JSON output", string(out), exported)
			assertNoSeedPart(t, name+" JSON error", err.Error(), exported)
		}
	})
	t.Run("xml", func(t *testing.T) {
		out, err := xml.Marshal(struct{ Key *SigningKey }{key})
		if err == nil {
			t.Fatal("xml accepted a signing key")
		}
		assertNoSeedPart(t, "XML output", string(out), exported)
		assertNoSeedPart(t, "XML error", err.Error(), exported)
	})
	t.Run("toml", func(t *testing.T) {
		out, err := toml.Marshal(struct{ Key *SigningKey }{key})
		if err == nil {
			t.Fatalf("toml accepted a signing key and wrote %d bytes", len(out))
		}
		assertNoSeedPart(t, "TOML output", string(out), exported)
		assertNoSeedPart(t, "TOML error", err.Error(), exported)
	})
	t.Run("gob", func(t *testing.T) {
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(key); err == nil {
			t.Fatal("gob accepted a signing key")
		}
		assertNoSeedPart(t, "gob output", buf.String(), exported)
	})
	t.Run("MarshalText", func(t *testing.T) {
		out, err := key.MarshalText()
		if err == nil || out != nil {
			t.Fatal("MarshalText must refuse")
		}
	})
}

// Whatever is read as a signing key and refused, the answer is one of the
// constant errors, so it can never repeat the bytes, which may be a private key
// that was damaged on its way or put in the wrong place.
func TestSigningKeyErrorsNeverRepeatTheInput(t *testing.T) {
	key := newTestSigningKey(t)
	exported := mustExport(t, key)
	for name, damaged := range map[string][]byte{
		"cut short":          exported[:len(exported)-1],
		"padded":             append(bytes.Clone(exported), 7, 8, 9),
		"another version":    append([]byte{2}, exported[1:]...),
		"another algorithm":  append([]byte{1, 9}, exported[2:]...),
		"as text":            []byte(base64.RawURLEncoding.EncodeToString(exported)),
		"as hex":             []byte(hex.EncodeToString(exported)),
		"without the header": exported[headerLen:],
		"twice":              append(bytes.Clone(exported), exported...),
	} {
		got, err := ParseSigningKey(damaged)
		if err == nil || got != nil {
			t.Fatalf("%s: a damaged key was accepted", name)
		}
		requireSignError(t, err)
		assertNoSeedPart(t, name+": the error", err.Error(), exported)

		// The same bytes given where a public key is expected, and as a signature.
		_, err = ParseVerifyingKey(damaged)
		requireSignError(t, err)
		assertNoSeedPart(t, name+": the error from ParseVerifyingKey", err.Error(), exported)
		err = Verify(key.VerifyingKey(), PurposeGrant, signedRecord, damaged)
		requireSignError(t, err)
		assertNoSeedPart(t, name+": the error from Verify", err.Error(), exported)
	}
}
