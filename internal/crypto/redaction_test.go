package crypto

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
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
