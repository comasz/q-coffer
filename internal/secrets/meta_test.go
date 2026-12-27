package secrets

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMetaRoundTripsAndIsWrittenTheSameEveryTime(t *testing.T) {
	for _, m := range []Meta{
		{Name: "GITHUB_TOKEN"},
		{Name: "a"},
		{Name: strings.Repeat("n", MaxNameBytes)},
		{Name: "Zugangsdaten für Ünïcode", Note: "line one\nline two\twith a tab"},
		{Name: "quote\" and \\ and <b>&", Note: "<script>&amp;\"</script>"},
		{Name: "秘密の鍵", Note: "日本語のメモ 🔑"},
		{Name: "inner  spaces are fine"},
	} {
		first, err := m.encode()
		if err != nil {
			t.Fatalf("%q: %v", m.Name, err)
		}
		second, _ := m.encode()
		if string(first) != string(second) {
			t.Errorf("%q: written two ways", m.Name)
		}
		got, err := decodeMeta(first)
		if err != nil || got != m {
			t.Errorf("%q: read back %+v, %v", m.Name, got, err)
		}
	}
}

func TestTheMetadataIsWrittenInTheDocumentedForm(t *testing.T) {
	got, err := Meta{Name: "A<B>&C", Note: "n"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"name":"A<B>&C","note":"n"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
	got, _ = Meta{Name: "x"}.encode()
	if want := `{"v":1,"name":"x"}`; string(got) != want {
		t.Errorf("an empty note must be left out: got %s, want %s", got, want)
	}
}

func TestNamesThatCannotBeUsed(t *testing.T) {
	long := strings.Repeat("n", MaxNameBytes+1)
	for name, in := range map[string]string{
		"empty":                "",
		"one byte too long":    long,
		"many bytes too long":  strings.Repeat("é", MaxNameBytes), // 2 bytes each
		"not utf-8":            "ab\xffcd",
		"leading space":        " name",
		"trailing space":       "name ",
		"only a space":         " ",
		"leading tab":          "\tname",
		"trailing new line":    "name\n",
		"new line inside":      "na\nme",
		"escape":               "na\x1bme",
		"nul":                  "na\x00me",
		"delete":               "na\x7fme",
		"c1 control":           "na\u0085me",
		"right-to-left mark":   "na\u200fme",
		"bidi override":        "na\u202eme",
		"zero width joiner":    "na\u200dme",
		"zero width space":     "na\u200bme",
		"byte order mark":      "\ufeffname",
		"line separator":       "na\u2028me",
		"paragraph separator":  "na\u2029me",
		"leading no-break":     "\u00a0name",
		"trailing ideographic": "name\u3000",
	} {
		if err := (Meta{Name: in}).Validate(); !errors.Is(err, ErrBadName) {
			t.Errorf("%s: %v, want ErrBadName", name, err)
		}
		if _, err := (Meta{Name: in}).encode(); !errors.Is(err, ErrBadName) {
			t.Errorf("%s: encode gave %v, want ErrBadName", name, err)
		}
	}
}

func TestNotesThatCannotBeUsed(t *testing.T) {
	for name, in := range map[string]string{
		"not utf-8":           "a\xc3(b",
		"escape":              "red \x1b[31m text",
		"nul":                 "a\x00b",
		"carriage return":     "a\rb",
		"bell":                "\a",
		"c1 control":          "a\u009bb",
		"line separator":      "a\u2028b",
		"paragraph separator": "a\u2029b",
	} {
		if err := (Meta{Name: "ok", Note: in}).Validate(); !errors.Is(err, ErrBadNote) {
			t.Errorf("%s: %v, want ErrBadNote", name, err)
		}
	}
	for _, ok := range []string{"", "plain", "two\nlines", "tab\there", "emoji 🔑", " spaces around are allowed "} {
		if err := (Meta{Name: "ok", Note: ok}).Validate(); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

func TestAnExactlyLongEnoughNameIsAccepted(t *testing.T) {
	if err := (Meta{Name: strings.Repeat("é", MaxNameBytes/2)}).Validate(); err != nil {
		t.Errorf("128 bytes of 2-byte characters: %v", err)
	}
}

func TestMetadataThatIsNotExactlyWhatIsWrittenIsRefused(t *testing.T) {
	for name, in := range map[string]string{
		"empty":                 ``,
		"not json":              `name`,
		"a list":                `["x"]`,
		"no version":            `{"name":"x"}`,
		"version 0":             `{"v":0,"name":"x"}`,
		"version 2":             `{"v":2,"name":"x"}`,
		"version as text":       `{"v":"1","name":"x"}`,
		"version as float":      `{"v":1.0,"name":"x"}`,
		"no name":               `{"v":1}`,
		"empty name":            `{"v":1,"name":""}`,
		"unknown field":         `{"v":1,"name":"x","extra":1}`,
		"null note":             `{"v":1,"name":"x","note":null}`,
		"empty note written":    `{"v":1,"name":"x","note":""}`,
		"wrong order":           `{"name":"x","v":1}`,
		"repeated key":          `{"v":1,"name":"x","name":"y"}`,
		"capitalised key":       `{"v":1,"Name":"x"}`,
		"all capitals key":      `{"V":1,"NAME":"x"}`,
		"spaces":                `{"v":1, "name":"x"}`,
		"leading space":         ` {"v":1,"name":"x"}`,
		"trailing new line":     "{\"v\":1,\"name\":\"x\"}\n",
		"two objects":           `{"v":1,"name":"x"}{"v":1,"name":"y"}`,
		"trailing garbage":      `{"v":1,"name":"x"}x`,
		"escaped letter":        `{"v":1,"name":"\u0078"}`,
		"escaped html":          `{"v":1,"name":"a\u003cb"}`,
		"invalid utf-8":         "{\"v\":1,\"name\":\"a\xffb\"}",
		"escaped control name":  `{"v":1,"name":"a\u001bb"}`,
		"escaped newline name":  `{"v":1,"name":"a\nb"}`,
		"escaped bidi name":     `{"v":1,"name":"a\u202eb"}`,
		"outer space name":      `{"v":1,"name":" x"}`,
		"escaped control note":  `{"v":1,"name":"x","note":"\u001b[2J"}`,
		"truncated":             `{"v":1,"name":"x"`,
		"name too long":         `{"v":1,"name":"` + strings.Repeat("n", MaxNameBytes+1) + `"}`,
		"surrogate half":        `{"v":1,"name":"a\ud800b"}`,
		"number name":           `{"v":1,"name":5}`,
		"nested":                `{"v":1,"name":{"a":1}}`,
		"null":                  `null`,
		"huge version":          `{"v":100000000000000000000,"name":"x"}`,
		"negative zero version": `{"v":-0,"name":"x"}`,
	} {
		if m, err := decodeMeta([]byte(in)); !errors.Is(err, ErrBadMetadata) {
			t.Errorf("%s: read %+v, %v; want ErrBadMetadata", name, m, err)
		}
	}
}

func TestNoErrorHoldsANameOrANote(t *testing.T) {
	secret := "test-value-not-a-real-secret"
	for _, err := range []error{
		func() error { _, e := decodeMeta([]byte(`{"v":1,"name":"` + secret + `","extra":1}`)); return e }(),
		func() error { _, e := (Meta{Name: " " + secret}).encode(); return e }(),
		func() error { _, e := (Meta{Name: "x", Note: secret + "\x00"}).encode(); return e }(),
	} {
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("error %v is missing or holds the text it was given", err)
		}
	}
}

func FuzzDecodeMeta(f *testing.F) {
	for _, m := range []Meta{{Name: "GITHUB_TOKEN"}, {Name: "n", Note: "a\nb"}, {Name: "é🔑"}} {
		b, _ := m.encode()
		f.Add(b)
	}
	f.Add([]byte(`{"v":1,"name":"x","extra":1}`))
	f.Add([]byte(`{"v":1,"name":"a\u202eb"}`))
	f.Add([]byte("{\"v\":1,\"name\":\"\xff\"}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := decodeMeta(data)
		if err != nil {
			if !errors.Is(err, ErrBadMetadata) {
				t.Fatalf("an error that is not ErrBadMetadata: %v", err)
			}
			return
		}
		// Whatever was accepted is the one form of what it says, text that is fit
		// to print, and writes back to the very same bytes.
		if err := m.Validate(); err != nil {
			t.Fatalf("accepted a Meta that does not validate: %v", err)
		}
		if !utf8.Valid(data) {
			t.Fatal("accepted bytes that are not UTF-8")
		}
		again, err := m.encode()
		if err != nil || string(again) != string(data) {
			t.Fatalf("not the form that is written: %q then %q (%v)", data, again, err)
		}
	})
}

// FuzzMetaWrites checks the other direction: whatever Validate lets through
// writes and reads back unchanged, and nothing else is written.
func FuzzMetaWrites(f *testing.F) {
	f.Add("name", "note")
	f.Add("a\x00", "")
	f.Add(" x", "y\r")
	f.Fuzz(func(t *testing.T, name, note string) {
		m := Meta{Name: name, Note: note}
		b, err := m.encode()
		if m.Validate() != nil {
			if err == nil {
				t.Fatal("wrote metadata that does not validate")
			}
			return
		}
		if err != nil {
			t.Fatalf("a valid Meta was not written: %v", err)
		}
		got, err := decodeMeta(b)
		if err != nil || got != m {
			t.Fatalf("read back %+v, %v", got, err)
		}
	})
}
