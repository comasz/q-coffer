package store

import (
	"strings"
	"testing"
)

func TestIDRoundTrip(t *testing.T) {
	id := testID(0xf0)
	s := id.String()
	if len(s) != 32 || s != strings.ToLower(s) {
		t.Fatalf("bad text %q", s)
	}
	back, err := ParseID(s)
	if err != nil || back != id {
		t.Fatalf("%v %v", back, err)
	}
	if !(ID{}).IsZero() || id.IsZero() {
		t.Fatal("IsZero is wrong")
	}
}

func TestParseIDRefusals(t *testing.T) {
	good := testID(1).String()
	for name, s := range map[string]string{
		"empty":       "",
		"short":       good[:31],
		"long":        good + "0",
		"not hex":     good[:31] + "g",
		"upper case":  strings.ToUpper(testID(0xab).String()),
		"with space":  good[:31] + " ",
		"with prefix": "0x" + good[:30],
		"unicode":     good[:30] + "é",
	} {
		if _, err := ParseID(s); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

func FuzzParseID(f *testing.F) {
	f.Add(testID(1).String())
	f.Add("")
	f.Add(strings.Repeat("F", 32))
	f.Fuzz(func(t *testing.T, s string) {
		id, err := ParseID(s)
		if err != nil {
			return
		}
		// What is accepted is written back exactly as it was read.
		if id.String() != s {
			t.Fatalf("%q came back as %q", s, id.String())
		}
	})
}
