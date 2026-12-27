package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxNameBytes is the longest name a secret may have, in bytes. It is a fact of
// the format and not a setting: a setting that was made smaller later would make
// names that were written under the old one unreadable. Settings still bound the
// whole sealed metadata (limits.max_metadata_bytes).
const MaxNameBytes = 128

// metaVersion is the version of the plaintext of a secret's sealed metadata.
const metaVersion = 1

// Meta is what a secret's sealed metadata holds: everything about the secret
// that must stay private except its value. It is sealed together with the value
// to the same keys, so the server never sees a name or a note.
type Meta struct {
	// Name is how the owner refers to the secret, 1 to [MaxNameBytes] bytes of
	// text with no control, format or line-separator characters and no space at
	// either end. Names are compared byte for byte.
	Name string
	// Note is free text for the owner: it may be empty and may hold new lines and
	// tabs but no other control characters. Its size is bounded by the limit on
	// the whole metadata.
	Note string
}

// The errors of the metadata. Like every error of this package they hold no
// name, no note and no value.
var (
	// ErrBadName means a name that cannot be used.
	ErrBadName = errors.New("a name must be 1 to 128 bytes of text, with no control or invisible formatting characters and no space at either end")
	// ErrBadNote means a note that cannot be used.
	ErrBadNote = errors.New("a note must be text with no control characters other than new lines and tabs")
	// ErrBadMetadata means sealed metadata that opened but is not what this
	// program writes. It was changed, or written by something else.
	ErrBadMetadata = errors.New("the name and note of a secret are not in the form this version of q-coffer writes")
)

// wire is the plaintext, written as JSON in a fixed order.
type wire struct {
	V    int    `json:"v"`
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
}

// Validate says whether the name and the note are fit to keep, with
// [ErrBadName] or [ErrBadNote].
func (m Meta) Validate() error {
	if err := checkName(m.Name); err != nil {
		return err
	}
	return checkNote(m.Note)
}

func checkName(name string) error {
	if len(name) < 1 || len(name) > MaxNameBytes || !utf8.ValidString(name) {
		return ErrBadName
	}
	// A control character could move the cursor or write over the screen of the
	// terminal that prints the name; a format or separator character could make
	// two different names look the same, or reorder what is shown.
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ErrBadName
		}
	}
	if strings.TrimFunc(name, unicode.IsSpace) != name {
		return ErrBadName
	}
	return nil
}

func checkNote(note string) error {
	if !utf8.ValidString(note) {
		return ErrBadNote
	}
	for _, r := range note {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.In(r, unicode.Zl, unicode.Zp) {
			return ErrBadNote
		}
	}
	return nil
}

// encode writes the plaintext of the metadata. The same Meta always gives the
// same bytes, which [decodeMeta] insists on.
func (m Meta) encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wire{V: metaVersion, Name: m.Name, Note: m.Note}); err != nil {
		return nil, fmt.Errorf("the name and note could not be written: %w", err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// decodeMeta reads metadata that was opened. It is strict: the bytes must be
// exactly what [Meta.encode] writes for the Meta they hold. That one rule
// refuses unknown fields, a missing or other version, repeated or differently
// cased keys, extra spaces, anything after the object, text that is not UTF-8
// (the JSON reader would quietly change it) and a name or note that does not
// pass the checks, so that what is printed to the owner's terminal is always
// text the owner could have typed in.
func decodeMeta(data []byte) (Meta, error) {
	var w wire
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || w.V != metaVersion {
		return Meta{}, ErrBadMetadata
	}
	m := Meta{Name: w.Name, Note: w.Note}
	again, err := m.encode()
	if err != nil || !bytes.Equal(again, data) {
		return Meta{}, ErrBadMetadata
	}
	return m, nil
}
