package crypto

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"strings"
	"testing"

	agetest "c2sp.org/CCTV/age"
)

// The age project publishes a set of test files for the age format, made by
// someone else, with the result that reading each one must give. They are used
// here as a check on Open that does not depend on this package's own Seal:
// the files were not made by it, and they include files that are cut, changed or
// built wrongly in many small ways. They are read from the vectors module, so no
// key or file from it is copied into this repository.
//
// Only the vectors that use a hybrid post-quantum identity apply. q-coffer has no
// classic identity, passphrase or armor, so those vectors are skipped.

// stricterThanAge lists the vectors where Open refuses a file that the age
// specification says should be read, or refuses it for another reason than the
// vector names, because q-coffer accepts only what it writes itself: a file
// whose recipient stanzas are all hybrid post-quantum ones. The refusal is the
// point, and each is pinned, so that a change in either direction is noticed.
var stricterThanAge = map[string]struct {
	want error
	why  string
}{
	"hybrid_and_x25519": {ErrUnsupportedSealed, "success in age: a classic X25519 stanza next to the hybrid one, which protects the file only as well as X25519 does"},
	"hybrid_grease":     {ErrUnsupportedSealed, "success in age: stanzas of a type nobody knows around the hybrid one, which a reader must ignore"},
	"hybrid_uppercase":  {ErrUnsupportedSealed, "no match in age: a stanza type that differs from ours by case, so it is not a type q-coffer accepts"},
	"hybrid_x25519_arg": {ErrUnsupportedSealed, "header failure in age: a stanza of the classic X25519 type"},
}

type ageVector struct {
	name        string
	expect      string
	payloadHash string   // hex SHA-256 of the message, for success
	identities  []string // some vectors list a classic identity next to a hybrid one
	skip        string   // why the vector does not apply, if it does not
	file        []byte
}

func readAgeVector(tb testing.TB, name string) ageVector {
	tb.Helper()
	raw, err := fs.ReadFile(agetest.Vectors, name)
	if err != nil {
		tb.Fatal(err)
	}
	v := ageVector{name: name}
	compressed := false
	rest := raw
	for {
		line, after, ok := bytes.Cut(rest, []byte("\n"))
		if !ok {
			tb.Fatalf("%s: the vector has no file after its header", name)
		}
		rest = after
		if len(line) == 0 {
			break
		}
		key, value, _ := strings.Cut(string(line), ": ")
		switch key {
		case "expect":
			v.expect = value
		case "payload":
			v.payloadHash = value
		case "identity":
			v.identities = append(v.identities, value)
		case "passphrase":
			v.skip = "uses a passphrase"
		case "armored":
			v.skip = "is armored"
		case "compressed":
			compressed = true
		case "file key", "comment":
		default:
			tb.Fatalf("%s: a header key this test does not know: %q", name, key)
		}
	}
	if compressed {
		r, err := zlib.NewReader(bytes.NewReader(rest))
		if err != nil {
			tb.Fatal(err)
		}
		if rest, err = io.ReadAll(r); err != nil {
			tb.Fatal(err)
		}
	}
	v.file = rest
	return v
}

// hybridIdentity returns the one hybrid identity that a vector names. Classic
// identities are left out: q-coffer refuses them, and a vector that lists one
// next to a hybrid identity is still about the hybrid one.
func (v ageVector) hybridIdentity(tb testing.TB) (id *Identity, skip string) {
	tb.Helper()
	for _, text := range v.identities {
		parsed, err := ParseIdentity([]byte(text))
		if err == ErrClassicKey { //nolint:errorlint // sentinel returned as is
			continue
		}
		if err != nil {
			tb.Fatalf("an identity from the vectors was refused: %v", err)
		}
		if id != nil {
			return nil, "names more than one hybrid identity"
		}
		id = parsed
	}
	if id == nil {
		return nil, "names no hybrid identity, and q-coffer refuses classic ones"
	}
	return id, ""
}

func TestAgeTestVectors(t *testing.T) {
	entries, err := fs.ReadDir(agetest.Vectors, ".")
	if err != nil {
		t.Fatal(err)
	}
	lim := Limits{MaxPlaintext: 1 << 24, MaxRecipients: maxFormatRecipients}

	// Guard against passing because everything was skipped, which is what would
	// happen if the vectors changed the way they name their identities. This looks
	// at all the vectors, whatever subset of them -run selects.
	applicable := map[string]int{} // by what the vector expects
	for _, entry := range entries {
		v := readAgeVector(t, entry.Name())
		if _, skip := v.hybridIdentity(t); v.skip == "" && skip == "" {
			applicable[v.expect]++
		}
	}
	for _, expect := range []string{"success", "no match", "header failure"} {
		if applicable[expect] == 0 {
			t.Errorf("no vector with the result %q applies; the vectors may have changed", expect)
		}
	}
	for name := range stricterThanAge {
		if _, err := fs.Stat(agetest.Vectors, name); err != nil {
			t.Errorf("the vector %q, where Open is deliberately stricter than age, is gone: %v", name, err)
		}
	}

	for _, entry := range entries {
		v := readAgeVector(t, entry.Name())
		t.Run(v.name, func(t *testing.T) {
			if v.skip != "" {
				t.Skip(v.skip)
			}
			id, skip := v.hybridIdentity(t)
			if skip != "" {
				t.Skip(skip)
			}

			var want error
			switch v.expect {
			case "success":
			case "no match":
				want = ErrWrongKey
			case "HMAC failure", "header failure", "payload failure":
				want = ErrCorrupt
			default:
				t.Fatalf("a result this test does not know: %q", v.expect)
			}
			if d, ok := stricterThanAge[v.name]; ok {
				t.Logf("refused on purpose, unlike age (%s)", d.why)
				want = d.want
			}

			got, err := Open(enveloped(v.file), id, lim)
			if err != want { //nolint:errorlint // sentinel returned as is
				t.Fatalf("got %v, want %v (the vector expects %q)", err, want, v.expect)
			}
			if err != nil {
				requireSealError(t, err)
				if got != nil {
					t.Fatal("data was returned although opening was refused")
				}
				return
			}
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != v.payloadHash {
				t.Fatal("the message differs from the one the vector gives")
			}
		})
	}
}
