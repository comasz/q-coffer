package seen

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"strconv"
	"testing"
)

var nameModel = regexp.MustCompile(`^([0-9a-f]{32})-([1-9][0-9]*)$`)

// A name is a name only in the one spelling that the package writes.
func FuzzParseName(f *testing.F) {
	for _, s := range []string{
		"", "-", modelName(id(1), 3), modelName(id(1), 1<<62), modelName(ID{}, 3),
		hexID(id(1)) + "-03", hexID(id(1)) + "-+3",
		hexID(id(1)) + "--3", hexID(id(1)) + "-0",
		hexID(id(1)) + "-99999999999999999999",
		"ABCDEF0123456789ABCDEF0123456789-3", hexID(id(1)) + "-3-4",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		got, n, ok := parseName(name)

		want := false
		var wantID ID
		var wantN int
		if m := nameModel.FindStringSubmatch(name); m != nil {
			b, err := hex.DecodeString(m[1])
			num, nerr := strconv.ParseInt(m[2], 10, 0)
			if err == nil && nerr == nil && ID(b) != (ID{}) {
				want, wantID, wantN = true, ID(b), int(num)
			}
		}
		if ok != want || (ok && (got != wantID || n != wantN)) {
			t.Fatalf("%q: got %v %d %v, model %v %d %v", name, got, n, ok, wantID, wantN, want)
		}
		// And what is accepted is written back as it was read.
		if ok && fileName(got, n) != name {
			t.Fatalf("%q is read as %v %d but written as %q", name, got, n, fileName(got, n))
		}
	})
}

// A file is its name and its bytes saying the same thing, in the one form.
func FuzzParseFile(f *testing.F) {
	good := modelFile(id(1), 3, digest(1))
	f.Add(modelName(id(1), 3), good)
	f.Add(modelName(id(1), 3), good[:89])
	f.Add(modelName(id(1), 4), good)
	f.Add(modelName(id(1), 3), append(bytes.Clone(good), 0))
	f.Add("", []byte(nil))
	flipped := bytes.Clone(good)
	flipped[1] = 9
	f.Add(modelName(id(1), 3), flipped)
	f.Fuzz(func(t *testing.T, name string, b []byte) {
		gotID, gotN, gotD, err := parseFile(name, b)

		wantOK := false
		var wantID ID
		var wantN uint64
		var wantD Digest
		if m := nameModel.FindStringSubmatch(name); m != nil && len(b) == 90 && b[0] == 1 && b[1] == 1 {
			raw, _ := hex.DecodeString(m[1])
			num, nerr := strconv.ParseInt(m[2], 10, 0)
			if nerr == nil && ID(raw) != (ID{}) &&
				bytes.Equal(b[2:18], raw) && binary.BigEndian.Uint64(b[18:26]) == uint64(num) { //nolint:gosec // 1 or more
				wantOK, wantID, wantN, wantD = true, ID(raw), uint64(num), Digest(b[26:]) //nolint:gosec // 1 or more
			}
		}
		if (err == nil) != wantOK {
			t.Fatalf("%q: error %v, model accepts %v", name, err, wantOK)
		}
		if err == nil && (gotID != wantID || uint64(gotN) != wantN || gotD != wantD) { //nolint:gosec // 1 or more
			t.Fatalf("%q: read %v %d %x", name, gotID, gotN, gotD)
		}
		// What is accepted is written back to the same bytes.
		if err == nil && !bytes.Equal(encode(gotID, gotN, gotD), b) {
			t.Fatalf("%q was read but is not written back as it was", name)
		}
	})
}
