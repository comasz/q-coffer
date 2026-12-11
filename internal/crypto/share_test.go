package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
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
	"slices"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// sharePart returns the part of an exported share that the redaction checks look
// for: the values and the x coordinate. assertNoSeedPart takes everything after
// the first two bytes, so the two bytes before the part are passed along as well.
func sharePart(exported []byte) []byte {
	return exported[shareHeaderLen-headerLen:]
}

func TestParseShareRoundTrips(t *testing.T) {
	for _, shape := range []struct{ threshold, n, size int }{{2, 2, minSplitSecret}, {2, 3, 32}, {3, 5, 77}, {16, 16, 20}, {2, 2, maxSplitSecret}} {
		shares := mustSplit(t, patterned(shape.size), shape.threshold, shape.n)
		parsed := make([]*Share, len(shares))
		for i, s := range shares {
			b := mustExportShare(t, s)
			p, err := ParseShare(b)
			if err != nil {
				t.Fatalf("%d-of-%d, %d bytes: share %d: %v", shape.threshold, shape.n, shape.size, i, err)
			}
			if !bytes.Equal(mustExportShare(t, p), b) || p.Threshold() != shape.threshold {
				t.Fatalf("share %d did not survive being parsed again", i)
			}
			parsed[i] = p
		}
		if got := mustCombine(t, parsed); !bytes.Equal(got, patterned(shape.size)) {
			t.Fatalf("%d-of-%d, %d bytes: parsed shares gave the wrong secret", shape.threshold, shape.n, shape.size)
		}
	}
}

// buildShare writes a share by hand: a header with the given threshold and size
// field, then values bytes of value 0x07 and the x coordinate. Nothing here makes
// sure the parts agree, which is the point.
func buildShare(threshold byte, size uint16, values int, x byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{formatV1, algShamirGF256, threshold}, size)
	b = append(b, slicesOf(shareSetLen, 0xaa)...)
	b = append(b, slicesOf(values, 0x07)...)
	return append(b, x)
}

// slicesOf returns n bytes of one value.
func slicesOf(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }

func TestParseShareRefusals(t *testing.T) {
	good := mustExportShare(t, mustSplit(t, []byte(fakeSecret), 2, 3)[0])
	size := len(fakeSecret)

	with := func(edit func(b []byte) []byte) []byte { return edit(bytes.Clone(good)) }
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"nil", nil, ErrMalformedShare},
		{"empty", []byte{}, ErrMalformedShare},
		{"one byte", good[:1], ErrMalformedShare},
		{"the header alone", good[:headerLen], ErrMalformedShare},
		{"up to the threshold", good[:headerLen+1], ErrMalformedShare},
		{"up to the size", good[:headerLen+3], ErrMalformedShare},
		{"the whole header", good[:shareHeaderLen], ErrMalformedShare},
		{"a header and one byte", good[:shareHeaderLen+1], ErrMalformedShare},
		{"cut short by a byte", good[:len(good)-1], ErrMalformedShare},
		{"cut short by the x coordinate and a value", good[:len(good)-2], ErrMalformedShare},
		{"cut in half", good[:len(good)/2], ErrMalformedShare},
		{"with a byte added", append(bytes.Clone(good), 0x42), ErrMalformedShare},
		{"with a zero byte added", append(bytes.Clone(good), 0), ErrMalformedShare},
		{"twice", append(bytes.Clone(good), good...), ErrMalformedShare},
		{"without its header", good[headerLen:], ErrUnsupportedFormat}, // the threshold is read as a version
		{"threshold zero", with(func(b []byte) []byte { b[headerLen] = 0; return b }), ErrMalformedShare},
		{"threshold one", with(func(b []byte) []byte { b[headerLen] = 1; return b }), ErrMalformedShare},
		{"threshold above the most shares", with(func(b []byte) []byte { b[headerLen] = maxShares + 1; return b }), ErrMalformedShare},
		{"threshold 255", with(func(b []byte) []byte { b[headerLen] = 255; return b }), ErrMalformedShare},
		{"x coordinate zero", with(func(b []byte) []byte { b[len(b)-1] = 0; return b }), ErrMalformedShare},
		{"a version this does not know", with(func(b []byte) []byte { b[0] = 2; return b }), ErrUnsupportedFormat},
		{"an algorithm this does not know", with(func(b []byte) []byte { b[1] = 2; return b }), ErrUnsupportedFormat},
		{"version zero", with(func(b []byte) []byte { b[0] = 0; return b }), ErrUnsupportedFormat},
		{"another version and a size of its own", []byte{2, 1, 9, 9, 9}, ErrUnsupportedFormat},
		{"a signing key", append([]byte{formatV1, algMLDSA65}, make([]byte, 32)...), ErrMalformedShare},
		// The size field is what makes the length checkable, and each way it can
		// disagree with what is there is refused.
		{"a size one too large for what is there", buildShare(2, uint16(size+1), size, 9), ErrMalformedShare},
		{"a size one too small for what is there", buildShare(2, uint16(size-1), size, 9), ErrMalformedShare},
		{"a size of zero", buildShare(2, 0, 0, 9), ErrMalformedShare},
		{"a size of zero with values", buildShare(2, 0, size, 9), ErrMalformedShare},
		{"a size under the smallest secret", buildShare(2, minSplitSecret-1, minSplitSecret-1, 9), ErrMalformedShare},
		{"a size over the largest secret", buildShare(2, maxSplitSecret+1, maxSplitSecret+1, 9), ErrMalformedShare},
		{"a size of 65535", buildShare(2, 65535, 65535, 9), ErrMalformedShare},
		{"the size bytes in the wrong order", with(func(b []byte) []byte { b[headerLen+1], b[headerLen+2] = b[headerLen+2], b[headerLen+1]; return b }), ErrMalformedShare},
		{"no values, only x", buildShare(2, minSplitSecret, 0, 9), ErrMalformedShare},
	}
	for _, tc := range tests {
		got, err := ParseShare(tc.data)
		requireError(t, tc.name, err, tc.want)
		if got != nil {
			t.Fatalf("%s: a share was returned with the error", tc.name)
		}
	}
}

// The border of what is a share, at both ends and for every threshold.
func TestParseShareAcceptsExactlyTheShapesSplitMakes(t *testing.T) {
	for threshold := range 256 {
		for _, size := range []int{0, 1, minSplitSecret - 1, minSplitSecret, minSplitSecret + 1, maxSplitSecret - 1, maxSplitSecret, maxSplitSecret + 1} {
			b := buildShare(byte(threshold), uint16(size), size, 9) //nolint:gosec // range 256, and sizes under 2000
			_, err := ParseShare(b)
			shapeOK := threshold >= minThreshold && threshold <= maxShares
			sizeOK := size >= minSplitSecret && size <= maxSplitSecret
			if shapeOK && sizeOK {
				if err != nil {
					t.Fatalf("threshold %d, secret of %d bytes was refused: %v", threshold, size, err)
				}
				continue
			}
			requireError(t, fmt.Sprintf("threshold %d, secret of %d bytes", threshold, size), err, ErrMalformedShare)
		}
	}
	// Every x coordinate but zero.
	for x := range 256 {
		_, err := ParseShare(buildShare(2, minSplitSecret, minSplitSecret, byte(x))) //nolint:gosec // range 256
		if x == 0 {
			requireError(t, "x = 0", err, ErrMalformedShare)
		} else if err != nil {
			t.Fatalf("x = %d was refused: %v", x, err)
		}
	}
	// Every wrong size field for one share, so that the size is compared exactly
	// and not as a bound.
	for field := range 2000 {
		_, err := ParseShare(buildShare(2, uint16(field), 40, 9)) //nolint:gosec // range 2000
		if field == 40 {
			if err != nil {
				t.Fatalf("a size of 40 for 40 values was refused: %v", err)
			}
			continue
		}
		requireError(t, fmt.Sprintf("a size of %d for 40 values", field), err, ErrMalformedShare)
	}
}

func TestParseShareRefusesEveryOtherVersionAndAlgorithm(t *testing.T) {
	good := mustExportShare(t, mustSplit(t, []byte(fakeSecret), 2, 2)[0])
	for version := range 256 {
		for algorithm := range 256 {
			if version == int(formatV1) && algorithm == int(algShamirGF256) {
				continue
			}
			b := bytes.Clone(good)
			b[0], b[1] = byte(version), byte(algorithm) //nolint:gosec // range 256
			got, err := ParseShare(b)
			if err != ErrUnsupportedFormat || got != nil { //nolint:errorlint // constants
				t.Fatalf("version %d algorithm %d: %v", version, algorithm, err)
			}
		}
	}
	// The header is looked at before the length, so a format of another size is
	// reported as unknown and not as damaged.
	if _, err := ParseShare([]byte{3, 1}); err != ErrUnsupportedFormat { //nolint:errorlint // constants
		t.Fatalf("a header of another version alone: %v", err)
	}
}

func TestParseShareKeepsNothingOfItsInput(t *testing.T) {
	good := mustExportShare(t, mustSplit(t, []byte(fakeSecret), 2, 2)[0])
	input := bytes.Clone(good)
	s, err := ParseShare(input)
	if err != nil {
		t.Fatal(err)
	}
	clear(input) // as a caller must
	if !bytes.Equal(mustExportShare(t, s), good) {
		t.Fatal("the share changed when its input was erased")
	}
}

func TestShareExportIsACopy(t *testing.T) {
	s := mustSplit(t, []byte(fakeSecret), 2, 2)[0]
	first := mustExportShare(t, s)
	want := bytes.Clone(first)
	clear(first)
	if second := mustExportShare(t, s); !bytes.Equal(second, want) {
		t.Fatal("erasing an export changed the share")
	}
	a, b := mustExportShare(t, s), mustExportShare(t, s)
	a[len(a)-1] ^= 1
	if bytes.Equal(a, b) {
		t.Fatal("two exports share memory")
	}
}

func TestShareDestroyErasesTheBytes(t *testing.T) {
	s := mustSplit(t, []byte(fakeSecret), 2, 3)[0]
	held := s.state.Load().data // the share's own memory, kept to look at after the share is gone
	if isZero(held) {
		t.Fatal("the share held nothing to begin with")
	}
	s.Destroy()
	if !isZero(held) {
		t.Fatal("Destroy left the share's bytes in memory")
	}
	if s.held() || s.Threshold() != 0 {
		t.Fatal("a destroyed share still reports itself as held")
	}
	if b, err := s.Export(); err != ErrNoShare || b != nil { //nolint:errorlint // constants
		t.Fatalf("Export of a destroyed share: %v, %v", b, err)
	}
	s.Destroy() // twice is fine
	if got, want := s.String(), "[q-coffer share: destroyed]"; got != want {
		t.Fatalf("a destroyed share prints %q, want %q", got, want)
	}
}

func TestAShareThatIsNotThereIsRefusedEverywhere(t *testing.T) {
	for name, s := range map[string]*Share{"nil": nil, "zero": {}} {
		if b, err := s.Export(); err != ErrNoShare || b != nil { //nolint:errorlint // constants
			t.Fatalf("%s: Export gave %v, %v", name, b, err)
		}
		if s.Threshold() != 0 || s.held() {
			t.Fatalf("%s: reports a threshold or a share", name)
		}
		s.Destroy() // must not panic
		if got := s.String(); got != "[q-coffer share: destroyed]" {
			t.Fatalf("%s: prints %q", name, got)
		}
		if got, err := Combine([]*Share{s, s}); err != ErrNoShare || got != nil { //nolint:errorlint // constants
			t.Fatalf("%s: Combine gave %v, %v", name, got, err)
		}
	}
}

// Whatever is read as a share and refused, the answer is one of the constant
// errors, so it can never repeat the bytes, which may be a share that was
// damaged on its way or put in the wrong place.
func TestShareErrorsNeverRepeatTheInput(t *testing.T) {
	s := mustSplit(t, patterned(64), 2, 3)[0]
	exported := mustExportShare(t, s)
	part := sharePart(exported)
	for name, damaged := range map[string][]byte{
		"cut short":          exported[:len(exported)-1],
		"padded":             append(bytes.Clone(exported), 7, 8, 9),
		"another version":    append([]byte{2}, exported[1:]...),
		"another algorithm":  append([]byte{1, 9}, exported[2:]...),
		"as hex":             []byte(hex.EncodeToString(exported)),
		"as base64":          []byte(base64.StdEncoding.EncodeToString(exported)),
		"without the header": exported[shareHeaderLen:],
		"twice":              append(bytes.Clone(exported), exported...),
		"at x = 0":           append(bytes.Clone(exported[:len(exported)-1]), 0),
	} {
		got, err := ParseShare(damaged)
		if err == nil || got != nil {
			t.Fatalf("%s: a damaged share was accepted", name)
		}
		requireShareError(t, err)
		assertNoSeedPart(t, name+": the error", err.Error(), part)
	}
}

// ---- A share must never reveal itself by accident ----

// recognisableShare returns a share whose values are printable text. Binary
// values that leak into a log are escaped beyond recognition by the log's
// encoder, and a check that looks for them would see nothing, so the redaction
// tests also use a share that a leak would show up in as it is.
func recognisableShare(tb testing.TB) *Share {
	tb.Helper()
	text := []byte("The-values-of-this-share-are-printable-so-a-leak-shows-up-ABC")
	return forgeShare(tb, mustSplit(tb, patterned(48), 2, 3)[0], func(b []byte) {
		copy(b[shareHeaderLen:len(b)-1], text)
		b[len(b)-1] = 'x'
	})
}

func TestShareNeverPrintsTheShare(t *testing.T) {
	s := recognisableShare(t)
	part := sharePart(mustExportShare(t, s))

	// What a program that handled a Share by value would print, which go vet would
	// stop it from writing, so the copy is made by reflection.
	byValue := reflect.ValueOf(s).Elem().Interface()

	values := map[string]any{
		"pointer":                    s,
		"in an interface":            any(s),
		"by value":                   byValue,
		"in a slice":                 []*Share{s},
		"in a map":                   map[string]*Share{"server": s},
		"in a struct (exported)":     struct{ Share *Share }{s},
		"in a struct (unexported)":   struct{ share *Share }{s},
		"in a pointer to a struct":   &struct{ Share *Share }{s},
		"in a wrapped error":         fmt.Errorf("storing the share %v: %w", s, io.ErrUnexpectedEOF),
		"in a joined error":          errors.Join(io.EOF, fmt.Errorf("%v", s)),
		"in a nested slice of any":   []any{1, "two", s},
		"in an array":                [1]*Share{s},
		"in a map with a key as key": map[*Share]int{s: 1},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%t", "%e", "%10.3v", "%-100s", "%08d"}
	for name, value := range values {
		for _, verb := range verbs {
			assertNoSeedPart(t, fmt.Sprintf("%s printed with %s", name, verb), fmt.Sprintf(verb, value), part)
		}
		assertNoSeedPart(t, name+" printed with Sprint", fmt.Sprint(value), part)
		assertNoSeedPart(t, name+" printed with Sprintln", fmt.Sprintln(value), part)
	}
	for _, verb := range verbs {
		if got, want := fmt.Sprintf(verb, s), s.String(); got != want {
			t.Fatalf("%s printed %q, want the same placeholder as String (%q)", verb, got, want)
		}
	}
	if got := s.String(); got != "[q-coffer share]" {
		t.Fatalf("unexpected placeholder %q", got)
	}

	// The control: the helper does see the share when it is there, in every form,
	// so its silence above means something.
	exported := mustExportShare(t, s)
	for name, shown := range map[string]string{
		"raw":    string(exported),
		"hex":    hex.EncodeToString(exported[shareHeaderLen:]),
		"base64": base64.StdEncoding.EncodeToString(exported),
		"URL":    base64.RawURLEncoding.EncodeToString(exported[1:]),
		"list":   fmt.Sprintf("%v", exported[shareHeaderLen:]),
	} {
		var failed bool
		func() {
			probe := &recordingTB{TB: t}
			defer func() { failed = probe.failed; _ = recover() }()
			assertNoSeedPart(probe, name, "before "+shown+" after", part)
		}()
		if !failed {
			t.Fatalf("the check did not notice the share written out as %s", name)
		}
	}
}

func TestShareNeverReachesTheLogs(t *testing.T) {
	s := recognisableShare(t)
	part := sharePart(mustExportShare(t, s))

	t.Run("log", func(t *testing.T) {
		var buf bytes.Buffer
		l := log.New(&buf, "", 0)
		l.Print(s)
		l.Printf("share %v %+v %#v %s", s, s, s, s)
		l.Println("share", s)
		assertNoSeedPart(t, "the log", buf.String(), part)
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
			logger.Info("loaded", "share", s)
			logger.Info("loaded", slog.Any("share", s))
			logger.Info("loaded", slog.Group("shares", slog.Any("server", s)))
			logger.With("share", s).Info("loaded")
			logger.Info("loaded", "shares", []*Share{s})
			logger.Info("loaded", "by name", map[string]*Share{"server": s})
			logger.Error("failed", "err", fmt.Errorf("could not use %v: %w", s, io.EOF))
			assertNoSeedPart(t, "the log", buf.String(), part)
			if !strings.Contains(buf.String(), "q-coffer share") {
				t.Fatalf("the share placeholder is missing from the log: %q", buf.String())
			}
		})
	}
}

func TestShareIsRefusedByEncoders(t *testing.T) {
	s := recognisableShare(t)
	part := sharePart(mustExportShare(t, s))

	t.Run("json", func(t *testing.T) {
		for name, value := range map[string]any{
			"share":        s,
			"struct field": struct{ Share *Share }{s},
			"map value":    map[string]any{"share": s},
			"slice":        []*Share{s},
			"struct with tags": struct {
				Share *Share `json:"share,omitempty"`
			}{s},
		} {
			out, err := json.Marshal(value)
			if !errors.Is(err, errShareNotText) {
				t.Fatalf("%s: want the not-text refusal, got %v", name, err)
			}
			assertNoSeedPart(t, name+" JSON output", string(out), part)
			assertNoSeedPart(t, name+" JSON error", err.Error(), part)
		}
	})
	t.Run("xml", func(t *testing.T) {
		out, err := xml.Marshal(struct{ Share *Share }{s})
		if err == nil {
			t.Fatal("xml accepted a share")
		}
		assertNoSeedPart(t, "XML output", string(out), part)
		assertNoSeedPart(t, "XML error", err.Error(), part)
	})
	t.Run("toml", func(t *testing.T) {
		out, err := toml.Marshal(struct{ Share *Share }{s})
		if err == nil {
			t.Fatalf("toml accepted a share and wrote %d bytes", len(out))
		}
		assertNoSeedPart(t, "TOML output", string(out), part)
		assertNoSeedPart(t, "TOML error", err.Error(), part)
	})
	t.Run("gob", func(t *testing.T) {
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(s); err == nil {
			t.Fatal("gob accepted a share")
		}
		assertNoSeedPart(t, "gob output", buf.String(), part)
	})
	t.Run("MarshalText", func(t *testing.T) {
		out, err := s.MarshalText()
		if err == nil || out != nil {
			t.Fatal("MarshalText must refuse")
		}
	})
}

// The limits as the crypto spec states them, written as the numbers they are.
// The tests above use the constants for their borders, so changing a constant
// would move the border and the test with it: this one cannot be moved that way.
func TestTheLimitsAreAsTheSpecStatesThem(t *testing.T) {
	size := func(n int) []byte { return patterned(n) }

	// Secrets of 16 to 1024 bytes are split; 15 is refused as too short, 1025 as
	// too large.
	for _, n := range []int{16, 17, 1023, 1024} {
		if _, err := Split(size(n), 2, 2); err != nil {
			t.Fatalf("a secret of %d bytes was refused: %v", n, err)
		}
	}
	for n, want := range map[int]error{0: ErrBadSplit, 1: ErrBadSplit, 15: ErrBadSplit, 1025: ErrTooLarge, 2000: ErrTooLarge} {
		_, err := Split(size(n), 2, 2)
		requireError(t, fmt.Sprintf("a secret of %d bytes", n), err, want)
	}

	// Up to 16 shares, of which 2 to 16 are needed.
	for _, shape := range [][2]int{{2, 2}, {2, 16}, {16, 16}, {3, 16}} {
		if _, err := Split(size(32), shape[0], shape[1]); err != nil {
			t.Fatalf("%d of %d was refused: %v", shape[0], shape[1], err)
		}
	}
	for _, shape := range [][2]int{{1, 2}, {0, 0}, {3, 2}, {2, 17}, {17, 17}, {16, 15}} {
		_, err := Split(size(32), shape[0], shape[1])
		requireError(t, fmt.Sprintf("%d of %d", shape[0], shape[1]), err, ErrBadSplit)
	}
	if _, err := Combine(slices.Repeat([]*Share{nil}, 17)); err != ErrMismatchedShares { //nolint:errorlint // constants
		t.Fatalf("17 shares: %v", err)
	}

	// A share is the secret and 22 bytes: 21 of header and one of x.
	got := mustExportShare(t, mustSplit(t, size(32), 2, 2)[0])
	if len(got) != 32+22 || shareHeaderLen != 21 || shareSetLen != 16 || algShamirGF256 != 1 {
		t.Fatalf("a share of a 32-byte secret is %d bytes (header %d, identifier %d, algorithm %d)", len(got), shareHeaderLen, shareSetLen, algShamirGF256)
	}
	// And the parser's borders, as numbers: sizes 16 to 1024, thresholds 2 to 16.
	for _, c := range []struct {
		threshold byte
		size      uint16
		ok        bool
	}{
		{2, 16, true}, {16, 1024, true}, {2, 15, false}, {2, 1025, false}, {1, 16, false}, {17, 16, false},
	} {
		_, err := ParseShare(buildShare(c.threshold, c.size, int(c.size), 9))
		if c.ok != (err == nil) {
			t.Fatalf("threshold %d, size %d: accepted %v, want %v (%v)", c.threshold, c.size, err == nil, c.ok, err)
		}
	}
}
