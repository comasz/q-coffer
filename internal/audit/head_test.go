package audit

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
)

func someHead(seq uint64) Head {
	h := Head{Seq: seq}
	for i := range h.Hash {
		h.Hash[i] = byte(i*7 + 1) //nolint:gosec // small test numbers
	}
	return h
}

func TestAHeadSurvivesBeingWrittenDownAndRead(t *testing.T) {
	for _, seq := range []uint64{1, 2, 9, 10, 99, 1234567, math.MaxInt64} {
		h := someHead(seq)
		text := FormatHead(h)
		if want := strconv.FormatUint(seq, 10) + ":"; !strings.HasPrefix(text, want) || len(text) != len(want)+128 {
			t.Fatalf("written as %q", text)
		}
		got, err := ParseHead(text)
		if err != nil || got != h {
			t.Fatalf("%q read as %+v, %v", text, got, err)
		}
	}
	if FormatHead(Head{}) != "0" {
		t.Errorf("the empty head is written as %q", FormatHead(Head{}))
	}
}

func TestOnlyTheExactSpellingOfAHeadIsRead(t *testing.T) {
	good := FormatHead(someHead(42))
	hash := good[3:]
	zeros := strings.Repeat("0", 128)
	bad := map[string]string{
		"nothing":                 "",
		"the empty head":          "0",
		"zero with a hash":        "0:" + hash,
		"no colon":                "42" + hash,
		"no number":               ":" + hash,
		"no hash":                 "42:",
		"leading zero":            "042:" + hash,
		"a plus":                  "+42:" + hash,
		"a minus":                 "-42:" + hash,
		"a space before":          " " + good,
		"a space after":           good + " ",
		"a newline after":         good + "\n",
		"a number with a space":   "4 2:" + hash,
		"a number in hex":         "2a:" + hash,
		"a number with a decimal": "42.0:" + hash,
		"a number too large":      "9223372036854775808:" + hash,
		"a number with 20 digits": "10000000000000000000:" + hash,
		"capital hex":             "42:" + strings.ToUpper(hash),
		"one capital":             "42:" + "A" + hash[1:],
		"a short hash":            good[:len(good)-1],
		"a long hash":             good + "0",
		"not hex":                 "42:" + strings.Repeat("g", 128),
		"a hash of zeros":         "42:" + zeros,
		"a second colon":          "42:" + hash[:60] + ":" + hash[61:],
		"two heads":               good + ":" + good,
		"a url":                   "https://example.com/" + good,
		"a unicode digit":         "４2:" + hash,
	}
	for name, text := range bad {
		h, err := ParseHead(text)
		if !errors.Is(err, ErrBadHead) || h != (Head{}) {
			t.Errorf("%s: %q gave %+v, %v", name, text, h, err)
		}
		if err != nil && len(text) > 8 && strings.Contains(err.Error(), text) {
			t.Errorf("%s: the error repeats the text", name)
		}
	}
	if _, err := ParseHead(good); err != nil {
		t.Fatal(err)
	}
}

var headModel = regexp.MustCompile(`^[1-9][0-9]{0,18}:[0-9a-f]{128}$`)

func FuzzParseHead(f *testing.F) {
	good := FormatHead(someHead(42))
	for _, s := range []string{
		good, "", "0", ":", "1:" + strings.Repeat("a", 128), "1:" + strings.Repeat("0", 128),
		"9223372036854775807:" + good[3:], "9223372036854775808:" + good[3:], good + "\n", strings.ToUpper(good),
		"0" + good, "+" + good,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		h, err := ParseHead(text)

		// The model: the exact shape, a number that fits, and a hash that is not
		// all zeros.
		want := headModel.MatchString(text)
		if want {
			num, _, _ := strings.Cut(text, ":")
			n, perr := strconv.ParseUint(num, 10, 63)
			want = perr == nil && n >= 1 && !strings.Contains(text, ":"+strings.Repeat("0", 128))
		}
		if (err == nil) != want {
			t.Fatalf("ParseHead(%q) gave %v, but the model says accepted=%v", text, err, want)
		}
		if err != nil {
			if !errors.Is(err, ErrBadHead) || h != (Head{}) {
				t.Fatalf("a refused head must be ErrBadHead and empty: %v %+v", err, h)
			}
			return
		}
		if FormatHead(h) != text {
			t.Fatalf("%q was read as %+v, which is written as %q", text, h, FormatHead(h))
		}
		if h.Seq < 1 || h.Seq > math.MaxInt64 || h.Hash == (crypto.AuditHash{}) {
			t.Fatalf("an accepted head that cannot exist: %+v", h)
		}
	})
}
