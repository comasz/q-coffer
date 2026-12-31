package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

var dotenvLimits = DotenvLimits{MaxValue: 64, MaxEntries: 20}

type pair struct{ name, value string }

func pairs(d Dotenv) []pair {
	var out []pair
	for _, e := range d.Entries {
		out = append(out, pair{e.Name, string(e.Value)})
	}
	return out
}

func parseOK(t *testing.T, text string) Dotenv {
	t.Helper()
	d, err := ParseDotenv([]byte(text), dotenvLimits)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return d
}

func TestDotenvReadsTheCommonForms(t *testing.T) {
	cases := []struct {
		name string
		file string
		want []pair
	}{
		{"one", "TEST_ONE=test-value-not-a-real-secret\n", []pair{{"TEST_ONE", "test-value-not-a-real-secret"}}},
		{"no line end at the end", "TEST_ONE=test-value", []pair{{"TEST_ONE", "test-value"}}},
		{"two, in order", "B=2\nA=1\n", []pair{{"B", "2"}, {"A", "1"}}},
		{"crlf", "A=1\r\nB=2\r\n", []pair{{"A", "1"}, {"B", "2"}}},
		{"blank lines and comments", "\n# a comment\n  # another\n\nA=1\n\n", []pair{{"A", "1"}}},
		{"export", "export A=1\nexport\tB=2\n", []pair{{"A", "1"}, {"B", "2"}}},
		{"a name that starts with export", "exported=1\nexport_x=2\n", []pair{{"exported", "1"}, {"export_x", "2"}}},
		{"blanks around", "  A  =  1  \n", []pair{{"A", "1"}}},
		{"name characters", "a.b-c_D9=1\n_x=2\n", []pair{{"a.b-c_D9", "1"}, {"_x", "2"}}},
		{"byte order mark", "\xEF\xBB\xBFA=1\n", []pair{{"A", "1"}}},
		{"equals signs in a value", "A=b=c==\n", []pair{{"A", "b=c=="}}},
		{"a comment after a value", "A=1 # why\nB=2\t#why\n", []pair{{"A", "1"}, {"B", "2"}}},
		{"names that differ in case are two names", "a=1\nA=2\n", []pair{{"a", "1"}, {"A", "2"}}},
		{"only the first comment counts", "A=1 # x # y\nB='1' # x # y\n", []pair{{"A", "1"}, {"B", "1"}}},
		{"a name of 128 bytes", strings.Repeat("N", 128) + "=1\n", []pair{{strings.Repeat("N", 128), "1"}}},
		{"a control character at the end of a value stays", "A=ab\x0c\nB=cd\x0b \n", []pair{{"A", "ab\x0c"}, {"B", "cd\x0b"}}},
		{"a hash that is not a comment", "A=a#b\nB=#c\n", []pair{{"A", "a#b"}, {"B", "#c"}}},
		{"nothing is expanded", "A=$HOME\nB=${A}x\nC=`x`\n", []pair{{"A", "$HOME"}, {"B", "${A}x"}, {"C", "`x`"}}},
		{"a backslash without quotes", "A=C:\\temp\\n\n", []pair{{"A", "C:\\temp\\n"}}},
		{"quotes inside an unquoted value", "A=ab\"cd'ef\n", []pair{{"A", "ab\"cd'ef"}}},
		{"double quotes", "A=\" a b \"\n", []pair{{"A", " a b "}}},
		{"escapes in double quotes", `A="x\ny\rz\tw\"q\\"` + "\n", []pair{{"A", "x\ny\rz\tw\"q\\"}}},
		{"nothing is expanded in double quotes", `A="$HOME ${X}"` + "\n", []pair{{"A", "$HOME ${X}"}}},
		{"single quotes keep everything", `A='a\nb "c" $D'` + "\n", []pair{{"A", `a\nb "c" $D`}}},
		{"a backslash before the closing single quote", `A='C:\temp\'` + "\nB='x\\\\'\n", []pair{{"A", `C:\temp\`}, {"B", `x\\`}}},
		{"a hash inside quotes", "A=\"a # b\"\nB='c # d'\n", []pair{{"A", "a # b"}, {"B", "c # d"}}},
		{"a comment after a closing quote", "A=\"a\" # c\nB='b'#c\n", []pair{{"A", "a"}, {"B", "b"}}},
		{"a value over lines", "A=\"line one\nline two\"\nB=2\n", []pair{{"A", "line one\nline two"}, {"B", "2"}}},
		{"a value over lines in single quotes", "A='one\ntwo'\n", []pair{{"A", "one\ntwo"}}},
		{"a value over lines with crlf is lf", "A=\"one\r\ntwo\"\r\nB=2\r\n", []pair{{"A", "one\ntwo"}, {"B", "2"}}},
		{"unicode", "A=ключ-🔑\n", []pair{{"A", "ключ-🔑"}}},
		{"nothing", "", nil},
		{"only comments", "# a\n# b\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := parseOK(t, c.file)
			got := pairs(d)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestDotenvTakesANameWithNoValueAsEmptyAndSaysWhere(t *testing.T) {
	d := parseOK(t, "A=1\nB=\nC=  \nD= # none\nE=\"\"\nF=''\nG=2\n")
	if got := pairs(d); fmt.Sprint(got) != fmt.Sprint([]pair{{"A", "1"}, {"G", "2"}}) {
		t.Fatalf("entries: %q", got)
	}
	want := []DotenvEmpty{{"B", 2}, {"C", 3}, {"D", 4}, {"E", 5}, {"F", 6}}
	if fmt.Sprint(d.Empty) != fmt.Sprint(want) {
		t.Fatalf("empty: %v, want %v", d.Empty, want)
	}
}

func TestDotenvLinesAreCounted(t *testing.T) {
	d := parseOK(t, "# one\n\nA=1\nB=\"x\ny\nz\"\r\n\nC=3\n")
	lines := map[string]int{}
	for _, e := range d.Entries {
		lines[e.Name] = e.Line
	}
	if lines["A"] != 3 || lines["B"] != 4 || lines["C"] != 8 {
		t.Fatalf("lines: %v", lines)
	}
}

func TestDotenvRefusesWhatItWouldHaveToGuess(t *testing.T) {
	cases := []struct {
		name string
		file string
		line int
		why  string
	}{
		{"a line that is nothing", "A=1\nhello\n", 2, whyNoEquals},
		{"no name", "=1\n", 1, whyNoName},
		{"a name that starts with a digit", "1A=1\n", 1, whyNoName},
		{"a name with a space in it", "A B=1\n", 1, whyNoEquals},
		{"a name with a hyphen first", "-A=1\n", 1, whyNoName},
		{"a name too long", strings.Repeat("A", 129) + "=1\n", 1, whyLongName},
		{"a name with a symbol", "A$=1\n", 1, whyNoEquals},
		{"a name of another script", "ключ=1\n", 1, whyNoName},
		{"export alone", "export\n", 1, whyNoEquals},
		{"export and then nothing", "export =1\n", 1, whyNoName},
		{"a double quote never closed", "A=1\nB=\"abc\nC=3\n", 2, whyUnclosed},
		{"a single quote never closed", "A='abc\n", 1, whyUnclosed},
		{"a backslash at the very end", "A=\"abc\\", 1, whyUnclosed},
		{"a quote never closed on the last line", "A=\"", 1, whyUnclosed},
		{"something after a closing quote", "A=\"a\" b\n", 1, whyAfterQuote},
		{"something right after a closing quote", "A='a'b\n", 1, whyAfterQuote},
		{"something after a multi-line value", "A=\"a\nb\" c\n", 2, whyAfterQuote},
		{"an escape that is not read", "A=\"a\\xb\"\n", 1, whyEscape},
		{"an escaped dollar", "A=\"\\$HOME\"\n", 1, whyEscape},
		{"an escaped newline", "A=\"a\\\nb\"\n", 1, whyEscape},
		{"a carriage return alone", "A=1\rB=2\n", 1, whyBareCR},
		{"a carriage return alone at the start of a line", "A=1\n\rB=2\n", 2, whyBareCR},
		{"a carriage return alone at the end", "A=1\r", 1, whyBareCR},
		{"a bad escape on a later line of a value", "A=\"a\nb\\xc\"\n", 2, whyEscape},
		{"a carriage return alone inside quotes", "A=\"a\rb\"\n", 1, whyBareCR},
		{"a zero byte", "A=1\nB=a\x00b\n", 2, whyNUL},
		{"text that is not UTF-8", "A=1\nB=a\xffb\n", 2, whyUTF8},
		{"a zero byte in a comment", "# a\x00\nA=1\n", 1, whyNUL},
		{"text that is not UTF-8 in a comment", "A=1\n# \xc3\n", 2, whyUTF8},
		{"a value too long", "A=" + strings.Repeat("x", 65) + "\n", 1, whyLongValue},
		{"a quoted value too long", "A=\"" + strings.Repeat("x", 65) + "\"\n", 1, whyLongValue},
		{"an escaped value too long", "\nA=\"" + strings.Repeat("\\n", 65) + "\"\n", 2, whyLongValue},
		{"a name given twice", "A=1\nB=2\nA=3\n", 3, fmt.Sprintf(whyRepeatedFmt, 1)},
		{"a lower case name given twice", "a.b=1\nc=2\na.b=3\n", 3, fmt.Sprintf(whyRepeatedFmt, 1)},
		{"a name given twice, the first empty", "A=\nA=3\n", 2, fmt.Sprintf(whyRepeatedFmt, 1)},
		{"a name given twice, the second empty", "A=1\nA=\n", 2, fmt.Sprintf(whyRepeatedFmt, 1)},
		{"a name given twice with export", "A=1\nexport A=2\n", 2, fmt.Sprintf(whyRepeatedFmt, 1)},
		{"a name given twice after a long value", "A=\"x\ny\"\nA=2\n", 3, fmt.Sprintf(whyRepeatedFmt, 1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := ParseDotenv([]byte(c.file), dotenvLimits)
			if err == nil {
				t.Fatalf("accepted: %q", pairs(d))
			}
			var de *DotenvError
			if !errors.As(err, &de) || !errors.Is(err, ErrBadDotenv) {
				t.Fatalf("not a DotenvError: %v", err)
			}
			if de.Line != c.line || de.Why != c.why {
				t.Fatalf("got line %d: %s\nwant line %d: %s", de.Line, de.Why, c.line, c.why)
			}
			if len(d.Entries) != 0 || len(d.Empty) != 0 {
				t.Fatal("a refused file returned entries")
			}
		})
	}
}

func TestDotenvLimitsOnTheNumberOfNames(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "N%d=%d\n", i, i+1)
	}
	if d := parseOK(t, b.String()); len(d.Entries) != 20 {
		t.Fatalf("%d entries", len(d.Entries))
	}
	// An empty one counts as a name too.
	if _, err := ParseDotenv([]byte(b.String()+"EXTRA=\n"), dotenvLimits); err == nil || !strings.Contains(err.Error(), "line 21") {
		t.Fatalf("a 21st name: %v", err)
	}
	if _, err := ParseDotenv([]byte(b.String()+"EXTRA=1\n"), dotenvLimits); !errors.Is(err, ErrBadDotenv) {
		t.Fatalf("a 21st name: %v", err)
	}
	// The value limit is exact.
	if d := parseOK(t, "A="+strings.Repeat("x", 64)+"\n"); len(d.Entries[0].Value) != 64 {
		t.Fatal("a value of exactly the limit was refused")
	}
}

// Whatever the file holds, an error says a line and a fixed reason, and never a
// name or a value from the file.
func TestDotenvErrorsHoldNothingFromTheFile(t *testing.T) {
	const name, value = "TEST_NAME_NOT_REAL", "test-value-not-a-real-secret"
	files := []string{
		name + "=" + value + "\n" + name + "=" + value + "\n",
		name + "=\"" + value + "\\x\"\n",
		name + "=\"" + value,
		name + "='" + value + "' " + value + "\n",
		name + "=" + value + "\x00\n",
		name + "=" + value + "\xff\n",
		name + "=" + strings.Repeat(value, 3) + "\n",
		value + "\n",
		name + " " + value + "\n",
	}
	for _, f := range files {
		_, err := ParseDotenv([]byte(f), dotenvLimits)
		if err == nil {
			t.Fatalf("accepted %q", f)
		}
		if strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "not-a-real") {
			t.Errorf("the error repeats the file: %v", err)
		}
	}
}

// A file with CRLF line ends reads as the same file with LF line ends.
func TestDotenvLineEndsDoNotChangeTheValues(t *testing.T) {
	lf := "# c\nA=1\nB=\"x\ny\"\nexport C='p\nq'\nD=\nE=e # c\n"
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	a, b := parseOK(t, lf), parseOK(t, crlf)
	if fmt.Sprint(pairs(a)) != fmt.Sprint(pairs(b)) || fmt.Sprint(a.Empty) != fmt.Sprint(b.Empty) {
		t.Fatalf("LF %q %v, CRLF %q %v", pairs(a), a.Empty, pairs(b), b.Empty)
	}
}

func TestDotenvValuesAreCopiesAndWipe(t *testing.T) {
	file := []byte("A=test-value-one\nB=\"test-value-two\"\nC='test-value-three'\n")
	d, err := ParseDotenv(file, dotenvLimits)
	if err != nil {
		t.Fatal(err)
	}
	// Erasing the input leaves the values as they were.
	clear(file)
	if string(d.Entries[0].Value) != "test-value-one" || string(d.Entries[1].Value) != "test-value-two" || string(d.Entries[2].Value) != "test-value-three" {
		t.Fatalf("a value shares the input: %q", pairs(d))
	}
	// And one value does not share bytes with the next.
	d.Entries[0].Value = append(d.Entries[0].Value[:0:0], d.Entries[0].Value...)
	vals := make([][]byte, len(d.Entries))
	for i, e := range d.Entries {
		vals[i] = e.Value
	}
	d.Wipe()
	for i, v := range vals {
		if !bytes.Equal(v, make([]byte, len(v))) {
			t.Fatalf("value %d was not erased: %q", i, v)
		}
	}
}

// What the parser accepts is always fit to hand to a session: names that pass the
// metadata checks, values that fit and are not empty, no name twice.
func checkAccepted(t *testing.T, d Dotenv, lim DotenvLimits) {
	t.Helper()
	seenNames := map[string]bool{}
	if len(d.Entries)+len(d.Empty) > lim.MaxEntries {
		t.Fatalf("%d names, limit %d", len(d.Entries)+len(d.Empty), lim.MaxEntries)
	}
	check := func(name string, line int) {
		if err := checkName(name); err != nil {
			t.Fatalf("accepted a name that is no name: %q", name)
		}
		if seenNames[name] {
			t.Fatalf("accepted %q twice", name)
		}
		seenNames[name] = true
		if line < 1 {
			t.Fatalf("line %d", line)
		}
	}
	for _, e := range d.Entries {
		check(e.Name, e.Line)
		if len(e.Value) == 0 || len(e.Value) > lim.MaxValue || !utf8.Valid(e.Value) || bytes.IndexByte(e.Value, 0) >= 0 {
			t.Fatalf("accepted a value that is not fit: %q", e.Value)
		}
	}
	for _, e := range d.Empty {
		check(e.Name, e.Line)
	}
}

func FuzzParseDotenv(f *testing.F) {
	for _, s := range []string{
		"A=1\n", "export A=1 # c\nB=\"x\\ny\"\nC='z'\n", "A=\"unclosed", "A='x'y\n", "\xEF\xBB\xBFA=1", "A=1\rB=2",
		"A=\"a\r\nb\"\r\n", "A=\\\n", "# only\n", "A=\x00", "A=\xff", "A=\"\\", strings.Repeat("A=1\n", 30),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ParseDotenv(data, dotenvLimits)
		if err != nil {
			var de *DotenvError
			if !errors.As(err, &de) || !errors.Is(err, ErrBadDotenv) || de.Line < 1 || de.Why == "" || len(d.Entries) != 0 {
				t.Fatalf("a refusal that is not one: %v", err)
			}
			if de.Line > 1+bytes.Count(data, []byte{'\n'}) {
				t.Fatalf("line %d is past the end of the file", de.Line)
			}
			return
		}
		checkAccepted(t, d, dotenvLimits)
	})
}

// writeDotenv writes entries in the one form that always reads back: double
// quotes with every escape.
func writeDotenv(entries []DotenvEntry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		b.WriteString(e.Name + "=\"")
		for _, c := range e.Value {
			switch c {
			case '\\':
				b.WriteString(`\\`)
			case '"':
				b.WriteString(`\"`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteString("\"\n")
	}
	return b.Bytes()
}

// A value that is written and read back is the value, whatever is in it.
func FuzzDotenvRoundTrip(f *testing.F) {
	f.Add("A", "test-value-not-a-real-secret", true)
	f.Add("a.b-c", "line\r\nbreak \\ \" ' # $X \t end", false)
	f.Add("_", "\r", true)
	f.Fuzz(func(t *testing.T, name, value string, crlf bool) {
		if name == "" || len(name) > MaxNameBytes || value == "" || len(value) > 64 || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			t.Skip()
		}
		for i := 0; i < len(name); i++ {
			if !isNameByte(name[i], i == 0) {
				t.Skip()
			}
		}
		file := writeDotenv([]DotenvEntry{{Name: name, Value: []byte(value)}})
		if crlf {
			file = bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n"))
		}
		d, err := ParseDotenv(file, dotenvLimits)
		if err != nil {
			t.Fatalf("what was written does not read: %v\n%q", err, file)
		}
		if len(d.Entries) != 1 || d.Entries[0].Name != name || string(d.Entries[0].Value) != value {
			t.Fatalf("read back %q, wrote %q", pairs(d), pair{name, value})
		}
	})
}

// The same, for single quotes, which keep everything but a quote and a carriage
// return.
func TestDotenvSingleQuotesKeepEveryByte(t *testing.T) {
	for _, v := range []string{"a\\nb", "$X ${Y}", " # not a comment ", "tab\there", "two\nlines", "\"double\"", "é🔑"} {
		d := parseOK(t, "A='"+v+"'\n")
		if len(d.Entries) != 1 || string(d.Entries[0].Value) != v {
			t.Errorf("%q came back as %q", v, pairs(d))
		}
	}
}

// A quoted value is made in one buffer of the size it can have at most, so that
// no copy of a part of it is left behind by a buffer that grew.
func TestDotenvQuotedValuesAreMadeInOneBuffer(t *testing.T) {
	long := strings.Repeat("test-value-", 5)
	for in, raw := range map[string]int{
		`A="` + long + `"` + "\n":       len(long),
		`A='` + long + `'` + "\n":       len(long),
		`A="a\nb\\c\"d"` + "\n":         len(`a\nb\\c\"d`),
		"A=\"one\r\ntwo\r\nthree\"\r\n": len("one\r\ntwo\r\nthree"),
		"A='x\ny'\n":                    len("x\ny"),
		"A='C:\\temp\\'\nB='x'\n":       len(`C:\temp\`),
	} {
		d := parseOK(t, in)
		if len(d.Entries) == 0 || cap(d.Entries[0].Value) != raw {
			t.Errorf("%q: the value has room for %d bytes, want %d", in, cap(d.Entries[0].Value), raw)
		}
	}
}
