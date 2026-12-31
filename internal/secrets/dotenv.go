package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// ErrBadDotenv is what every error of [ParseDotenv] satisfies: the text is not a
// .env file that this program reads.
var ErrBadDotenv = errors.New("this is not a .env file that q-coffer can read")

// DotenvError says what is wrong with a .env file and on which line. It holds a
// line number and a fixed reason, never a name or a value from the file, so that
// it is safe to print and to log.
type DotenvError struct {
	// Line is the line the problem starts on, counted from 1.
	Line int
	// Why is a fixed sentence.
	Why string
}

func (e *DotenvError) Error() string {
	return "line " + strconv.Itoa(e.Line) + ": " + e.Why
}

// Is makes errors.Is(err, ErrBadDotenv) true for every error of the parser.
func (e *DotenvError) Is(target error) bool { return target == ErrBadDotenv }

// DotenvLimits bound what [ParseDotenv] accepts, from the settings.
type DotenvLimits struct {
	// MaxValue is the longest value, in bytes.
	MaxValue int
	// MaxEntries is the most names a file may give, empty ones included.
	MaxEntries int
}

// DotenvEntry is one NAME=value of a .env file.
type DotenvEntry struct {
	Name string
	// Value is never empty. The caller erases it with [Dotenv.Wipe] when done.
	Value []byte
	// Line is the line the entry starts on.
	Line int
}

// DotenvEmpty is a name that the file gives with no value, as a template does.
type DotenvEmpty struct {
	Name string
	Line int
}

// Dotenv is what was read from a .env file.
type Dotenv struct {
	// Entries are the names with a value, in the order of the file.
	Entries []DotenvEntry
	// Empty are the names given with nothing after the equals sign. A secret
	// cannot be empty, so they are not entries; they are reported, never dropped
	// quietly.
	Empty []DotenvEmpty
}

// Wipe overwrites every value.
func (d *Dotenv) Wipe() {
	for i := range d.Entries {
		clear(d.Entries[i].Value)
	}
}

// The reasons of a [DotenvError]. They are fixed sentences: nothing from the
// file is put in them.
const (
	whyNUL         = "the file holds a zero byte, so it is not text"
	whyUTF8        = "the file is not valid UTF-8 text"
	whyBareCR      = "a carriage return that is not part of a line end"
	whyNoName      = "this is not NAME=value, a comment or an empty line"
	whyLongName    = "the name is longer than 128 bytes"
	whyNoEquals    = "there is no equals sign after the name"
	whyUnclosed    = "a quote is opened here and never closed"
	whyAfterQuote  = "there is something after the closing quote that is not a comment"
	whyEscape      = "a backslash in double quotes must be followed by n, r, t, a quote or a backslash; put the value in single quotes to keep backslashes as they are"
	whyLongValue   = "the value is longer than limits.max_secret_bytes"
	whyTooMany     = "the file gives more names than limits.max_import_secrets"
	whyRepeatedFmt = "the name was given already on line %d, and a name may be given once"
)

// ParseDotenv reads a .env file, in the small form that nearly every tool reads
// the same way, and refuses anything it would have to guess about.
//
//   - A line is NAME=value, with an optional "export " in front. The name is a
//     letter or an underscore followed by letters, digits, underscores, dots and
//     hyphens, at most 128 bytes, so every name passes the checks of [Meta].
//     Blanks and tabs around the name and around the value are ignored.
//   - Blank lines and lines that start with # are ignored, as is a comment after
//     a value: a # that is preceded by a blank. A # right after the equals sign
//     is part of the value. Quote a value that holds " #".
//   - A value without quotes ends at the end of the line. Nothing in it means
//     anything: no $VAR, no backslash.
//   - A value in single quotes is taken literally, and may span lines.
//   - A value in double quotes may span lines and has the escapes \n, \r, \t,
//     \" and \\; any other backslash is refused, not guessed at. Nothing is
//     expanded, so $VAR stays $VAR.
//   - A line end inside quotes is one LF, whether the file used LF or CRLF.
//   - Nothing but a comment may follow a closing quote.
//   - A name given twice is refused, so that no value is silently chosen.
//   - A name with no value goes to Empty; it is not a secret.
//
// The file must be UTF-8 text with no zero byte (a leading byte order mark is
// ignored). The returned values are copies, so the caller can erase data, and
// [Dotenv.Wipe] the result, when done. An error is a [*DotenvError]: a line and a
// fixed reason, with nothing of the file in it.
func ParseDotenv(data []byte, lim DotenvLimits) (Dotenv, error) {
	data = bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return Dotenv{}, &DotenvError{Line: lineAt(data, i), Why: whyNUL}
	}
	if !utf8.Valid(data) {
		for i := 0; i < len(data); {
			r, n := utf8.DecodeRune(data[i:])
			if r == utf8.RuneError && n == 1 {
				return Dotenv{}, &DotenvError{Line: lineAt(data, i), Why: whyUTF8}
			}
			i += n
		}
	}
	p := &dotenvParser{data: data, line: 1, lim: lim}
	out, err := p.parse()
	if err != nil {
		out.Wipe()
		return Dotenv{}, err
	}
	return out, nil
}

// lineAt is the number of the line that byte i is on.
func lineAt(data []byte, i int) int { return 1 + bytes.Count(data[:i], []byte{'\n'}) }

type dotenvParser struct {
	data []byte
	pos  int
	line int
	lim  DotenvLimits
}

func (p *dotenvParser) fail(line int, why string) error { return &DotenvError{Line: line, Why: why} }

func (p *dotenvParser) atEnd() bool { return p.pos >= len(p.data) }

func (p *dotenvParser) peek() byte { return p.data[p.pos] }

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// isNameByte says whether c may be in a name: a letter or an underscore, and
// after the first byte also a digit, a dot or a hyphen.
func isNameByte(c byte, first bool) bool {
	if c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		return true
	}
	return !first && (c >= '0' && c <= '9' || c == '.' || c == '-')
}

func (p *dotenvParser) skipBlanks() {
	for !p.atEnd() && isBlank(p.peek()) {
		p.pos++
	}
}

// lineEnd consumes a line end if there is one at the position: LF or CRLF. A
// carriage return that is not part of one is an error.
func (p *dotenvParser) lineEnd() (bool, error) {
	if p.atEnd() {
		return false, nil
	}
	switch p.peek() {
	case '\n':
		p.pos++
		p.line++
		return true, nil
	case '\r':
		if p.pos+1 < len(p.data) && p.data[p.pos+1] == '\n' {
			p.pos += 2
			p.line++
			return true, nil
		}
		return false, p.fail(p.line, whyBareCR)
	}
	return false, nil
}

// skipLine goes to the start of the next line.
func (p *dotenvParser) skipLine() error {
	for !p.atEnd() {
		ok, err := p.lineEnd()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		p.pos++
	}
	return nil
}

func (p *dotenvParser) parse() (Dotenv, error) {
	var out Dotenv
	firstLine := map[string]int{}
	for !p.atEnd() {
		p.skipBlanks()
		if p.atEnd() {
			break
		}
		if ok, err := p.lineEnd(); err != nil || ok {
			if err != nil {
				return out, err
			}
			continue
		}
		if p.peek() == '#' {
			if err := p.skipLine(); err != nil {
				return out, err
			}
			continue
		}
		start := p.line
		if rest := p.data[p.pos:]; len(rest) > len("export") && bytes.HasPrefix(rest, []byte("export")) && isBlank(rest[len("export")]) {
			p.pos += len("export")
			p.skipBlanks()
		}
		name, err := p.name(start)
		if err != nil {
			return out, err
		}
		if prev, dup := firstLine[name]; dup {
			// The line of the first one is told, on the line of the second: that
			// is where the owner has to look.
			return out, p.fail(start, fmt.Sprintf(whyRepeatedFmt, prev))
		}
		firstLine[name] = start
		if len(firstLine) > p.lim.MaxEntries {
			return out, p.fail(start, whyTooMany)
		}
		p.skipBlanks()
		if p.atEnd() || p.peek() != '=' {
			return out, p.fail(start, whyNoEquals)
		}
		p.pos++
		value, err := p.value(start)
		if err != nil {
			clear(value)
			return out, err
		}
		if len(value) > p.lim.MaxValue {
			clear(value)
			return out, p.fail(start, whyLongValue)
		}
		if len(value) == 0 {
			out.Empty = append(out.Empty, DotenvEmpty{Name: name, Line: start})
			continue
		}
		out.Entries = append(out.Entries, DotenvEntry{Name: name, Value: value, Line: start})
	}
	return out, nil
}

// name reads a name.
func (p *dotenvParser) name(start int) (string, error) {
	from := p.pos
	for !p.atEnd() && isNameByte(p.peek(), p.pos == from) {
		p.pos++
	}
	if p.pos == from {
		return "", p.fail(start, whyNoName)
	}
	if p.pos-from > MaxNameBytes {
		return "", p.fail(start, whyLongName)
	}
	return string(p.data[from:p.pos]), nil
}

// value reads what follows the equals sign, up to and including the line end.
func (p *dotenvParser) value(start int) ([]byte, error) {
	spaced := false
	for !p.atEnd() && isBlank(p.peek()) {
		p.pos++
		spaced = true
	}
	if p.atEnd() {
		return nil, nil
	}
	switch p.peek() {
	case '"':
		p.pos++
		v, err := p.quoted(start, '"')
		if err != nil {
			return v, err
		}
		return v, p.afterQuote()
	case '\'':
		p.pos++
		v, err := p.quoted(start, '\'')
		if err != nil {
			return v, err
		}
		return v, p.afterQuote()
	}
	// Without quotes: to the end of the line, minus a comment.
	from := p.pos
	end := -1
	for !p.atEnd() {
		c := p.peek()
		if c == '\n' || c == '\r' {
			break
		}
		if c == '#' && (p.pos > from && isBlank(p.data[p.pos-1]) || p.pos == from && spaced) && end < 0 {
			end = p.pos
		}
		p.pos++
	}
	if end < 0 {
		end = p.pos
	}
	value := bytes.TrimRight(p.data[from:end], " \t")
	// The line end, or a stray carriage return.
	if _, err := p.lineEnd(); err != nil {
		return nil, err
	}
	return bytes.Clone(value), nil
}

// quoted reads up to the closing quote, which it consumes. In double quotes the
// escapes are read, and in both a CRLF is one LF.
func (p *dotenvParser) quoted(start int, quote byte) ([]byte, error) {
	// The closing quote is found first so that the value is made in one buffer of
	// the size it can have at most (escapes and CRLF only make it shorter): a
	// buffer that grew would leave copies of a part of the value behind.
	end := p.closing(quote)
	if end < 0 {
		return nil, p.fail(start, whyUnclosed)
	}
	v := make([]byte, 0, end-p.pos)
	for !p.atEnd() {
		c := p.peek()
		switch {
		case c == quote:
			p.pos++
			return v, nil
		case c == '\n':
			p.pos++
			p.line++
			v = append(v, '\n')
		case c == '\r':
			if p.pos+1 >= len(p.data) || p.data[p.pos+1] != '\n' {
				return v, p.fail(p.line, whyBareCR)
			}
			p.pos += 2
			p.line++
			v = append(v, '\n')
		case c == '\\' && quote == '"':
			var r byte
			switch p.data[p.pos+1] {
			case 'n':
				r = '\n'
			case 'r':
				r = '\r'
			case 't':
				r = '\t'
			case '"':
				r = '"'
			case '\\':
				r = '\\'
			default:
				return v, p.fail(p.line, whyEscape)
			}
			v = append(v, r)
			p.pos += 2
		default:
			v = append(v, c)
			p.pos++
		}
	}
	return v, p.fail(start, whyUnclosed)
}

// closing is the place of the quote that closes a value which starts at the
// position, or -1. In double quotes a backslash belongs together with the byte
// after it, so that an escaped quote does not close the value.
func (p *dotenvParser) closing(quote byte) int {
	for i := p.pos; i < len(p.data); i++ {
		switch c := p.data[i]; {
		case c == quote:
			return i
		case c == '\\' && quote == '"':
			i++
		}
	}
	return -1
}

// afterQuote reads what follows a closing quote: blanks and then a comment or the
// end of the line, and nothing else.
func (p *dotenvParser) afterQuote() error {
	p.skipBlanks()
	if p.atEnd() {
		return nil
	}
	if p.peek() == '#' {
		return p.skipLine()
	}
	if ok, err := p.lineEnd(); err != nil || ok {
		return err
	}
	return p.fail(p.line, whyAfterQuote)
}
