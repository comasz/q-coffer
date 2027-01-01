package crypto

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The package's rule is a fuzz test for every parser. These tests keep it true: a
// function that takes data from the caller has to be listed here, with the fuzz
// target that feeds it, or with the reason that it reads nothing from outside, so
// that adding one without a fuzz test fails the build, and so does a fuzz test
// that no longer calls what it is listed for.

// parserFuzzers maps each exported function or method that reads data which may
// come from outside (a file, a server, a person) to the fuzz target that feeds it
// any bytes. A method is written Type.Method.
var parserFuzzers = map[string]string{
	"ParseIdentity":              "FuzzParseIdentity",
	"ParseRecipient":             "FuzzParseRecipient",
	"Recipient.UnmarshalText":    "FuzzParseRecipient",
	"ParseVerifyingKey":          "FuzzParseVerifyingKey",
	"ParseVerifyingKeyText":      "FuzzParseVerifyingKeyText",
	"VerifyingKey.UnmarshalText": "FuzzParseVerifyingKeyText",
	"ParseSigningKey":            "FuzzParseSigningKey",
	"ParseShare":                 "FuzzParseShare",
	"Verify":                     "FuzzVerify",
	"VerifyItemRecord":           "FuzzVerifyItemRecord",
	"VerifyRecipientRecord":      "FuzzVerifyRecipientRecord",
	"VerifyPairingRequest":       "FuzzVerifyPairingRequest",
	"VerifyAgentRecord":          "FuzzVerifyAgentRecord",
	"ValidPairingLabel":          "FuzzValidPairingLabel",
	"VerifyGrant":                "FuzzVerifyGrant",
	"VerifyAuditEntry":           "FuzzVerifyAuditEntry",
	"AuditEntryHash":             "FuzzAuditEntryHash",
	"VerifyRequest":              "FuzzVerifyRequest",
	"SessionTokenID":             "FuzzSessionTokenID",
	"RequestHash":                "FuzzRequestHash",
	"ValidGrantHost":             "FuzzValidGrantHost",
	"ValidGrantCommand":          "FuzzValidGrantCommand",
	"Open":                       "FuzzOpen",
	"AgeFile":                    "FuzzAgeFile",
	"CheckSealed":                "FuzzCheckSealed",
	"Combine":                    "FuzzCombine",
	"TLSCertificate":             "FuzzTLSCertificate",
}

// notParsers are the exported functions that take bytes, text or shares and read
// nothing from outside: what they take is what the program itself made, and they
// write, never read. Each still has a fuzz test of its own, named in the reason.
var notParsers = map[string]string{
	"Seal":  "writes: takes the message to seal, which is the caller's own; FuzzSealOpen",
	"Sign":  "writes: takes the record to sign, which the program built; FuzzVerify signs the records it checks",
	"Split": "writes: takes a key the program made; FuzzSplitAndCombine",
}

// dataTypes are the parameter types that carry data in.
var dataTypes = []string{"[]byte", "string", "[]*Share"}

type parsedPackage struct {
	production []*ast.File
	tests      []*ast.File
}

func parsePackage(t *testing.T) parsedPackage {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var pkg parsedPackage
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if strings.HasSuffix(e.Name(), "_test.go") {
			pkg.tests = append(pkg.tests, file)
		} else {
			pkg.production = append(pkg.production, file)
		}
	}
	return pkg
}

// functionName returns "Name" for a function and "Type.Name" for a method, and
// false for what is not exported.
func functionName(fn *ast.FuncDecl) (string, bool) {
	if !fn.Name.IsExported() {
		return "", false
	}
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name, true
	}
	recv := strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*")
	if !ast.IsExported(recv) {
		return "", false
	}
	return recv + "." + fn.Name.Name, true
}

func takesData(fn *ast.FuncDecl) bool {
	for _, field := range fn.Type.Params.List {
		if slices.Contains(dataTypes, types.ExprString(field.Type)) {
			return true
		}
	}
	return false
}

// callsFunction reports whether body calls a function or method with this name.
func callsFunction(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			found = found || fun.Name == name
		case *ast.SelectorExpr:
			found = found || fun.Sel.Name == name
		}
		return true
	})
	return found
}

func TestEveryFunctionThatReadsDataHasAFuzzTarget(t *testing.T) {
	pkg := parsePackage(t)

	takers := map[string]bool{}
	for _, file := range pkg.production {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !takesData(fn) {
				continue
			}
			if name, exported := functionName(fn); exported {
				takers[name] = true
			}
		}
	}
	if len(takers) < 10 {
		t.Fatalf("found only %d functions that take data: the search is broken", len(takers))
	}

	// Every function that takes data is accounted for, and nothing listed is stale.
	var names []string
	for name := range takers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		_, isParser := parserFuzzers[name]
		_, isWriter := notParsers[name]
		switch {
		case isParser && isWriter:
			t.Errorf("%s is listed as a parser and as not a parser", name)
		case !isParser && !isWriter:
			t.Errorf("%s takes data from its caller. If it reads data that may come from outside, "+
				"write a fuzz target for it and add it to parserFuzzers; if it only writes, add it to notParsers with the reason", name)
		}
	}
	for name := range parserFuzzers {
		if !takers[name] {
			t.Errorf("parserFuzzers lists %s, which does not exist or takes no data", name)
		}
	}
	for name := range notParsers {
		if !takers[name] {
			t.Errorf("notParsers lists %s, which does not exist or takes no data", name)
		}
	}

	// Each fuzz target exists, is a fuzz target, and calls what it is listed for.
	fuzzers := map[string]*ast.FuncDecl{}
	for _, file := range pkg.tests {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				fuzzers[fn.Name.Name] = fn
			}
		}
	}
	for name, target := range parserFuzzers {
		fn, ok := fuzzers[target]
		if !ok {
			t.Errorf("%s: the fuzz target %s does not exist", name, target)
			continue
		}
		if len(fn.Type.Params.List) != 1 || types.ExprString(fn.Type.Params.List[0].Type) != "*testing.F" {
			t.Errorf("%s is not a fuzz target", target)
		}
		callee := name[strings.LastIndex(name, ".")+1:]
		if !callsFunction(fn.Body, callee) {
			t.Errorf("%s is listed as the fuzz target for %s but never calls it", target, name)
		}
	}
}

// Every reader looks at the two header bytes before it looks at the length. A
// later format may well be longer or shorter, so what it wrote is reported as
// one this version does not know, never as damaged; and fewer than two bytes
// cannot be a header at all, so they are what each kind calls malformed.
func TestTheHeaderIsReadBeforeTheLengthByEveryReader(t *testing.T) {
	id := newTestIdentity(t)
	signing := newTestSigningKey(t)
	pub := signing.VerifyingKey()
	share := mustExportShare(t, mustSplit(t, patterned(32), 2, 3)[0])
	signature := mustSign(t, signing, PurposeItem, signedRecord)

	type reader struct {
		name      string
		good      []byte
		malformed error // what fewer than two bytes are
		read      func(data []byte) error
		sampled   bool // costs too much to try all 65535 headers
	}
	readers := []reader{
		{"a sealed message", mustSeal(t, []byte(fakeSecret), id.Recipient()), ErrNotSealed,
			func(b []byte) error { _, err := Open(b, id, testLimits); return err }, false},
		{"an age file taken out of one", mustSeal(t, []byte(fakeSecret), id.Recipient()), ErrNotSealed,
			func(b []byte) error { _, err := AgeFile(b); return err }, false},
		{"a share", share, ErrMalformedShare,
			func(b []byte) error { _, err := ParseShare(b); return err }, false},
		{"a signing key", mustExport(t, signing), ErrMalformedSigningKey,
			func(b []byte) error { _, err := ParseSigningKey(b); return err }, false},
		{"a verifying key", pub.Bytes(), ErrMalformedVerifyingKey,
			func(b []byte) error { _, err := ParseVerifyingKey(b); return err }, false},
		{"a signature", signature, ErrMalformedSignature,
			func(b []byte) error { return Verify(pub, PurposeItem, signedRecord, b) }, true},
	}

	// A sample of headers for the readers that are costly: every version with the
	// right algorithm and the other way round, and the corners.
	var sample [][2]byte
	for _, v := range []byte{0, 1, 2, 3, 127, 128, 254, 255} {
		for _, a := range []byte{0, 1, 2, 3, 127, 128, 254, 255} {
			if v != 1 || a != 1 {
				sample = append(sample, [2]byte{v, a})
			}
		}
	}

	for _, r := range readers {
		t.Run(r.name, func(t *testing.T) {
			// The lengths: nothing but the header, a little more, a cut copy, a copy
			// with a byte added, double, and the right one.
			for _, length := range []int{2, 3, 10, len(r.good) - 1, len(r.good), len(r.good) + 1, 2 * len(r.good)} {
				data := make([]byte, length)
				copy(data, r.good)
				pairs := sample
				if !r.sampled {
					pairs = pairs[:0]
					for v := range 256 {
						for a := range 256 {
							if v != 1 || a != 1 {
								pairs = append(pairs, [2]byte{byte(v), byte(a)}) //nolint:gosec // 0 to 255
							}
						}
					}
				}
				for _, pair := range pairs {
					data[0], data[1] = pair[0], pair[1]
					if err := r.read(data); err != ErrUnsupportedFormat { //nolint:errorlint // sentinel returned as is
						t.Fatalf("%d bytes with the header %d, %d: got %v, want ErrUnsupportedFormat", length, pair[0], pair[1], err)
					}
				}
			}

			// Fewer than two bytes: not a header, not a format.
			for _, short := range [][]byte{nil, {}, {1}, {0}, {255}} {
				if err := r.read(short); err != r.malformed { //nolint:errorlint // sentinel returned as is
					t.Fatalf("%d bytes: got %v, want %v", len(short), err, r.malformed)
				}
			}
			// The control: the right header on the right object is accepted, so the
			// refusals above are about the header.
			if err := r.read(r.good); err != nil {
				t.Fatalf("the good object was refused: %v", err)
			}
		})
	}
}
