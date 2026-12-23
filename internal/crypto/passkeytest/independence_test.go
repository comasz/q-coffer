package passkeytest

import (
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The pretend phone is worth something only because it does not share code with
// the library that checks its answers. This keeps that true.
func TestThePretendPhoneSharesNoCodeWithTheLibraryItIsUsedToTest(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		seen++
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.Contains(path, "go-webauthn") || strings.Contains(path, "q-coffer/internal") {
				t.Errorf("%s imports %s: the pretend phone must be written from the standard alone", e.Name(), path)
			}
		}
	}
	if seen < 2 {
		t.Fatal("the test looked at no files")
	}
}
