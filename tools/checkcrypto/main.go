// Command checkcrypto enforces the cryptography import policy: cryptographic
// packages may only be imported by internal/crypto (with a small, explicit
// exception for TLS configuration), and broken or classical-only algorithms
// are never imported anywhere.
package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// bannedEverywhere lists algorithms that must not appear in any file.
var bannedEverywhere = map[string]string{
	"crypto/md5":      "MD5 is broken",
	"crypto/sha1":     "SHA-1 is broken",
	"crypto/des":      "DES is broken",
	"crypto/rc4":      "RC4 is broken",
	"crypto/rsa":      "RSA is not post-quantum safe",
	"crypto/dsa":      "DSA is not post-quantum safe",
	"crypto/elliptic": "classical elliptic curves are not allowed",
	"crypto/ecdsa":    "ECDSA is not post-quantum safe",
}

// bannedOutsideTests lists packages that are fine in tests only.
var bannedOutsideTests = map[string]string{
	"math/rand":    "use crypto/rand inside internal/crypto for anything random",
	"math/rand/v2": "use crypto/rand inside internal/crypto for anything random",
}

// cryptoPrefixes marks import paths that count as cryptographic.
var cryptoPrefixes = []string{
	"crypto",
	"golang.org/x/crypto",
	"filippo.io/age",
	"github.com/cloudflare/circl",
	// Secret sharing, which splits the break-glass key. Only this package of
	// OpenBao's SDK is named, so that taking another one is a decision.
	"github.com/openbao/openbao/sdk/v2/helper/shamir",
	// The WebAuthn library, which checks the owner's passkey signatures. Only
	// internal/passkey names it, and only these two of its packages.
	"github.com/go-webauthn/webauthn",
}

// exceptions lets specific directories import specific crypto packages.
var exceptions = map[string][]string{
	"internal/server": {"crypto/tls", "crypto/x509"},
	"internal/passkey": {
		"github.com/go-webauthn/webauthn/webauthn",
		"github.com/go-webauthn/webauthn/protocol",
		"github.com/go-webauthn/webauthn/protocol/webauthncose",
	},
}

const cryptoDir = "internal/crypto"

func isCrypto(path string) bool {
	for _, p := range cryptoPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func within(dir, root string) bool {
	return dir == root || strings.HasPrefix(dir, root+"/")
}

func allowed(dir, path string) bool {
	for root, paths := range exceptions {
		if !within(dir, root) {
			continue
		}
		for _, p := range paths {
			if p == path {
				return true
			}
		}
	}
	return false
}

// checkFile returns the problems in one file. rel is the slash-separated path
// relative to the repository root; src is the file content.
func checkFile(rel string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	dir := filepath.ToSlash(filepath.Dir(rel))
	isTest := strings.HasSuffix(rel, "_test.go")
	var out []string
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		pos := fset.Position(imp.Pos())
		if why, ok := bannedEverywhere[path]; ok {
			out = append(out, fmt.Sprintf("%s:%d: %s is banned: %s", rel, pos.Line, path, why))
			continue
		}
		if why, ok := bannedOutsideTests[path]; ok && !isTest {
			out = append(out, fmt.Sprintf("%s:%d: %s is banned outside tests: %s", rel, pos.Line, path, why))
			continue
		}
		if isCrypto(path) && !within(dir, cryptoDir) && !allowed(dir, path) {
			out = append(out, fmt.Sprintf("%s:%d: %s may only be imported by %s", rel, pos.Line, path, cryptoDir))
		}
	}
	return out, nil
}

func run(root string) ([]string, error) {
	var problems []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // root is a developer-supplied repository path
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata", "out", ".next":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // p comes from walking the repository
		if err != nil {
			return err
		}
		got, err := checkFile(filepath.ToSlash(rel), data)
		if err != nil {
			return err
		}
		problems = append(problems, got...)
		return nil
	})
	sort.Strings(problems)
	return problems, err
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	problems, err := run(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-crypto:", err)
		os.Exit(2)
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	if len(problems) > 0 {
		fmt.Fprintf(os.Stderr, "check-crypto: %d problem(s)\n", len(problems))
		os.Exit(1)
	}
	fmt.Println("check-crypto: ok")
}
