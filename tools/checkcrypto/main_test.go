package main

import (
	"strings"
	"testing"
)

func TestCheckFile(t *testing.T) {
	tests := []struct {
		name string
		path string
		src  string
		want string // substring of the single expected problem, "" for none
	}{
		{"crypto package may use crypto", "internal/crypto/seal.go", `package crypto; import _ "crypto/rand"`, ""},
		{"age allowed in crypto", "internal/crypto/seal.go", `package crypto; import _ "filippo.io/age"`, ""},
		{"vault may not use crypto/rand", "internal/vault/v.go", `package vault; import _ "crypto/rand"`, "may only be imported by internal/crypto"},
		{"vault may not use age", "internal/vault/v.go", `package vault; import _ "filippo.io/age"`, "may only be imported"},
		{"shamir allowed in crypto", "internal/crypto/shamir.go", `package crypto; import _ "github.com/openbao/openbao/sdk/v2/helper/shamir"`, ""},
		{"vault may not use shamir", "internal/vault/v.go", `package vault; import _ "github.com/openbao/openbao/sdk/v2/helper/shamir"`, "may only be imported by internal/crypto"},
		{"breakglass may not use shamir", "internal/breakglass/b.go", `package breakglass; import _ "github.com/openbao/openbao/sdk/v2/helper/shamir"`, "may only be imported by internal/crypto"},
		{"server may not use shamir", "internal/server/s.go", `package server; import _ "github.com/openbao/openbao/sdk/v2/helper/shamir"`, "may only be imported by internal/crypto"},
		{"passkey may use the webauthn package", "internal/passkey/p.go", `package passkey; import _ "github.com/go-webauthn/webauthn/webauthn"`, ""},
		{"passkey may use the protocol package", "internal/passkey/p.go", `package passkey; import _ "github.com/go-webauthn/webauthn/protocol"`, ""},
		{"passkey may use the COSE numbers", "internal/passkey/p.go", `package passkey; import _ "github.com/go-webauthn/webauthn/protocol/webauthncose"`, ""},
		{"passkey tests may use it too", "internal/passkey/p_test.go", `package passkey; import _ "github.com/go-webauthn/webauthn/protocol"`, ""},
		{"passkey may not use another package of it", "internal/passkey/p.go", `package passkey; import _ "github.com/go-webauthn/webauthn/metadata"`, "may only be imported by internal/crypto"},
		{"passkey may not use crypto/rand", "internal/passkey/p.go", `package passkey; import _ "crypto/rand"`, "may only be imported by internal/crypto"},
		{"server may not use webauthn", "internal/server/s.go", `package server; import _ "github.com/go-webauthn/webauthn/webauthn"`, "may only be imported by internal/crypto"},
		{"vault may not use webauthn", "internal/vault/v.go", `package vault; import _ "github.com/go-webauthn/webauthn/protocol"`, "may only be imported by internal/crypto"},
		{"x/crypto outside", "cmd/qcoffer/m.go", `package main; import _ "golang.org/x/crypto/chacha20poly1305"`, "may only be imported"},
		{"server may use tls", "internal/server/tls.go", `package server; import _ "crypto/tls"`, ""},
		{"server tests may use tls", "internal/server/tls_test.go", `package server; import _ "crypto/tls"`, ""},
		{"server may not use sha512", "internal/server/h.go", `package server; import _ "crypto/sha512"`, "may only be imported"},
		{"tls elsewhere refused", "internal/agent/a.go", `package agent; import _ "crypto/tls"`, "may only be imported"},
		{"rsa banned in crypto", "internal/crypto/r.go", `package crypto; import _ "crypto/rsa"`, "RSA"},
		{"sha1 banned in tests", "internal/crypto/r_test.go", `package crypto; import _ "crypto/sha1"`, "SHA-1"},
		{"md5 banned", "internal/store/s.go", `package store; import _ "crypto/md5"`, "MD5"},
		{"ecdsa banned", "internal/crypto/e.go", `package crypto; import _ "crypto/ecdsa"`, "ECDSA"},
		{"elliptic banned", "internal/crypto/e.go", `package crypto; import _ "crypto/elliptic"`, "elliptic"},
		{"math/rand banned in code", "internal/vault/v.go", `package vault; import _ "math/rand"`, "math/rand"},
		{"math/rand/v2 banned in code", "internal/vault/v.go", `package vault; import _ "math/rand/v2"`, "math/rand/v2"},
		{"math/rand fine in tests", "internal/vault/v_test.go", `package vault; import _ "math/rand"`, ""},
		{"plain imports fine", "internal/vault/v.go", `package vault; import _ "strings"`, ""},
		{"lookalike dir not exempt", "internal/cryptox/x.go", `package cryptox; import _ "crypto/rand"`, "may only be imported"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := checkFile(tc.path, []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected problems: %v", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("want one problem containing %q, got %v", tc.want, got)
			}
		})
	}
}

func TestRunOnRepository(t *testing.T) {
	problems, err := run("../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("repository violates the crypto policy: %v", problems)
	}
}
