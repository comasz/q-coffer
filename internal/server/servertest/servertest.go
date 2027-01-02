// Package servertest has what the tests of the programs that talk to a vault need
// and must not build for themselves, because only this folder and the server's may
// name the TLS packages: a certificate made as the server makes its own, and a
// server, answering with whatever a test wants, that listens as the vault does (TLS
// 1.3 with the hybrid key exchange and nothing else). It is for tests only.
package servertest

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/server"
)

// Certificate makes a certificate for localhost, 127.0.0.1 and ::1 with a key of
// its own, the way the server makes its own, valid for an hour around now.
func Certificate(tb testing.TB) tls.Certificate {
	tb.Helper()
	key, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(key.Destroy)
	now := time.Now()
	der, err := crypto.NewTLSCertificate(key, crypto.CertificateOptions{
		DNSNames:  []string{"localhost"},
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		Now:       now.Add(-time.Minute),
		ValidFor:  time.Hour,
	})
	if err != nil {
		tb.Fatal(err)
	}
	cert, err := crypto.TLSCertificate(key, der, now)
	if err != nil {
		tb.Fatal(err)
	}
	return cert
}

// PEM is the certificate in the form the server writes to tls.crt and a client is
// given to trust it by.
func PEM(cert tls.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
}

// Fake is a server that answers with a handler of the test's own, over the
// connection the vault allows and no other.
type Fake struct {
	// URL is its address, https://127.0.0.1:PORT.
	URL string
	// CertPEM is its certificate, which a client trusts it by.
	CertPEM []byte
	srv     *httptest.Server
}

// Start starts a server with a certificate of its own and stops it when the test
// ends. The handler sees every request as the vault would, and is not behind any of
// the vault's own checks.
func Start(tb testing.TB, h http.Handler) *Fake {
	tb.Helper()
	return StartWith(tb, Certificate(tb), h)
}

// StartWith is Start with the certificate the server answers with.
func StartWith(tb testing.TB, cert tls.Certificate, h http.Handler) *Fake {
	tb.Helper()
	cfg, err := server.TLSConfig(cert)
	if err != nil {
		tb.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = cfg
	// A client that is refused, as many tests make one, is not news.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	tb.Cleanup(srv.Close)
	return &Fake{URL: srv.URL, CertPEM: PEM(cert), srv: srv}
}

// Close stops the server before the test ends, to see what a client does when it is
// gone.
func (f *Fake) Close() { f.srv.Close() }
