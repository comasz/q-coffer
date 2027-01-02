package servertest

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/server"
)

func TestTheFakeListensAsTheVaultDoesAndAClientTrustsItByItsCertificate(t *testing.T) {
	f := Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "test-answer")
	}))
	cfg, err := server.ClientTLSConfig(f.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	res, err := c.Get(f.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck // read only
	b, _ := io.ReadAll(res.Body)
	if string(b) != "test-answer" || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("%q over %+v", b, res.TLS)
	}
}

func TestTheFakeRefusesAClientThatCannotDoTheHybridExchange(t *testing.T) {
	f := Start(t, http.NotFoundHandler())
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(f.CertPEM) {
		t.Fatal("the certificate is not PEM")
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519},
	}}, Timeout: 10 * time.Second}
	if res, err := c.Get(f.URL); err == nil {
		_ = res.Body.Close()
		t.Fatal("a classical-only client was served")
	}
}

func TestTwoFakesHaveCertificatesOfTheirOwn(t *testing.T) {
	a, b := Start(t, http.NotFoundHandler()), Start(t, http.NotFoundHandler())
	if string(a.CertPEM) == string(b.CertPEM) {
		t.Fatal("two servers share a certificate")
	}
	// A client that trusts one does not trust the other.
	cfg, err := server.ClientTLSConfig(a.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	if res, err := c.Get(b.URL); err == nil {
		_ = res.Body.Close()
		t.Fatal("a certificate that is not the pinned one was accepted")
	}
}
