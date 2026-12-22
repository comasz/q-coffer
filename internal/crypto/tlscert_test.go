package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var certNow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func certOpts() CertificateOptions {
	return CertificateOptions{
		DNSNames:  []string{"localhost", "vault.example.com"},
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		Now:       certNow,
		ValidFor:  90 * 24 * time.Hour,
	}
}

func newTLSTestKey(tb testing.TB) *SigningKey {
	tb.Helper()
	k, err := NewSigningKey()
	if err != nil {
		tb.Fatalf("NewSigningKey: %v", err)
	}
	return k
}

func newTestCertificate(tb testing.TB, key *SigningKey) []byte {
	tb.Helper()
	der, err := NewTLSCertificate(key, certOpts())
	if err != nil {
		tb.Fatalf("NewTLSCertificate: %v", err)
	}
	return der
}

func TestCertificateIsAServerCertificateWithAnMLDSA65Key(t *testing.T) {
	key := newTLSTestKey(t)
	der := newTestCertificate(t, key)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		t.Fatalf("the key of the certificate is %T, want an ML-DSA-65 key", leaf.PublicKey)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("signature algorithm %v, want ML-DSA-65", leaf.SignatureAlgorithm)
	}
	if leaf.IsCA {
		t.Fatal("the server's certificate must not be able to sign certificates")
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("usage is %v %v, want a signature for a server and nothing else", leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if got := strings.Join(leaf.DNSNames, ","); got != "localhost,vault.example.com" {
		t.Fatalf("DNS names %q", got)
	}
	if len(leaf.IPAddresses) != 2 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) || !leaf.IPAddresses[1].Equal(net.ParseIP("::1")) {
		t.Fatalf("addresses %v", leaf.IPAddresses)
	}
	if !leaf.NotBefore.Equal(certNow) || !leaf.NotAfter.Equal(certNow.Add(90*24*time.Hour)) {
		t.Fatalf("valid from %v to %v", leaf.NotBefore, leaf.NotAfter)
	}
	if leaf.SerialNumber.Sign() <= 0 {
		t.Fatal("the serial number must be positive")
	}
	if strings.Contains(leaf.Subject.String(), "@") {
		t.Fatal("the subject must not hold personal data")
	}
}

func TestEachCertificateHasItsOwnSerial(t *testing.T) {
	key := newTLSTestKey(t)
	a, _ := x509.ParseCertificate(newTestCertificate(t, key))
	b, _ := x509.ParseCertificate(newTestCertificate(t, key))
	if a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Fatal("two certificates have the same serial number")
	}
}

func TestCertificateOptionsAreChecked(t *testing.T) {
	key := newTLSTestKey(t)
	long := strings.Repeat("a", 64)
	tooMany := certOpts()
	tooMany.DNSNames = nil
	tooMany.Addresses = nil
	for i := range MaxCertificateNames + 1 {
		tooMany.DNSNames = append(tooMany.DNSNames, "h"+string(rune('a'+i))+".example.com")
	}
	cases := map[string]func(*CertificateOptions){
		"no names":            func(o *CertificateOptions) { o.DNSNames, o.Addresses = nil, nil },
		"too many names":      func(o *CertificateOptions) { *o = tooMany },
		"empty name":          func(o *CertificateOptions) { o.DNSNames = []string{""} },
		"wildcard":            func(o *CertificateOptions) { o.DNSNames = []string{"*.example.com"} },
		"leading dot":         func(o *CertificateOptions) { o.DNSNames = []string{".example.com"} },
		"double dot":          func(o *CertificateOptions) { o.DNSNames = []string{"a..example.com"} },
		"leading hyphen":      func(o *CertificateOptions) { o.DNSNames = []string{"-a.example.com"} },
		"trailing hyphen":     func(o *CertificateOptions) { o.DNSNames = []string{"a-.example.com"} },
		"trailing dot":        func(o *CertificateOptions) { o.DNSNames = []string{"example.com."} },
		"space":               func(o *CertificateOptions) { o.DNSNames = []string{"a b.example.com"} },
		"underscore":          func(o *CertificateOptions) { o.DNSNames = []string{"a_b.example.com"} },
		"slash":               func(o *CertificateOptions) { o.DNSNames = []string{"example.com/x"} },
		"non ASCII":           func(o *CertificateOptions) { o.DNSNames = []string{"é.example.com"} },
		"long label":          func(o *CertificateOptions) { o.DNSNames = []string{long + ".example.com"} },
		"long name":           func(o *CertificateOptions) { o.DNSNames = []string{strings.Repeat("a.", 130) + "com"} },
		"invalid address":     func(o *CertificateOptions) { o.Addresses = []netip.Addr{{}} },
		"zero lifetime":       func(o *CertificateOptions) { o.ValidFor = 0 },
		"negative lifetime":   func(o *CertificateOptions) { o.ValidFor = -time.Hour },
		"too long a lifetime": func(o *CertificateOptions) { o.ValidFor = MaxCertificateValidity + time.Second },
		"no start time":       func(o *CertificateOptions) { o.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := certOpts()
			mutate(&o)
			der, err := NewTLSCertificate(key, o)
			if !errors.Is(err, ErrBadCertificateOptions) || der != nil {
				t.Fatalf("got %v, %d bytes; want ErrBadCertificateOptions and nothing", err, len(der))
			}
		})
	}
	t.Run("longest accepted", func(t *testing.T) {
		o := certOpts()
		o.ValidFor = MaxCertificateValidity
		o.DNSNames = []string{strings.Repeat("a", 63) + ".example.com", "xn--bcher-kva.example.com", "A-1.Example.COM"}
		if _, err := NewTLSCertificate(key, o); err != nil {
			t.Fatalf("%v", err)
		}
	})
	t.Run("an address alone is enough, and an IPv4-in-IPv6 one is written as IPv4", func(t *testing.T) {
		o := CertificateOptions{Addresses: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.7")}, Now: certNow, ValidFor: time.Hour}
		der, err := NewTLSCertificate(key, o)
		if err != nil {
			t.Fatalf("%v", err)
		}
		leaf, _ := x509.ParseCertificate(der)
		if len(leaf.IPAddresses) != 1 || len(leaf.IPAddresses[0].To4()) != 4 || !leaf.IPAddresses[0].Equal(net.ParseIP("192.0.2.7")) {
			t.Fatalf("addresses %v", leaf.IPAddresses)
		}
	})
}

func TestNoCertificateWithoutAKey(t *testing.T) {
	if _, err := NewTLSCertificate(nil, certOpts()); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil key: %v", err)
	}
	key := newTLSTestKey(t)
	der := newTestCertificate(t, key)
	key.Destroy()
	if _, err := NewTLSCertificate(key, certOpts()); !errors.Is(err, ErrNoKey) {
		t.Fatalf("destroyed key: %v", err)
	}
	if _, err := TLSCertificate(key, der, certNow); !errors.Is(err, ErrNoKey) {
		t.Fatalf("destroyed key, check: %v", err)
	}
	if _, err := TLSCertificate(nil, der, certNow); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil key, check: %v", err)
	}
}

func TestCertificateChecksAgainstItsKeyAndTime(t *testing.T) {
	key := newTLSTestKey(t)
	der := newTestCertificate(t, key)
	if _, err := TLSCertificate(key, der, certNow.Add(time.Hour)); err != nil {
		t.Fatalf("a good certificate was refused: %v", err)
	}
	valid := 90 * 24 * time.Hour
	times := map[string]time.Time{
		"before":     certNow.Add(-time.Second),
		"after":      certNow.Add(valid + time.Second),
		"long after": certNow.Add(10 * valid),
	}
	for name, at := range times {
		if _, err := TLSCertificate(key, der, at); !errors.Is(err, ErrCertificateExpired) {
			t.Errorf("%s: got %v, want ErrCertificateExpired", name, err)
		}
	}
	for name, at := range map[string]time.Time{"first second": certNow, "last second": certNow.Add(valid)} {
		if _, err := TLSCertificate(key, der, at); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := TLSCertificate(newTLSTestKey(t), der, certNow); !errors.Is(err, ErrBadCertificate) {
		t.Fatalf("another key: got %v, want ErrBadCertificate", err)
	}
}

func TestCertificateThatIsNotWhatWeMakeIsRefused(t *testing.T) {
	key := newTLSTestKey(t)
	other := newTLSTestKey(t)
	base := func() *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          certSerialForTest(t),
			Subject:               pkix.Name{CommonName: "q-coffer vault"},
			NotBefore:             certNow,
			NotAfter:              certNow.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{"localhost"},
		}
	}
	// A parent that signs for the key: the same key, another signer.
	otherParent := base()
	cases := map[string]func() []byte{
		"signed by another key": func() []byte {
			der, err := x509.CreateCertificate(rand.Reader, base(), otherParent, key.loadKey().PublicKey(), other.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"a certificate authority": func() []byte {
			c := base()
			c.IsCA = true
			c.KeyUsage |= x509.KeyUsageCertSign
			der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"marked as an authority but only for signatures": func() []byte {
			c := base()
			c.IsCA = true
			der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"also for signing certificates": func() []byte {
			c := base()
			c.KeyUsage |= x509.KeyUsageCertSign
			der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"also for clients": func() []byte {
			c := base()
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
			der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"for no use": func() []byte {
			c := base()
			c.ExtKeyUsage = nil
			der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
			if err != nil {
				t.Fatal(err)
			}
			return der
		},
		"empty":   func() []byte { return nil },
		"garbage": func() []byte { return []byte("test-value-not-a-certificate") },
		"two certificates": func() []byte {
			d := newTestCertificate(t, key)
			return append(append([]byte(nil), d...), d...)
		},
		"with bytes added": func() []byte { return append(newTestCertificate(t, key), 0) },
		"cut short": func() []byte {
			d := newTestCertificate(t, key)
			return d[:len(d)-1]
		},
	}
	for name, make := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := TLSCertificate(key, make(), certNow); !errors.Is(err, ErrBadCertificate) {
				t.Fatalf("got %v, want ErrBadCertificate", err)
			}
		})
	}
	// Control: the same template, made the way the package makes it, passes, so
	// the cases above fail for their own reason.
	c := base()
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.loadKey().PublicKey(), key.loadKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TLSCertificate(key, der, certNow); err != nil {
		t.Fatalf("control was refused: %v", err)
	}
}

func certSerialForTest(tb testing.TB) *big.Int {
	tb.Helper()
	s, err := certificateSerial()
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// A changed byte anywhere in the certificate must be refused: in the part that
// is signed because the signature no longer fits, and in the signature itself
// because it no longer verifies.
func TestEveryChangedByteOfACertificateIsRefused(t *testing.T) {
	key := newTLSTestKey(t)
	der := newTestCertificate(t, key)
	for i := range der {
		bad := append([]byte(nil), der...)
		bad[i] ^= 0x01
		if _, err := TLSCertificate(key, bad, certNow); err == nil {
			t.Fatalf("a certificate with byte %d of %d changed was accepted", i, len(der))
		}
	}
}

func TestAClientThatTrustsTheCertificateCanConnect(t *testing.T) {
	key := newTLSTestKey(t)
	der := newTestCertificate(t, key)
	cert, err := TLSCertificate(key, der, certNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "vault.example.com", "127.0.0.1", "::1"} {
		// The test clock is in the future of the certificate's start, so the
		// client is given the certificate's own time through the leaf's period.
		if cErr, sErr := handshakeAt(t, cert, name, certNow.Add(time.Hour)); cErr != nil || sErr != nil {
			t.Errorf("%s: client %v, server %v", name, cErr, sErr)
		}
	}
	for _, name := range []string{"other.example.com", "192.0.2.1"} {
		if cErr, _ := handshakeAt(t, cert, name, certNow.Add(time.Hour)); cErr == nil {
			t.Errorf("%s: the client accepted a name that is not in the certificate", name)
		}
	}
	if cErr, _ := handshakeAt(t, cert, "localhost", certNow.Add(100*24*time.Hour)); cErr == nil {
		t.Error("the client accepted an expired certificate")
	}
}

// handshakeAt runs a TLS 1.3 handshake in memory between a server using cert
// and a client that trusts only the certificate in pool, expects the server
// name, and has its clock set to at.
func handshakeAt(t *testing.T, cert tls.Certificate, name string, at time.Time) (clientErr, serverErr error) {
	t.Helper()
	return handshakeTrusting(t, cert, cert.Leaf, name, at)
}

func handshakeTrusting(t *testing.T, cert tls.Certificate, trust *x509.Certificate, name string, at time.Time) (clientErr, serverErr error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(trust)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan error, 1)
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = sc.Close() }()
		_ = sc.SetDeadline(time.Now().Add(10 * time.Second))
		done <- tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}).Handshake()
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(cc, &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS13, Time: func() time.Time { return at }})
	clientErr = c.Handshake()
	_ = cc.Close()
	return clientErr, <-done
}

func TestAClientThatDoesNotTrustTheCertificateRefusesIt(t *testing.T) {
	key := newTLSTestKey(t)
	cert, err := TLSCertificate(key, newTestCertificate(t, key), certNow)
	if err != nil {
		t.Fatal(err)
	}
	strangerKey := newTLSTestKey(t)
	strangerDER := newTestCertificate(t, strangerKey)
	stranger, _ := x509.ParseCertificate(strangerDER)
	cErr, _ := handshakeTrusting(t, cert, stranger, "localhost", certNow.Add(time.Minute))
	if cErr == nil {
		t.Fatal("a client that trusts another certificate accepted this one")
	}
}

func TestDestroyingTheKeyStopsTheHandshake(t *testing.T) {
	key := newTLSTestKey(t)
	cert, err := TLSCertificate(key, newTestCertificate(t, key), certNow)
	if err != nil {
		t.Fatal(err)
	}
	if cErr, sErr := handshakeAt(t, cert, "localhost", certNow.Add(time.Minute)); cErr != nil || sErr != nil {
		t.Fatalf("before: %v %v", cErr, sErr)
	}
	key.Destroy()
	if cErr, sErr := handshakeAt(t, cert, "localhost", certNow.Add(time.Minute)); cErr == nil && sErr == nil {
		t.Fatal("a handshake finished with a destroyed key")
	}
}

func TestTheTLSKeyIsNotLeftInTheCertificateValue(t *testing.T) {
	key := newTLSTestKey(t)
	cert, err := TLSCertificate(key, newTestCertificate(t, key), certNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cert.PrivateKey.(*mldsa.PrivateKey); ok {
		t.Fatal("the certificate holds the library's private key, which Destroy cannot stop")
	}
	// The signer must not turn into text either.
	if s := strings.ToLower(fmt.Sprint(cert.PrivateKey)); strings.Contains(s, "seed") {
		t.Fatalf("the signer prints as %q", s)
	}
}

// FuzzTLSCertificate feeds any bytes as a stored certificate. Whatever they
// are: no panic; a refusal is one of the package's own errors, and a certificate
// that is accepted is exactly the bytes given, made for the key, for a server
// only, and checks again.
func FuzzTLSCertificate(f *testing.F) {
	key := newTLSTestKey(f)
	good := newTestCertificate(f, key)
	other := newTestCertificate(f, newTLSTestKey(f))
	for _, seed := range [][]byte{
		good, other, good[:len(good)-1], append(append([]byte(nil), good...), 0), append(append([]byte(nil), good...), good...),
		flipBit(good, 4, 0), flipBit(good, len(good)-1, 0), flipBit(good, len(good)/2, 3), nil, {}, {0x30, 0x00}, {0x30, 0x82, 0xff, 0xff},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cert, err := TLSCertificate(key, data, certNow.Add(time.Hour))
		if err != nil {
			if !errors.Is(err, ErrBadCertificate) && !errors.Is(err, ErrCertificateExpired) {
				t.Fatalf("error is not one of the package's own: %v", err)
			}
			if len(cert.Certificate) != 0 || cert.PrivateKey != nil {
				t.Fatal("a refused certificate must be empty")
			}
			return
		}
		if len(cert.Certificate) != 1 || !bytes.Equal(cert.Certificate[0], data) {
			t.Fatal("what was accepted is not what was given")
		}
		pub, ok := cert.Leaf.PublicKey.(*mldsa.PublicKey)
		if !ok || cert.Leaf.IsCA || len(cert.Leaf.ExtKeyUsage) != 1 || cert.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
			!pub.Equal(key.loadKey().PublicKey()) {
			t.Fatal("accepted a certificate that is not a server certificate for the key")
		}
		if _, err := TLSCertificate(key, data, certNow.Add(time.Hour)); err != nil {
			t.Fatalf("an accepted certificate does not check again: %v", err)
		}
	})
}
