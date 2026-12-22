package crypto

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"time"
)

// Limits on a TLS certificate that [NewTLSCertificate] makes. They keep a
// certificate from being made that no client would, or should, accept.
const (
	// MaxCertificateNames is the most names (host names and addresses together)
	// one certificate may hold.
	MaxCertificateNames = 16
	// MaxCertificateValidity is the longest a certificate may be valid for.
	MaxCertificateValidity = 10 * 365 * 24 * time.Hour
)

// Errors for TLS certificates, written for the owner and holding none of the data.
var (
	// ErrBadCertificateOptions means the names or the lifetime asked for are
	// not usable. It is a mistake in the program or the settings that asked.
	ErrBadCertificateOptions = errors.New("the certificate could not be made: it needs between 1 and 16 names, each a host name or an address, and a lifetime longer than zero and no longer than ten years")
	// ErrBadCertificate means the certificate is not one q-coffer made for its
	// server: it is not readable, not self-signed with an ML-DSA-65 key, or it
	// was made for another key.
	ErrBadCertificate = errors.New("this is not a certificate that q-coffer made for this server's key, so it was not used")
	// ErrCertificateExpired means the certificate is not valid at the time asked.
	ErrCertificateExpired = errors.New("the server's certificate is not valid at this time: it has expired or is not yet valid")
)

// CertificateOptions says what a certificate made by [NewTLSCertificate] is for.
type CertificateOptions struct {
	// DNSNames and Addresses are the names a client will connect to. Together
	// there must be between 1 and [MaxCertificateNames].
	DNSNames  []string
	Addresses []netip.Addr
	// Now is the time the certificate starts to be valid, and ValidFor is how
	// long it stays so (longer than zero, at most [MaxCertificateValidity]).
	Now      time.Time
	ValidFor time.Duration
}

// NewTLSCertificate makes the certificate for the server's TLS listener: a
// single certificate signed by the key it holds, as q-coffer's own clients
// trust a server by its certificate, not by an authority. Its key is ML-DSA-65,
// so what proves the server is who it says is post-quantum too, not only the
// key exchange. The certificate is for a server (digital signature and server
// authentication) and cannot sign other certificates.
//
// key should be a key made for TLS and nothing else: the server's audit key and
// the owner's signing key must not be reused here. It returns the certificate in
// DER form, which is public; it holds no secret and may be kept anywhere.
//
// It refuses names that are not plain host names or addresses, and a lifetime
// that is zero or longer than [MaxCertificateValidity]
// ([ErrBadCertificateOptions]), and a key that was destroyed ([ErrNoKey]).
func NewTLSCertificate(key *SigningKey, opts CertificateOptions) ([]byte, error) {
	priv := key.loadKey()
	if priv == nil {
		return nil, ErrNoKey
	}
	n := len(opts.DNSNames) + len(opts.Addresses)
	if n < 1 || n > MaxCertificateNames || opts.ValidFor <= 0 || opts.ValidFor > MaxCertificateValidity || opts.Now.IsZero() {
		return nil, ErrBadCertificateOptions
	}
	for _, name := range opts.DNSNames {
		if !validDNSName(name) {
			return nil, ErrBadCertificateOptions
		}
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "q-coffer vault"},
		NotBefore:             opts.Now.UTC().Truncate(time.Second),
		NotAfter:              opts.Now.UTC().Truncate(time.Second).Add(opts.ValidFor),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              append([]string(nil), opts.DNSNames...),
	}
	for _, a := range opts.Addresses {
		if !a.IsValid() {
			return nil, ErrBadCertificateOptions
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, a.Unmap().AsSlice())
	}
	serial, err := certificateSerial()
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = serial
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		return nil, ErrBadCertificateOptions
	}
	return der, nil
}

// certificateSerial returns a random positive 127-bit serial number.
func certificateSerial() (*big.Int, error) {
	b, err := RandomBytes(16)
	if err != nil {
		return nil, err
	}
	b[0] &= 0x7f // positive
	b[0] |= 0x40 // never short, never zero
	return new(big.Int).SetBytes(b), nil
}

// validDNSName accepts a plain host name: letters, digits, hyphens and dots,
// at most 253 characters, in labels of 1 to 63 that do not start or end with a
// hyphen. No wildcards and no other characters.
func validDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labelLen := 0
	prev := byte('.')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if labelLen == 0 || prev == '-' {
				return false
			}
			labelLen = 0
		case c == '-':
			if labelLen == 0 {
				return false
			}
			labelLen++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			labelLen++
		default:
			return false
		}
		if labelLen > 63 {
			return false
		}
		prev = c
	}
	return labelLen > 0 && prev != '-'
}

// TLSCertificate checks a certificate made by [NewTLSCertificate] against the
// key it was made for, at the time now, and returns what a TLS server needs.
// It refuses (with [ErrBadCertificate]) anything that is not exactly what
// NewTLSCertificate makes: one certificate, self-signed, valid signature, an
// ML-DSA-65 key that is the one of key, usable for a server and for nothing
// else. It returns [ErrCertificateExpired] if it is not valid at now.
//
// The returned certificate signs through key, so after [SigningKey.Destroy] the
// server can no longer finish a handshake.
func TLSCertificate(key *SigningKey, der []byte, now time.Time) (tls.Certificate, error) {
	priv := key.loadKey()
	if priv == nil {
		return tls.Certificate{}, ErrNoKey
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, ErrBadCertificate
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(priv.PublicKey()) {
		return tls.Certificate{}, ErrBadCertificate
	}
	if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(leaf.UnhandledCriticalExtensions) != 0 {
		return tls.Certificate{}, ErrBadCertificate
	}
	// Self-signed: signed by its own key, and only that.
	if leaf.SignatureAlgorithm != x509.MLDSA65 ||
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return tls.Certificate{}, ErrBadCertificate
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return tls.Certificate{}, ErrCertificateExpired
	}
	return tls.Certificate{
		Certificate: [][]byte{append([]byte(nil), der...)},
		PrivateKey:  tlsSigner{key: key, pub: priv.PublicKey()},
		Leaf:        leaf,
	}, nil
}

// tlsSigner lets the TLS stack sign with a [SigningKey] without holding the key
// itself, so that destroying the key stops the signing.
type tlsSigner struct {
	key *SigningKey
	pub *mldsa.PublicKey
}

var _ crypto.Signer = tlsSigner{}

func (s tlsSigner) Public() crypto.PublicKey { return s.pub }

func (s tlsSigner) Sign(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	priv := s.key.loadKey()
	if priv == nil {
		return nil, ErrNoKey
	}
	return priv.Sign(r, message, opts)
}
