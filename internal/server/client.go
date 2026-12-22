package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ErrBadServerCertificate means the text is not exactly one certificate.
var ErrBadServerCertificate = errors.New("this is not exactly one certificate in PEM form, so it cannot be trusted")

// ClientTLSConfig returns the TLS configuration for connecting to a q-coffer
// server whose certificate is certPEM (the tls.crt the server wrote). It trusts
// that certificate and nothing else, no authority and no system store, and it
// offers one key exchange, X25519MLKEM768, with TLS 1.3 as the only version. So
// a server that cannot do the hybrid key exchange is refused by the client, as a
// client that cannot is refused by the server.
//
// The caller sets ServerName (or the HTTP client does it from the address). Each
// call returns a configuration of its own.
func ClientTLSConfig(certPEM []byte) (*tls.Config, error) {
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, ErrBadServerCertificate
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrBadServerCertificate
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{
		RootCAs:          pool,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"http/1.1"},
	}, nil
}
