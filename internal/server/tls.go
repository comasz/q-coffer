package server

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

// ErrNoCertificate means the server was given no certificate, or one with no key.
var ErrNoCertificate = errors.New("the server has no certificate with a key to start with, so it did not start")

// TLSConfig returns the one TLS configuration the server listens with. It is the
// only place that decides what a connection may use, and it allows exactly one
// thing: TLS 1.3 with the X25519MLKEM768 hybrid key exchange (ML-KEM-768 and
// X25519 together). A client that cannot do that is refused when it connects,
// not served over something weaker: there is no classical-only key exchange, no
// older protocol version and no fallback to offer.
//
// Session tickets are off, so every connection makes its own key exchange and no
// ticket key has to be kept. The server asks clients for no certificate: they
// prove who they are in what they sign (see the signed requests), not in TLS. It
// speaks HTTP/1.1 only.
func TLSConfig(cert tls.Certificate) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, ErrNoCertificate
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		// The list is the whole of what may be agreed. An empty list would mean
		// the library's defaults, which include classical groups.
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		ClientAuth:             tls.NoClientCert,
		NextProtos:             []string{"http/1.1"},
	}, nil
}

// quantumSafe reports whether the connection behind a request was made with TLS
// 1.3 and the hybrid key exchange. The configuration already allows nothing
// else; this is the second lock, in case a listener was ever built without it.
func quantumSafe(r *http.Request) bool {
	return r.TLS != nil && r.TLS.HandshakeComplete &&
		r.TLS.Version == tls.VersionTLS13 && r.TLS.CurveID == tls.X25519MLKEM768
}

// loopbackAddr reports whether addr (host:port) names a loopback address.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
