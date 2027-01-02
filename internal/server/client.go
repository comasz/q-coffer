package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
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

// ExplainConnectionError says in fixed words why a call to a vault did not get an
// answer, for a client that shows it to a person (or to a program that reads what
// the person would read). It never repeats the text of err. Most of what a failed
// handshake says is taken from what the other side sent: the names in the
// certificate it showed, for one, and a server that means harm can put any words
// there. Only what this computer itself knows, such as that a connection was
// refused, is said, and only in the operating system's own words.
func ExplainConnectionError(err error) string {
	var verify *tls.CertificateVerificationError
	var alert tls.AlertError
	var header tls.RecordHeaderError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var op *net.OpError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &verify), errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid):
		return "the certificate the vault showed is not the one this agent was given to trust, so nothing was sent to it"
	case errors.As(err, &header):
		return "whatever answered does not speak TLS, so nothing was sent to it"
	case errors.As(err, &alert), strings.Contains(err.Error(), "tls:"):
		return "the vault did not complete a TLS 1.3 connection with the X25519MLKEM768 key exchange, which is the only one this agent uses"
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "the vault did not answer in time"
	case errors.As(err, &op) && op.Op == "dial" && op.Err != nil:
		var errno syscall.Errno
		if errors.As(op.Err, &errno) {
			return "the vault could not be reached: " + errno.Error()
		}
		return "the vault could not be reached"
	}
	return "the connection to the vault failed"
}

// isTimeout reports whether err is a network timeout.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// SignHTTPRequest signs req with key, the signing key of the entry keyID in the
// vault's list of keys, and sets [AuthHeader] on it. body is the body to send
// (nil for none): it is what is signed and it is set as the body of req, so the
// two cannot differ. The method, the host (the Host the request will be sent
// with, in lower case, port included) and the target come from req, which must be one the vault answers: an
// absolute URL with a host and a path. now is the time written into the
// signature; the vault refuses it if its own clock is more than
// requests.max_clock_skew away.
//
// A fresh random nonce is made for each call, so the same request signed twice
// is two requests, and sending one of them twice is refused by the vault. It
// sets only the header and the body: the caller makes the TLS connection, with
// [ClientTLSConfig].
func SignHTTPRequest(req *http.Request, body []byte, keyID store.ID, key *crypto.SigningKey, now time.Time) error {
	nonce, err := crypto.NewRequestNonce()
	if err != nil {
		return err
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	rec := crypto.RequestRecord{
		Signer: keyID, Time: now.Unix(), Nonce: nonce,
		Method: method, Host: strings.ToLower(host), Target: req.URL.RequestURI(), Body: body,
	}
	sig, err := crypto.SignRequest(key, rec)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		req.Body, req.GetBody, req.ContentLength = http.NoBody, nil, 0
	} else {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		req.ContentLength = int64(len(body))
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set(AuthHeader, formatAuth(authFields{key: keyID, time: rec.Time, nonce: nonce, signature: sig}))
	return nil
}
