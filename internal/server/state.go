package server

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/settings"
)

// The files the server keeps in its data folder.
const (
	// SigningKeyFile holds the private key that signs the audit log.
	SigningKeyFile = "server-signing.key"
	// SigningPublicFile holds its public half as text, for the owner to keep
	// somewhere else and give to `qcoffer audit verify`.
	SigningPublicFile = "server-signing.pub"
	// TLSKeyFile holds the private key of the TLS certificate. It is not the
	// signing key: each key does one job.
	TLSKeyFile = "tls.key"
	// TLSCertFile holds the TLS certificate (public), in PEM form.
	TLSCertFile = "tls.crt"
)

// maxStateFile is the most bytes read from any of these files, so that a path
// that points at something huge cannot fill the memory.
const maxStateFile = 64 << 10

// State is what the server needs to run, read from or made in its data folder.
type State struct {
	// Certificate is the TLS certificate and the key that signs with it.
	Certificate tls.Certificate
	// Signing signs the audit log. Keep it until the server stops.
	Signing *crypto.SigningKey
	// TLSKey is the key behind Certificate. Keep it until the server stops.
	TLSKey *crypto.SigningKey
	// New is true when this call made the keys, which is the first start.
	New bool
}

// Close ends all use of the keys.
func (st *State) Close() {
	if st != nil {
		st.Signing.Destroy()
		st.TLSKey.Destroy()
	}
}

// LoadState reads the server's keys and certificate from dir, and makes any that
// are not there yet. The folder is made with mode 0700 and the files with mode
// 0600, each written whole or not at all; a folder or a file that other users
// can read is refused (a file is tightened) because they hold private keys.
//
// Nothing is ever replaced silently. A key file that is damaged, a certificate
// that is not for the key beside it, one that does not cover a name in the
// settings, or one that has expired is an error that says what to do, because
// replacing a key the owner has recorded would break everything that trusts it:
// the audit log is checked with the signing key, and agents trust the
// certificate. Only a missing certificate is made again, from the key that is
// there; a missing TLS key with a certificate left is an error.
func LoadState(dir string, set settings.Settings, now time.Time) (*State, error) {
	if err := privatefs.EnsureFolder(dir, "the server's keys"); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, TLSCertFile)
	pubPath := filepath.Join(dir, SigningPublicFile)
	// A key that has gone while the thing made for it is still here is lost, not
	// new: making another would break what trusts the old one. What was made for
	// a key is written after the key, so each pair is looked at in that order
	// backwards, the later file first: if it is there, the key was there before,
	// and a start that is racing this one cannot make the key seem to be missing.
	pubExists := fileExists(pubPath)
	if pubExists && !fileExists(filepath.Join(dir, SigningKeyFile)) {
		return nil, fmt.Errorf("the signing key %s is missing, but %s, its public half, is here; restore the key from a backup (the audit log can only be checked and continued with that key)", SigningKeyFile, SigningPublicFile)
	}
	certExists := fileExists(certPath)
	if certExists && !fileExists(filepath.Join(dir, TLSKeyFile)) {
		return nil, fmt.Errorf("the TLS key %s is missing, but the certificate %s is here; restore the key from a backup, or remove the certificate to make a new key and certificate (agents must be given the new certificate)", TLSKeyFile, TLSCertFile)
	}

	st := &State{}
	var err error
	if st.Signing, st.New, err = loadOrMakeKey(dir, SigningKeyFile); err != nil {
		return nil, err
	}
	fail := func(err error) (*State, error) { st.Close(); return nil, err }
	if err := keepPublicHalf(pubPath, st.Signing); err != nil {
		return fail(err)
	}
	var tlsNew bool
	if st.TLSKey, tlsNew, err = loadOrMakeKey(dir, TLSKeyFile); err != nil {
		return fail(err)
	}
	st.New = st.New || tlsNew

	der, err := readCertificate(certPath)
	if errors.Is(err, fs.ErrNotExist) {
		// Only the certificate is made again, from the key that is here: it is
		// public, and nothing is signed with it.
		if der, err = makeCertificate(st.TLSKey, set, now); err != nil {
			return fail(err)
		}
		if err = writeNew(certPath, pemOf(der), 0o644); err != nil { //nolint:gosec // a public certificate
			return fail(err)
		}
	} else if err != nil {
		return fail(err)
	}
	cert, err := crypto.TLSCertificate(st.TLSKey, der, now)
	if errors.Is(err, crypto.ErrCertificateExpired) {
		return fail(fmt.Errorf("the server's certificate (%s) has expired or is not valid yet; check the clock of this computer, or remove %s and %s to make a new certificate and key (agents must be given the new certificate)", certPath, TLSCertFile, TLSKeyFile))
	}
	if err != nil {
		return fail(fmt.Errorf("the certificate in %s is not one this server made for the key in %s; remove both to make new ones (agents must be given the new certificate)", certPath, TLSKeyFile))
	}
	if missing := missingNames(cert.Leaf.DNSNames, cert.Leaf.IPAddresses, set.Server.Names); len(missing) > 0 {
		return fail(fmt.Errorf("the server's certificate does not cover %s, which server.names lists; remove %s and %s to make a new certificate and key (agents must be given the new certificate)", strings.Join(missing, ", "), TLSCertFile, TLSKeyFile))
	}
	st.Certificate = cert
	return st, nil
}

// keepPublicHalf writes the public half of the signing key as text, for the owner
// to keep somewhere else. A file that is already there must say the same.
func keepPublicHalf(path string, key *crypto.SigningKey) error {
	want := key.VerifyingKey().String() + "\n"
	f, err := privatefs.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return writeNew(path, []byte(want), 0o644) //nolint:gosec // a public key
	}
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read only
	got, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil || string(got) != want {
		return fmt.Errorf("%s is not the public half of the key in %s; if it was changed, restore it, and if the key was changed, restore the key (nothing was overwritten)", path, SigningKeyFile)
	}
	return nil
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// makeCertificate makes the server's certificate for the names in the settings.
func makeCertificate(key *crypto.SigningKey, set settings.Settings, now time.Time) ([]byte, error) {
	opts := crypto.CertificateOptions{Now: now.Add(-time.Minute), ValidFor: set.Server.CertificateValidFor.D()}
	for _, n := range set.Server.Names {
		if a, err := netip.ParseAddr(n); err == nil {
			opts.Addresses = append(opts.Addresses, a)
		} else {
			opts.DNSNames = append(opts.DNSNames, n)
		}
	}
	return crypto.NewTLSCertificate(key, opts)
}

// missingNames returns the names from want that the certificate does not hold.
func missingNames(dns []string, ips []net.IP, want []string) []string {
	have := map[string]bool{}
	for _, n := range dns {
		have[strings.ToLower(n)] = true
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			have[a.Unmap().String()] = true
		}
	}
	var out []string
	for _, n := range want {
		key := strings.ToLower(n)
		if a, err := netip.ParseAddr(n); err == nil {
			key = a.Unmap().String()
		}
		if !have[key] && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// loadOrMakeKey reads the signing key in dir/name, or makes it and writes it.
func loadOrMakeKey(dir, name string) (key *crypto.SigningKey, made bool, err error) {
	path := filepath.Join(dir, name)
	data, err := privatefs.ReadFile(path, crypto.SigningKeySize, crypto.SigningKeySize)
	if err == nil {
		defer clear(data)
		key, err = crypto.ParseSigningKey(data)
		if err != nil {
			return nil, false, fmt.Errorf("the key in %s is damaged, so the server did not start; restore the file from a backup (it is never replaced on its own, because what is signed or trusted with it would stop working)", path)
		}
		return key, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if key, err = crypto.NewSigningKey(); err != nil {
		return nil, false, err
	}
	raw, err := key.Export()
	if err != nil {
		return nil, false, err
	}
	defer clear(raw)
	if err := writeNew(path, raw, 0o600); err != nil {
		key.Destroy()
		return nil, false, err
	}
	return key, true, nil
}

// readCertificate reads and decodes the certificate file.
func readCertificate(path string) ([]byte, error) {
	f, err := privatefs.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read only
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil || len(b) > maxStateFile {
		return nil, fmt.Errorf("%s could not be read, or is too large to be a certificate", path)
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || len(block.Headers) != 0 {
		return nil, fmt.Errorf("%s does not hold exactly one certificate; remove it to make a new one", path)
	}
	return block.Bytes, nil
}

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// files are the system calls the server's files are written with. A variable
// only so that a test can make them fail; the zero value is the real thing.
var files privatefs.Ops

// writeNew writes data to a new file with the given mode, whole or not at all,
// and never over a file that is already there (see [privatefs.Ops.WriteNew]).
func writeNew(path string, data []byte, mode os.FileMode) error {
	err := files.WriteNew(path, data, mode)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s appeared while the server was starting; start it again", path)
	}
	return err
}
