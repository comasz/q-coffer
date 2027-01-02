package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/pairing"
	"github.com/comasz/q-coffer/internal/passkey"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// Options is what a [Server] is made from.
type Options struct {
	// Settings holds the listen address, the timeouts and the limits.
	Settings settings.Settings
	// Certificate is the certificate and key the server answers with. The names
	// in it (and only those) are the names a request may be addressed to.
	Certificate tls.Certificate
	// Store is the vault's database, which holds the keys that signed requests
	// are checked against and the nonces of the requests already accepted. Without
	// one every protected address answers 503.
	Store *store.Store
	// Log is the audit log. Everything the owner does that must leave a line (a
	// login, adding or removing a passkey) is written to it before it is done, and
	// is refused when the line cannot be written. Without one those addresses
	// answer 503.
	Log *audit.Log
	// Now is the server's clock, for the time of a signed request. Nil means
	// [time.Now]. Only tests set it.
	Now func() time.Time
	// Logger receives the server's own messages. They never hold a request, a
	// header or a name. Nil means they are dropped.
	Logger *slog.Logger
}

// Server is the HTTP API behind TLS 1.3 with hybrid post-quantum key exchange.
type Server struct {
	set    settings.Settings
	tlsCfg *tls.Config
	hosts  map[string]bool
	log    *slog.Logger
	mux    *http.ServeMux
	store  *store.Store
	now    func() time.Time

	// The owner's passkey login: the service that checks the browser's answers,
	// the ceremonies and sessions it keeps in memory, the audit log, the web
	// addresses the app may be opened at and the failed logins already written.
	pk         *passkey.Service
	ceremonies *passkey.Ceremonies
	sessions   *passkey.Sessions
	audit      *audit.Log
	origins    map[string]bool
	failures   *rateWindow

	// Agent pairing: the requests that wait for the owner, in memory, and the limits
	// on how fast the open addresses are used.
	pairings   *pairing.Book
	submitRate *rateWindow
	pollRate   *rateWindow
}

// New returns a server for the options, or says in plain language why it cannot
// be made: no certificate, or settings that do not hold together.
func New(o Options) (*Server, error) {
	if err := o.Settings.Validate(); err != nil {
		return nil, err
	}
	cfg, err := TLSConfig(o.Certificate)
	if err != nil {
		return nil, err
	}
	hosts := hostsOf(o.Certificate)
	if len(hosts) == 0 {
		return nil, ErrNoCertificate
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	pk, err := passkey.New(passkey.Config{
		RPID: o.Settings.Passkeys.RPID, RPName: o.Settings.Passkeys.RPName,
		Origins: o.Settings.Passkeys.Origins, Timeout: o.Settings.Passkeys.CeremonyTimeout.D(),
	})
	if err != nil {
		return nil, err
	}
	pks := o.Settings.Passkeys
	origins := map[string]bool{}
	for _, origin := range pks.Origins {
		origins[origin] = true
	}
	ps := o.Settings.Pairing
	book, err := pairing.New(ps.MaxPending, ps.Expiry.D(), o.Settings.Requests.MaxClockSkew.D(), ps.CodeDigits)
	if err != nil {
		return nil, err
	}
	s := &Server{
		set: o.Settings, tlsCfg: cfg, hosts: hosts, log: log, mux: http.NewServeMux(), store: o.Store, now: now,
		pk: pk, audit: o.Log, origins: origins,
		ceremonies: passkey.NewCeremonies(pks.MaxCeremonies, pks.CeremonyTimeout.D()),
		sessions:   passkey.NewSessions(pks.MaxSessions, pks.SessionLifetime.D(), pks.SessionIdleTimeout.D()),
		failures:   &rateWindow{max: pks.MaxFailedLogins, window: pks.FailedLoginWindow.D()},
		pairings:   book,
		submitRate: &rateWindow{max: ps.MaxNewRequests, window: ps.RateWindow.D()},
		pollRate:   &rateWindow{max: ps.MaxPolls, window: ps.RateWindow.D()},
	}
	s.routes()
	return s, nil
}

// hostsOf returns the names the certificate is for, in the form a Host header
// has them: host names in lower case and addresses in their short form.
func hostsOf(cert tls.Certificate) map[string]bool {
	out := map[string]bool{}
	if cert.Leaf == nil {
		return out
	}
	for _, n := range cert.Leaf.DNSNames {
		out[strings.ToLower(n)] = true
	}
	for _, ip := range cert.Leaf.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out[a.Unmap().String()] = true
		}
	}
	return out
}

// Handler returns the handler of the API, with every check around it: the
// connection must be the hybrid post-quantum one, the request must be for a name
// the certificate holds, a panic answers with a fixed message, the request is
// limited in size and every answer says it must not be stored.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			// What was being done is not logged: it may hold a header or a body.
			if recover() != nil {
				s.log.Error("a request ended in a failure inside the vault")
				writeError(w, http.StatusInternalServerError, msgInternalError)
			}
		}()
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if !quantumSafe(r) {
			writeError(w, http.StatusForbidden, msgNotQuantum)
			return
		}
		if !s.hosts[hostName(r.Host)] {
			writeError(w, http.StatusMisdirectedRequest, msgWrongHost)
			return
		}
		limit := int64(s.set.Limits.MaxRequestBytes)
		if r.ContentLength > limit {
			// No "Connection: close" here: the library then reads and drops a
			// small unread body (at most 256 KB) before it closes, so the client
			// that is still sending gets the answer instead of a reset, and it
			// closes the connection itself when the body is larger than that.
			writeError(w, http.StatusRequestEntityTooLarge, msgTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		s.mux.ServeHTTP(w, r)
	})
}

// hostName returns the host of a Host header without its port, in lower case,
// and an address in its short form.
func hostName(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(host)
}

// Listen opens the plain TCP socket the settings name. In personal mode only a
// loopback address is allowed, even if the settings were changed after they were
// checked. Nothing is read from the socket before [Server.Serve] puts TLS on it.
func (s *Server) Listen() (net.Listener, error) {
	addr := s.set.Server.Listen
	if s.set.Server.Mode == settings.ModePersonal && !loopbackAddr(addr) {
		return nil, errors.New("in personal mode the vault only listens on a loopback address such as 127.0.0.1")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("the vault could not listen on %s: %w", addr, err)
	}
	return ln, nil
}

// Serve answers requests on ln until ctx ends, and then stops: it lets the
// requests that are being answered finish for as long as the settings allow
// (server.shutdown_timeout) and closes what is left. It returns nil after an
// orderly stop. It puts TLS on ln itself and always with [TLSConfig], so a
// listener given to it never serves a connection without it.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: time.Duration(s.set.Server.HeaderTimeout),
		ReadTimeout:       time.Duration(s.set.Server.RequestTimeout),
		WriteTimeout:      time.Duration(s.set.Server.RequestTimeout),
		IdleTimeout:       time.Duration(s.set.Server.IdleTimeout),
		MaxHeaderBytes:    s.set.Server.MaxHeaderBytes,
		TLSConfig:         s.tlsCfg,
		// No HTTP/2: the API is plain request and answer.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// A failed handshake is the normal answer to a client that cannot do the
		// key exchange; it is not worth a line, and the library's line quotes
		// the address of the client.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	done := make(chan struct{})
	failed := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-failed:
			return
		}
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(s.set.Server.ShutdownTimeout))
		defer cancel()
		if srv.Shutdown(stop) != nil {
			_ = srv.Close()
		}
	}()
	err := srv.Serve(tls.NewListener(ln, s.tlsCfg))
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	// The listener failed by itself: free the goroutine above.
	close(failed)
	<-done
	_ = srv.Close()
	return fmt.Errorf("the vault stopped answering: %w", err)
}
