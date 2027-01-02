// Package settings holds every timeout, expiry, limit and default, with documented values.
package settings

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// Server modes. Personal mode listens on the loopback interface only.
const (
	ModePersonal = "personal"
	ModeServer   = "server"
)

// maxRecipientsPerFile is the most recipients one encrypted file can be sealed
// for. It is a fact about the file format (the same number is in internal/crypto,
// which refuses larger limits), not a setting.
const maxRecipientsPerFile = 1024

// The bounds of the import limits: a file of at least 1 KiB and at most 64 MiB,
// and at most 4096 secrets (the lowest is 1, which the greater-than-zero check
// already gives).
const (
	minImportBytes   = 1 << 10
	maxImportBytes   = 64 << 20
	maxImportSecrets = 4096
)

// Duration is a time.Duration written in a settings file as a string such as "8h" or "10m".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("%q is not a duration such as \"10m\" or \"8h\"", string(b))
	}
	*d = Duration(v)
	return nil
}

// Settings is the full set of tunable values.
type Settings struct {
	Server     Server     `toml:"server"`
	Grants     Grants     `toml:"grants"`
	Pairing    Pairing    `toml:"pairing"`
	Agent      Agent      `toml:"agent"`
	Requests   Requests   `toml:"requests"`
	Limits     Limits     `toml:"limits"`
	Store      Store      `toml:"store"`
	Audit      Audit      `toml:"audit"`
	Passkeys   Passkeys   `toml:"passkeys"`
	Recovery   Recovery   `toml:"recovery"`
	Keys       Keys       `toml:"keys"`
	BreakGlass BreakGlass `toml:"break_glass"`
	Hints      []Hint     `toml:"format_hints"`
}

// Server controls where the vault listens.
type Server struct {
	// Mode is "personal" (loopback only) or "server" (the owner turned on server mode).
	Mode string `toml:"mode"`
	// Listen is the host:port the vault listens on.
	Listen string `toml:"listen"`
	// Names are the host names and addresses the server's certificate is made
	// for, and so the only ones it answers to. One to sixteen of them, each a
	// plain host name or an address. Changing them after the certificate was
	// made needs a new certificate.
	Names []string `toml:"names"`
	// HeaderTimeout is how long a client has to send the start of a request,
	// and RequestTimeout how long it has to send the whole of it and to take
	// the answer. IdleTimeout is how long a connection that is waiting for its
	// next request is kept. A slow or silent client cannot hold a connection
	// open longer than these.
	HeaderTimeout  Duration `toml:"header_timeout"`
	RequestTimeout Duration `toml:"request_timeout"`
	IdleTimeout    Duration `toml:"idle_timeout"`
	// MaxHeaderBytes is the most the server reads for the headers of one
	// request, from 1024 to 1048576. The library adds 4096 for the request line.
	MaxHeaderBytes int `toml:"max_header_bytes"`
	// ShutdownTimeout is how long a stopping server waits for requests that are
	// being answered before it closes their connections.
	ShutdownTimeout Duration `toml:"shutdown_timeout"`
	// CertificateValidFor is how long the certificate the server makes for
	// itself is valid, at most ten years.
	CertificateValidFor Duration `toml:"certificate_valid_for"`
}

// Grants controls the default and the longest lifetime of an agent grant.
type Grants struct {
	DefaultExpiry Duration `toml:"default_expiry"`
	// MaxExpiry is the longest grant the app offers. Zero is not allowed here;
	// "no expiry" is a per-grant choice the owner makes with a warning.
	MaxExpiry Duration `toml:"max_expiry"`
	// MaxHosts and MaxCommands are the most hosts, and the most programs, one
	// grant may name. They are between 1 and 64, the most the signed grant
	// format can hold.
	MaxHosts    int `toml:"max_hosts"`
	MaxCommands int `toml:"max_commands"`
}

// maxGrantList is the most hosts, or commands, a signed grant can hold. It is a
// fact about the format (the same number is crypto.MaxGrantList, which this
// package must not import), not a setting.
const maxGrantList = 64

// maxCertificateValidity is the longest the server's own certificate may be
// valid for. It is the same number as crypto.MaxCertificateValidity, which this
// package must not import; a test in internal/server keeps the two together.
const maxCertificateValidity = 10 * 365 * 24 * time.Hour

// maxServerNames is the most names the server's certificate can hold; the same
// number as crypto.MaxCertificateNames, which this package must not import (a
// test in internal/server keeps the two together).
const maxServerNames = 16

// maxAuditPage is the most audit entries one page of the log may hold, which
// keeps the memory of a check bounded whatever the file says.
const maxAuditPage = 100000

// maxPendingLimit is the most pairing requests the vault may be set to wait for
// at once. The owner reads every one of them, so a long list helps nobody.
const maxPendingLimit = 64

// Pairing controls agent pairing requests.
type Pairing struct {
	Expiry     Duration `toml:"expiry"`
	CodeDigits int      `toml:"code_digits"`
	// MaxPending is the most pairing requests the vault keeps at one time, from 1
	// to 64, counting the ones that wait for an answer and the ones somebody is
	// answering; an answered request takes no place. When that many are kept it
	// refuses new ones rather than forget one, so that somebody who sends a request
	// can never push out the request the owner is about to approve.
	MaxPending int `toml:"max_pending"`
	// RateWindow is the length of the window in which the two limits below are
	// counted, from 1 second to 1 hour.
	RateWindow Duration `toml:"rate_window"`
	// MaxNewRequests is the most pairing requests the vault takes in one RateWindow,
	// from 1 to 1000, counted before anything in them is checked. The address that
	// takes them needs no signature (the agent has no key the vault knows yet), and
	// checking a request costs a signature, so the limit is what stops one caller
	// from making the vault do that without end. Past it the vault answers "try
	// again later" and checks nothing.
	MaxNewRequests int `toml:"max_new_requests"`
	// MaxPolls is the most times in one RateWindow that agents may ask how their
	// request stands, from 1 to 100000, counted the same way and apart from
	// MaxNewRequests, so that asking cannot keep a new request out.
	MaxPolls int `toml:"max_polls"`
}

// The bounds of the pairing rate limits.
const (
	minPairingRateWindow = time.Second
	maxPairingRateWindow = time.Hour
	maxNewRequestsLimit  = 1000
	maxPollsLimit        = 100_000
)

// Requests controls signed request checks.
type Requests struct {
	// MaxClockSkew is how far a request timestamp may differ from the server clock.
	MaxClockSkew Duration `toml:"max_clock_skew"`
	// NonceTTL is how long a used nonce is remembered. It must outlast MaxClockSkew.
	NonceTTL Duration `toml:"nonce_ttl"`
	// MaxNonces is the most nonces the vault keeps at once, from 100 to
	// 10000000. When that many are still needed it refuses new signed requests
	// rather than forget one, because a forgotten nonce lets its request be
	// accepted again.
	MaxNonces int `toml:"max_nonces"`
}

// The bounds of requests.max_nonces: enough that one busy agent cannot fill the
// list in a few minutes, and few enough that the list stays small in the file.
const (
	minNonces = 100
	maxNonces = 10_000_000
)

// Limits bounds sizes of what the vault accepts. MaxSecretBytes and
// MaxMetadataBytes are the largest secret and the largest name, note and
// settings blob before encryption. MaxRecipients is the most recipients one
// item is sealed for (owner, recovery and agents), at most 1024.
// MaxImportBytes is the largest file "qcoffer import" reads, between 1 KiB and
// 64 MiB, and MaxImportSecrets the most secrets one import may add, between 1 and
// 4096: an import is read whole and kept or refused whole, so both are bounded.
type Limits struct {
	MaxSecretBytes   int `toml:"max_secret_bytes"`
	MaxMetadataBytes int `toml:"max_metadata_bytes"`
	MaxRequestBytes  int `toml:"max_request_bytes"`
	MaxRecipients    int `toml:"max_recipients"`
	MaxImportBytes   int `toml:"max_import_bytes"`
	MaxImportSecrets int `toml:"max_import_secrets"`
}

// Store controls how the vault database is opened.
type Store struct {
	// BusyTimeout is how long a database call waits for a lock held by another
	// connection before it gives up with a "database is busy" error.
	BusyTimeout Duration `toml:"busy_timeout"`
}

// Audit controls how the audit log is read.
type Audit struct {
	// PageSize is how many entries of the audit log are read and checked at a
	// time when the whole log is verified, so that a long log is never held in
	// memory at once. It changes nothing about what is checked.
	PageSize int `toml:"page_size"`
}

// Passkeys controls how the owner logs in with a passkey, and how long a login
// lasts. A passkey is made for one web address (the relying party), and the
// browser will not offer it to any other, which is what makes it hard to phish:
// so the address the owner opens the app at has to be named here.
type Passkeys struct {
	// RPID is the host name passkeys are made for, in lower case: a plain host
	// name and never an address, because browsers do not make passkeys for
	// those. "localhost" for personal mode. The address the owner opens the app
	// at must be this name or a name below it. Changing it later makes the
	// passkeys that were registered unusable.
	RPID string `toml:"rp_id"`
	// RPName is the name the passkey is shown with, 1 to 64 characters.
	RPName string `toml:"rp_name"`
	// Origins are the web addresses the app is opened at, such as
	// "https://localhost:8443": the scheme is https, then the host (rp_id or a
	// name below it) and the port if it is not 443, and nothing after it. A passkey
	// answer that comes from any other address is refused. One to eight.
	Origins []string `toml:"origins"`
	// CeremonyTimeout is how long the owner has to answer the browser's prompt
	// to add a passkey or to log in, 30 seconds to 30 minutes.
	CeremonyTimeout Duration `toml:"ceremony_timeout"`
	// MaxCeremonies is the most logins the vault waits for at one time, 1 to
	// 1024. When more are begun, the oldest is dropped.
	MaxCeremonies int `toml:"max_ceremonies"`
	// MaxPasskeys is the most passkeys the owner may register, 1 to 64.
	MaxPasskeys int `toml:"max_passkeys"`
	// SessionLifetime is the longest a login lasts, however busy it is, and
	// SessionIdleTimeout how long it lasts without a request. Both are short on
	// purpose: one minute to 24 hours, and the idle time is not longer than the
	// lifetime. A login never outlives a restart of the server.
	SessionLifetime    Duration `toml:"session_lifetime"`
	SessionIdleTimeout Duration `toml:"session_idle_timeout"`
	// MaxSessions is the most logins at one time, 1 to 256. When more are made,
	// the one that has been idle the longest ends.
	MaxSessions int `toml:"max_sessions"`
	// MaxFailedLogins is the most failed logins written to the audit log in one
	// FailedLoginWindow, 1 to 1000. More fail in the same way but leave no entry,
	// so that somebody who can reach the vault cannot fill the log.
	MaxFailedLogins   int      `toml:"max_failed_logins"`
	FailedLoginWindow Duration `toml:"failed_login_window"`
}

// BreakGlass holds the defaults for break-glass items.
type BreakGlass struct {
	ShowFor       Duration `toml:"show_for"`
	WaitingPeriod Duration `toml:"waiting_period"`
	DrillInterval Duration `toml:"drill_interval"`
	MaxFailures   int      `toml:"max_failed_attempts"`
	LockoutFor    Duration `toml:"lockout_for"`
}

// Hint maps a secret's prefix to a suggested allowed host. Hints are suggestions only.
type Hint struct {
	Prefix string `toml:"prefix"`
	Host   string `toml:"host"`
}

// Default returns the documented defaults.
func Default() Settings {
	return Settings{
		Server: Server{
			Mode:                ModePersonal,
			Listen:              "127.0.0.1:8443",
			Names:               []string{"localhost", "127.0.0.1", "::1"},
			HeaderTimeout:       Duration(10 * time.Second),
			RequestTimeout:      Duration(30 * time.Second),
			IdleTimeout:         Duration(2 * time.Minute),
			MaxHeaderBytes:      16 * 1024,
			ShutdownTimeout:     Duration(10 * time.Second),
			CertificateValidFor: Duration(365 * 24 * time.Hour),
		},
		Grants: Grants{DefaultExpiry: Duration(8 * time.Hour), MaxExpiry: Duration(30 * 24 * time.Hour), MaxHosts: 16, MaxCommands: 16},
		Pairing: Pairing{
			Expiry: Duration(10 * time.Minute), CodeDigits: 6, MaxPending: 8,
			RateWindow: Duration(time.Minute), MaxNewRequests: 10, MaxPolls: 240,
		},
		Agent:    defaultAgent(),
		Requests: Requests{MaxClockSkew: Duration(time.Minute), NonceTTL: Duration(5 * time.Minute), MaxNonces: 100_000},
		Limits: Limits{
			MaxSecretBytes:   64 * 1024,
			MaxMetadataBytes: 16 * 1024,
			MaxRequestBytes:  1 << 20,
			MaxRecipients:    32,
			MaxImportBytes:   1 << 20,
			MaxImportSecrets: 256,
		},
		Store: Store{BusyTimeout: Duration(5 * time.Second)},
		Audit: Audit{PageSize: 500},
		Passkeys: Passkeys{
			RPID:               "localhost",
			RPName:             "q-coffer",
			Origins:            []string{"https://localhost:8443"},
			CeremonyTimeout:    Duration(5 * time.Minute),
			MaxCeremonies:      64,
			MaxPasskeys:        16,
			SessionLifetime:    Duration(time.Hour),
			SessionIdleTimeout: Duration(15 * time.Minute),
			MaxSessions:        16,
			MaxFailedLogins:    10,
			FailedLoginWindow:  Duration(10 * time.Minute),
		},
		Recovery: Recovery{ConfirmCharacters: 4, ConfirmAttempts: 3},
		Keys:     Keys{Storage: KeysAuto, KeychainTimeout: Duration(time.Minute)},
		BreakGlass: BreakGlass{
			ShowFor:       Duration(time.Minute),
			WaitingPeriod: 0,
			DrillInterval: Duration(90 * 24 * time.Hour),
			MaxFailures:   5,
			LockoutFor:    Duration(time.Hour),
		},
		Hints: []Hint{
			{Prefix: "github_pat_", Host: "api.github.com"},
			{Prefix: "ghp_", Host: "api.github.com"},
			{Prefix: "sk-ant-", Host: "api.anthropic.com"},
			{Prefix: "sk-", Host: "api.openai.com"},
			{Prefix: "xoxb-", Host: "slack.com"},
		},
	}
}

// Parse reads settings from TOML. Missing keys keep their defaults; unknown keys
// and invalid values are refused with a message written for the owner.
func Parse(data []byte) (Settings, error) {
	s := Default()
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			return Settings{}, fmt.Errorf("settings file has a setting q-coffer does not know:\n%s", strict.String())
		}
		var de *toml.DecodeError
		if errors.As(err, &de) {
			row, col := de.Position()
			return Settings{}, fmt.Errorf("settings file line %d, column %d: %s", row, col, de.Error())
		}
		return Settings{}, fmt.Errorf("settings file could not be read: %w", err)
	}
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Load reads settings from a file. A missing file yields the defaults.
func Load(path string) (Settings, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is chosen by the owner
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("settings file could not be read: %w", err)
	}
	return Parse(data)
}

// Marshal renders settings as TOML.
func (s Settings) Marshal() ([]byte, error) { return toml.Marshal(s) }

// Validate checks every value and reports the first problem in plain language.
func (s Settings) Validate() error {
	switch s.Server.Mode {
	case ModePersonal, ModeServer:
	default:
		return fmt.Errorf("server.mode must be %q or %q", ModePersonal, ModeServer)
	}
	host, port, err := net.SplitHostPort(s.Server.Listen)
	if err != nil || port == "" {
		return errors.New("server.listen must look like 127.0.0.1:8443")
	}
	if s.Server.Mode == ModePersonal && !isLoopback(host) {
		return errors.New("server.listen must be a loopback address (such as 127.0.0.1) unless server.mode is \"server\"")
	}
	if s.Server.HeaderTimeout <= 0 || s.Server.RequestTimeout <= 0 || s.Server.IdleTimeout <= 0 || s.Server.ShutdownTimeout <= 0 {
		return errors.New("server.header_timeout, request_timeout, idle_timeout and shutdown_timeout must be longer than zero")
	}
	if len(s.Server.Names) < 1 || len(s.Server.Names) > maxServerNames {
		return fmt.Errorf("server.names must hold between 1 and %d names", maxServerNames)
	}
	for _, n := range s.Server.Names {
		if !plainHostOrAddress(n) {
			return errors.New("server.names must hold only plain host names (such as vault.example.com) and addresses, with no port, no wildcard and no spaces")
		}
	}
	if s.Server.MaxHeaderBytes < 1024 || s.Server.MaxHeaderBytes > 1<<20 {
		return errors.New("server.max_header_bytes must be between 1024 and 1048576")
	}
	if s.Server.HeaderTimeout > s.Server.RequestTimeout {
		return errors.New("server.header_timeout must not be longer than server.request_timeout")
	}
	if s.Server.CertificateValidFor <= 0 || time.Duration(s.Server.CertificateValidFor) > maxCertificateValidity {
		return errors.New("server.certificate_valid_for must be longer than zero and at most ten years (87600h)")
	}
	if s.Grants.DefaultExpiry <= 0 {
		return errors.New("grants.default_expiry must be longer than zero")
	}
	if s.Grants.MaxExpiry < s.Grants.DefaultExpiry {
		return errors.New("grants.max_expiry must not be shorter than grants.default_expiry")
	}
	if s.Grants.MaxHosts < 1 || s.Grants.MaxHosts > maxGrantList ||
		s.Grants.MaxCommands < 1 || s.Grants.MaxCommands > maxGrantList {
		return fmt.Errorf("grants.max_hosts and grants.max_commands must be between 1 and %d", maxGrantList)
	}
	if s.Pairing.Expiry <= 0 {
		return errors.New("pairing.expiry must be longer than zero")
	}
	if s.Pairing.CodeDigits < 6 || s.Pairing.CodeDigits > 12 {
		return errors.New("pairing.code_digits must be between 6 and 12")
	}
	if s.Pairing.MaxPending < 1 || s.Pairing.MaxPending > maxPendingLimit {
		return fmt.Errorf("pairing.max_pending must be between 1 and %d", maxPendingLimit)
	}
	if s.Pairing.RateWindow.D() < minPairingRateWindow || s.Pairing.RateWindow.D() > maxPairingRateWindow {
		return errors.New("pairing.rate_window must be between 1s and 1h")
	}
	if s.Pairing.MaxNewRequests < 1 || s.Pairing.MaxNewRequests > maxNewRequestsLimit {
		return fmt.Errorf("pairing.max_new_requests must be between 1 and %d", maxNewRequestsLimit)
	}
	if s.Pairing.MaxPolls < 1 || s.Pairing.MaxPolls > maxPollsLimit {
		return fmt.Errorf("pairing.max_polls must be between 1 and %d", maxPollsLimit)
	}
	if s.Requests.MaxClockSkew <= 0 {
		return errors.New("requests.max_clock_skew must be longer than zero")
	}
	if s.Requests.NonceTTL < s.Requests.MaxClockSkew*2 {
		return errors.New("requests.nonce_ttl must be at least twice requests.max_clock_skew, or a request could be replayed")
	}
	if s.Requests.MaxNonces < minNonces || s.Requests.MaxNonces > maxNonces {
		return fmt.Errorf("requests.max_nonces must be between %d and %d", minNonces, maxNonces)
	}
	if s.Store.BusyTimeout <= 0 {
		return errors.New("store.busy_timeout must be longer than zero")
	}
	if s.Audit.PageSize < 1 || s.Audit.PageSize > maxAuditPage {
		return fmt.Errorf("audit.page_size must be between 1 and %d", maxAuditPage)
	}
	if err := s.Passkeys.validate(); err != nil {
		return err
	}
	if err := s.Recovery.validate(); err != nil {
		return err
	}
	if err := s.Keys.validate(); err != nil {
		return err
	}
	if err := s.Agent.validate(); err != nil {
		return err
	}
	for name, v := range map[string]int{
		"limits.max_secret_bytes":         s.Limits.MaxSecretBytes,
		"limits.max_metadata_bytes":       s.Limits.MaxMetadataBytes,
		"limits.max_request_bytes":        s.Limits.MaxRequestBytes,
		"limits.max_recipients":           s.Limits.MaxRecipients,
		"limits.max_import_bytes":         s.Limits.MaxImportBytes,
		"limits.max_import_secrets":       s.Limits.MaxImportSecrets,
		"break_glass.max_failed_attempts": s.BreakGlass.MaxFailures,
	} {
		if v <= 0 {
			return fmt.Errorf("%s must be greater than zero", name)
		}
	}
	// One encrypted file can hold 1024 recipients and no more, so a larger limit
	// would let an item be sealed that nobody could ever open.
	if s.Limits.MaxRecipients > maxRecipientsPerFile {
		return fmt.Errorf("limits.max_recipients must not be more than %d, the most one encrypted item can be sealed for", maxRecipientsPerFile)
	}
	if s.Limits.MaxImportBytes < minImportBytes || s.Limits.MaxImportBytes > maxImportBytes {
		return fmt.Errorf("limits.max_import_bytes must be between %d and %d", minImportBytes, maxImportBytes)
	}
	if s.Limits.MaxImportSecrets > maxImportSecrets {
		return fmt.Errorf("limits.max_import_secrets must not be more than %d", maxImportSecrets)
	}
	if s.BreakGlass.ShowFor <= 0 || s.BreakGlass.LockoutFor <= 0 || s.BreakGlass.DrillInterval <= 0 {
		return errors.New("break_glass.show_for, lockout_for and drill_interval must be longer than zero")
	}
	if s.BreakGlass.WaitingPeriod < 0 {
		return errors.New("break_glass.waiting_period must not be negative")
	}
	for i, h := range s.Hints {
		if h.Prefix == "" || h.Host == "" {
			return fmt.Errorf("format_hints entry %d needs both a prefix and a host", i+1)
		}
		if strings.ContainsAny(h.Host, "/: ") {
			return fmt.Errorf("format_hints entry %d: host must be a bare host name such as api.example.com", i+1)
		}
	}
	return nil
}

// HintFor suggests an allowed host for a secret value's format. The longest
// matching prefix wins. The value is only inspected, never stored or logged.
func (s Settings) HintFor(value string) (host string, ok bool) {
	best := -1
	for _, h := range s.Hints {
		if strings.HasPrefix(value, h.Prefix) && len(h.Prefix) > best {
			best, host, ok = len(h.Prefix), h.Host, true
		}
	}
	return host, ok
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// plainHostOrAddress reports whether s is an IP address or a host name made of
// letters, digits, hyphens and dots only.
func plainHostOrAddress(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}
