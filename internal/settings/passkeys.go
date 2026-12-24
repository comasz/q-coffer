package settings

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The bounds of the passkey settings.
const (
	maxPasskeyOrigins   = 8
	maxRPNameLen        = 64
	minCeremonyTimeout  = 30 * time.Second
	maxCeremonyTimeout  = 30 * time.Minute
	maxCeremoniesLimit  = 1024
	maxPasskeysLimit    = 64
	minSessionTime      = time.Minute
	maxSessionLifetime  = 24 * time.Hour
	maxSessionsLimit    = 256
	maxFailedLoginsKept = 1000
	maxFailedWindow     = 24 * time.Hour
)

// validate checks the passkey settings and reports the first problem in plain
// language.
func (p Passkeys) validate() error {
	if !validRPID(p.RPID) {
		return errors.New("passkeys.rp_id must be a plain host name in lower case, such as localhost or vault.example.com: not an address, and with no port, scheme or path")
	}
	if n := utf8.RuneCountInString(p.RPName); n < 1 || n > maxRPNameLen || strings.IndexFunc(p.RPName, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return fmt.Errorf("passkeys.rp_name must be 1 to %d printable characters", maxRPNameLen)
	}
	if len(p.Origins) < 1 || len(p.Origins) > maxPasskeyOrigins {
		return fmt.Errorf("passkeys.origins must hold between 1 and %d web addresses", maxPasskeyOrigins)
	}
	seen := map[string]bool{}
	for _, o := range p.Origins {
		if !validOrigin(o, p.RPID) {
			return errors.New("passkeys.origins must each be written like https://localhost:8443: https, then a host name that is passkeys.rp_id or is below it, then the port if it is not 443 (written without it when it is), and nothing after it")
		}
		if seen[o] {
			return errors.New("passkeys.origins names the same web address twice")
		}
		seen[o] = true
	}
	if p.CeremonyTimeout.D() < minCeremonyTimeout || p.CeremonyTimeout.D() > maxCeremonyTimeout {
		return errors.New("passkeys.ceremony_timeout must be between 30s and 30m")
	}
	if p.MaxCeremonies < 1 || p.MaxCeremonies > maxCeremoniesLimit {
		return fmt.Errorf("passkeys.max_ceremonies must be between 1 and %d", maxCeremoniesLimit)
	}
	if p.MaxPasskeys < 1 || p.MaxPasskeys > maxPasskeysLimit {
		return fmt.Errorf("passkeys.max_passkeys must be between 1 and %d", maxPasskeysLimit)
	}
	if p.SessionIdleTimeout.D() < minSessionTime || p.SessionLifetime.D() > maxSessionLifetime {
		return errors.New("passkeys.session_idle_timeout must be at least 1m and passkeys.session_lifetime at most 24h: a login is meant to be short")
	}
	if p.SessionIdleTimeout > p.SessionLifetime {
		return errors.New("passkeys.session_idle_timeout must not be longer than passkeys.session_lifetime")
	}
	if p.MaxSessions < 1 || p.MaxSessions > maxSessionsLimit {
		return fmt.Errorf("passkeys.max_sessions must be between 1 and %d", maxSessionsLimit)
	}
	if p.MaxFailedLogins < 1 || p.MaxFailedLogins > maxFailedLoginsKept {
		return fmt.Errorf("passkeys.max_failed_logins must be between 1 and %d", maxFailedLoginsKept)
	}
	if p.FailedLoginWindow.D() < time.Second || p.FailedLoginWindow.D() > maxFailedWindow {
		return errors.New("passkeys.failed_login_window must be between 1s and 24h")
	}
	return nil
}

// validRPID reports whether s is a host name a passkey can be made for: lower
// case letters, digits, hyphens and dots in labels of 1 to 63 characters, at most
// 253 in all, that is not an IP address (browsers refuse those).
func validRPID(s string) bool {
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil || s != strings.ToLower(s) || !plainHostOrAddress(s) {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) < 1 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// validOrigin reports whether o is a web address in the one form a browser
// writes an origin: https, a lower-case host that is rpID or below it, a port
// other than 443 if there is one, and nothing else. Anything else would never be
// equal to what the browser sends, so it is refused instead of silently never
// matching.
func validOrigin(o, rpID string) bool {
	u, err := url.Parse(o)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "" || u.RawPath != "" || strings.ContainsAny(o, " \t\r\n\\%?#@") {
		return false
	}
	host := u.Hostname()
	if host == "" || (host != rpID && !strings.HasSuffix(host, "."+rpID)) || !validRPID(host) {
		return false
	}
	want := "https://" + host
	if port := u.Port(); port != "" {
		n, ok := parseDecimalPort(port)
		if !ok || n == 443 {
			return false
		}
		want += ":" + port
	}
	return o == want
}

// parseDecimalPort reads a port written with digits only, without a leading zero.
func parseDecimalPort(s string) (int, bool) {
	if s == "" || len(s) > 5 || s[0] == '0' {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n >= 1 && n <= 65535
}
