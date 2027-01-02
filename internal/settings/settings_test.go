package settings

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultsAreValid(t *testing.T) {
	d := Default()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if d.Grants.DefaultExpiry.D() != 8*time.Hour || d.Pairing.Expiry.D() != 10*time.Minute ||
		d.Server.Listen != "127.0.0.1:8443" || d.BreakGlass.ShowFor.D() != time.Minute {
		t.Fatalf("defaults differ from the specs: %+v", d)
	}
}

func TestExampleFileMatchesDefaults(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "configs", "qcoffer.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Default().Marshal()
	gotB, _ := got.Marshal()
	if string(want) != string(gotB) {
		t.Fatalf("example file differs from defaults:\n%s\nvs\n%s", gotB, want)
	}
}

func TestParseOverridesAndKeepsDefaults(t *testing.T) {
	s, err := Parse([]byte("[grants]\ndefault_expiry = \"1h\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Grants.DefaultExpiry.D() != time.Hour || s.Pairing.Expiry.D() != 10*time.Minute {
		t.Fatalf("unexpected: %+v", s)
	}
}

func TestTheRoomForPairingRequestsHasItsEdges(t *testing.T) {
	for _, n := range []int{1, 8, 64} {
		s, err := Parse([]byte(fmt.Sprintf("[pairing]\nmax_pending = %d\n", n)))
		if err != nil {
			t.Errorf("%d was refused: %v", n, err)
		} else if s.Pairing.MaxPending != n {
			t.Errorf("asked for %d, got %d", n, s.Pairing.MaxPending)
		}
	}
	if d := Default(); d.Pairing.MaxPending != 8 {
		t.Errorf("the default is %d, and the spec says 8", d.Pairing.MaxPending)
	}
}

func TestParseRefusals(t *testing.T) {
	cases := map[string]string{
		"unknown key":         "[grants]\ndefault_expirey = \"1h\"\n",
		"unknown table":       "[mystery]\nx = 1\n",
		"bad duration":        "[grants]\ndefault_expiry = \"soon\"\n",
		"public in personal":  "[server]\nlisten = \"0.0.0.0:8443\"\n",
		"hostname personal":   "[server]\nlisten = \"example.com:8443\"\n",
		"bad mode":            "[server]\nmode = \"cloud\"\n",
		"no port":             "[server]\nlisten = \"127.0.0.1\"\n",
		"zero expiry":         "[grants]\ndefault_expiry = \"0s\"\n",
		"max below default":   "[grants]\nmax_expiry = \"1h\"\n",
		"no hosts allowed":    "[grants]\nmax_hosts = 0\n",
		"too many hosts":      "[grants]\nmax_hosts = 65\n",
		"no commands":         "[grants]\nmax_commands = 0\n",
		"too many commands":   "[grants]\nmax_commands = 65\n",
		"short nonce":         "[requests]\nnonce_ttl = \"60s\"\n",
		"few nonces":          "[requests]\nmax_nonces = 99\n",
		"too many nonces":     "[requests]\nmax_nonces = 10000001\n",
		"no nonces":           "[requests]\nmax_nonces = 0\n",
		"no busy timeout":     "[store]\nbusy_timeout = \"0s\"\n",
		"no header timeout":   "[server]\nheader_timeout = \"0s\"\n",
		"no request timeout":  "[server]\nrequest_timeout = \"0s\"\n",
		"no idle timeout":     "[server]\nidle_timeout = \"-1s\"\n",
		"no shutdown time":    "[server]\nshutdown_timeout = \"0s\"\n",
		"header after body":   "[server]\nheader_timeout = \"1m\"\nrequest_timeout = \"30s\"\n",
		"no names":            "[server]\nnames = []\n",
		"too many names":      "[server]\nnames = [\"a1.example.com\",\"a2.example.com\",\"a3.example.com\",\"a4.example.com\",\"a5.example.com\",\"a6.example.com\",\"a7.example.com\",\"a8.example.com\",\"a9.example.com\",\"a10.example.com\",\"a11.example.com\",\"a12.example.com\",\"a13.example.com\",\"a14.example.com\",\"a15.example.com\",\"a16.example.com\",\"a17.example.com\"]\n",
		"name with port":      "[server]\nnames = [\"example.com:8443\"]\n",
		"wildcard name":       "[server]\nnames = [\"*.example.com\"]\n",
		"name with a space":   "[server]\nnames = [\"a b.example.com\"]\n",
		"empty name":          "[server]\nnames = [\"\"]\n",
		"name with two dots":  "[server]\nnames = [\"a..example.com\"]\n",
		"name with a slash":   "[server]\nnames = [\"example.com/x\"]\n",
		"tiny headers":        "[server]\nmax_header_bytes = 1023\n",
		"huge headers":        "[server]\nmax_header_bytes = 1048577\n",
		"no certificate":      "[server]\ncertificate_valid_for = \"0s\"\n",
		"ancient certificate": "[server]\ncertificate_valid_for = \"87601h\"\n",
		"no audit page":       "[audit]\npage_size = 0\n",
		"huge audit page":     "[audit]\npage_size = 100001\n",
		"zero limit":          "[limits]\nmax_secret_bytes = 0\n",
		"too many seals":      "[limits]\nmax_recipients = 1025\n",
		"no import bytes":     "[limits]\nmax_import_bytes = 0\n",
		"tiny import":         "[limits]\nmax_import_bytes = 1023\n",
		"huge import":         "[limits]\nmax_import_bytes = 67108865\n",
		"no import count":     "[limits]\nmax_import_secrets = 0\n",
		"too many to import":  "[limits]\nmax_import_secrets = 4097\n",
		"short code":          "[pairing]\ncode_digits = 4\n",
		"no room to pair":     "[pairing]\nmax_pending = 0\n",
		"too many to pair":    "[pairing]\nmax_pending = 65\n",
		"no rate window":      "[pairing]\nrate_window = \"0s\"\n",
		"a short rate window": "[pairing]\nrate_window = \"999ms\"\n",
		"a long rate window":  "[pairing]\nrate_window = \"1h0m1s\"\n",
		"no new requests":     "[pairing]\nmax_new_requests = 0\n",
		"too many new":        "[pairing]\nmax_new_requests = 1001\n",
		"no polls":            "[pairing]\nmax_polls = 0\n",
		"too many polls":      "[pairing]\nmax_polls = 100001\n",
		"no poll interval":    "[agent]\npoll_interval = \"99ms\"\n",
		"a long poll":         "[agent]\npoll_interval = \"1m1s\"\n",
		"max under interval":  "[agent]\npoll_interval = \"10s\"\npoll_max_interval = \"9s\"\n",
		"max too long":        "[agent]\npoll_max_interval = \"10m1s\"\n",
		"no wait":             "[agent]\nmax_wait = \"999ms\"\n",
		"a day and a second":  "[agent]\nmax_wait = \"24h0m1s\"\n",
		"no http timeout":     "[agent]\nhttp_timeout = \"999ms\"\n",
		"a long http timeout": "[agent]\nhttp_timeout = \"5m1s\"\n",
		"a tiny answer":       "[agent]\nmax_response_bytes = 4095\n",
		"a huge answer":       "[agent]\nmax_response_bytes = 16777217\n",
		"hint with url":       "[[format_hints]]\nprefix = \"x-\"\nhost = \"https://example.com\"\n",
		"syntax":              "[grants\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestMostRecipientsIsExactlyWhatOneFileCanHold(t *testing.T) {
	if _, err := Parse([]byte("[limits]\nmax_recipients = 1024\n")); err != nil {
		t.Fatalf("1024 recipients fit in one file: %v", err)
	}
	_, err := Parse([]byte("[limits]\nmax_recipients = 1025\n"))
	if err == nil || !strings.Contains(err.Error(), "limits.max_recipients") || !strings.Contains(err.Error(), "1024") {
		t.Fatalf("1025 recipients must be refused with a message that names the setting and the limit: %v", err)
	}
}

func TestTheImportLimitsHaveExactBounds(t *testing.T) {
	for _, in := range []string{
		"max_import_bytes = 1024", "max_import_bytes = 67108864", "max_import_secrets = 1", "max_import_secrets = 4096",
	} {
		if _, err := Parse([]byte("[limits]\n" + in + "\n")); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, name := range map[string]string{ //nolint:gosec // names of settings, no credentials
		"max_import_bytes = 1023": "limits.max_import_bytes", "max_import_bytes = 67108865": "limits.max_import_bytes",
		"max_import_secrets = 0": "limits.max_import_secrets", "max_import_secrets = 4097": "limits.max_import_secrets",
	} {
		if _, err := Parse([]byte("[limits]\n" + in + "\n")); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s must be refused with a message that names %s: %v", in, name, err)
		}
	}
}

func TestServerModeAllowsOtherAddress(t *testing.T) {
	if _, err := Parse([]byte("[server]\nmode = \"server\"\nlisten = \"192.0.2.10:8443\"\n")); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if _, err := Parse([]byte("[server]\nlisten = \"" + l + "\"\n")); err != nil {
			t.Errorf("%s: %v", l, err)
		}
	}
}

func TestLoadMissingFileGivesDefaults(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "none.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Server.Mode != ModePersonal {
		t.Fatal("expected personal mode")
	}
}

func TestLoadBadFileNamesTheProblem(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.toml")
	if err := os.WriteFile(p, []byte("[grants]\nnope = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want error naming the key, got %v", err)
	}
}

func TestHintFor(t *testing.T) {
	d := Default()
	for value, want := range map[string]string{ //nolint:gosec // fake prefixed test values, not credentials
		"ghp_test-value-not-a-real-secret":    "api.github.com",
		"sk-ant-test-value-not-a-real-secret": "api.anthropic.com",
		"sk-test-value-not-a-real-secret":     "api.openai.com",
	} {
		if got, ok := d.HintFor(value); !ok || got != want {
			t.Errorf("%.8s: got %q %v, want %q", value, got, ok, want)
		}
	}
	if _, ok := d.HintFor("test-value-not-a-real-secret"); ok {
		t.Error("unexpected hint")
	}
}

func TestServerSettingsAcceptTheirEdges(t *testing.T) {
	for name, in := range map[string]string{
		"longest certificate": "[server]\ncertificate_valid_for = \"87600h\"\n",
		"smallest headers":    "[server]\nmax_header_bytes = 1024\n",
		"largest headers":     "[server]\nmax_header_bytes = 1048576\n",
		"header equals body":  "[server]\nheader_timeout = \"30s\"\nrequest_timeout = \"30s\"\n",
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMostNoncesAcceptsItsEdges(t *testing.T) {
	for _, n := range []string{"100", "10000000"} {
		if _, err := Parse([]byte("[requests]\nmax_nonces = " + n + "\n")); err != nil {
			t.Errorf("max_nonces = %s: %v", n, err)
		}
	}
}

func TestPasskeySettingsRefusals(t *testing.T) {
	cases := map[string]string{ //nolint:gosec // settings text for the parser, not credentials
		"rp id is an address":          "[passkeys]\nrp_id = \"127.0.0.1\"\norigins = [\"https://127.0.0.1:8443\"]\n",
		"rp id is an ipv6 address":     "[passkeys]\nrp_id = \"::1\"\n",
		"rp id has a port":             "[passkeys]\nrp_id = \"localhost:8443\"\n",
		"rp id has a scheme":           "[passkeys]\nrp_id = \"https://localhost\"\n",
		"rp id has capitals":           "[passkeys]\nrp_id = \"Localhost\"\n",
		"rp id is empty":               "[passkeys]\nrp_id = \"\"\n",
		"rp id is a wildcard":          "[passkeys]\nrp_id = \"*.example.com\"\n",
		"rp id ends with a dot":        "[passkeys]\nrp_id = \"example.com.\"\n",
		"rp id label starts with -":    "[passkeys]\nrp_id = \"-a.example.com\"\norigins = [\"https://-a.example.com\"]\n",
		"rp name is empty":             "[passkeys]\nrp_name = \"\"\n",
		"rp name is long":              "[passkeys]\nrp_name = \"" + strings.Repeat("x", 65) + "\"\n",
		"rp name has a control":        "[passkeys]\nrp_name = \"a\\u0007b\"\n",
		"no origins":                   "[passkeys]\norigins = []\n",
		"too many origins":             "[passkeys]\norigins = [\"https://localhost:1\",\"https://localhost:2\",\"https://localhost:3\",\"https://localhost:4\",\"https://localhost:5\",\"https://localhost:6\",\"https://localhost:7\",\"https://localhost:8\",\"https://localhost:9\"]\n",
		"http origin":                  "[passkeys]\norigins = [\"http://localhost:8443\"]\n",
		"origin with a path":           "[passkeys]\norigins = [\"https://localhost:8443/app\"]\n",
		"origin with a slash":          "[passkeys]\norigins = [\"https://localhost:8443/\"]\n",
		"origin with a query":          "[passkeys]\norigins = [\"https://localhost:8443?x=1\"]\n",
		"origin with a user":           "[passkeys]\norigins = [\"https://user@localhost:8443\"]\n",
		"origin with the default port": "[passkeys]\norigins = [\"https://localhost:443\"]\n",
		"origin with port zero":        "[passkeys]\norigins = [\"https://localhost:0\"]\n",
		"origin with a huge port":      "[passkeys]\norigins = [\"https://localhost:65536\"]\n",
		"origin with a leading zero":   "[passkeys]\norigins = [\"https://localhost:08443\"]\n",
		"origin with an empty port":    "[passkeys]\norigins = [\"https://localhost:\"]\n",
		"origin with a capital scheme": "[passkeys]\norigins = [\"HTTPS://localhost:8443\"]\n",
		"rp id and origin in capitals": "[passkeys]\nrp_id = \"Localhost\"\norigins = [\"https://Localhost:8443\"]\n",
		"origin with capitals":         "[passkeys]\norigins = [\"https://LOCALHOST:8443\"]\n",
		"origin of another host":       "[passkeys]\norigins = [\"https://example.com\"]\n",
		"origin of a look-alike":       "[passkeys]\nrp_id = \"example.com\"\norigins = [\"https://notexample.com\"]\n",
		"origin of an address":         "[passkeys]\norigins = [\"https://127.0.0.1:8443\"]\n",
		"origin with a space":          "[passkeys]\norigins = [\"https://localhost:8443 \"]\n",
		"origin twice":                 "[passkeys]\norigins = [\"https://localhost:8443\",\"https://localhost:8443\"]\n",
		"origin is not a url":          "[passkeys]\norigins = [\"localhost\"]\n",
		"short ceremony":               "[passkeys]\nceremony_timeout = \"29s\"\n",
		"long ceremony":                "[passkeys]\nceremony_timeout = \"31m\"\n",
		"no ceremonies":                "[passkeys]\nmax_ceremonies = 0\n",
		"too many ceremonies":          "[passkeys]\nmax_ceremonies = 1025\n",
		"no passkeys":                  "[passkeys]\nmax_passkeys = 0\n",
		"too many passkeys":            "[passkeys]\nmax_passkeys = 65\n",
		"idle under a minute":          "[passkeys]\nsession_idle_timeout = \"59s\"\n",
		"a day and a second":           "[passkeys]\nsession_lifetime = \"24h1s\"\nsession_idle_timeout = \"15m\"\n",
		"idle over the lifetime":       "[passkeys]\nsession_lifetime = \"10m\"\nsession_idle_timeout = \"11m\"\n",
		"no sessions":                  "[passkeys]\nmax_sessions = 0\n",
		"too many sessions":            "[passkeys]\nmax_sessions = 257\n",
		"no failed logins":             "[passkeys]\nmax_failed_logins = 0\n",
		"too many failed logins":       "[passkeys]\nmax_failed_logins = 1001\n",
		"no window":                    "[passkeys]\nfailed_login_window = \"0s\"\n",
		"a day and a second window":    "[passkeys]\nfailed_login_window = \"24h1s\"\n",
		"unknown key":                  "[passkeys]\nrp_name_ = \"x\"\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPasskeySettingsAcceptTheirEdges(t *testing.T) {
	cases := map[string]string{
		"a vault on its own name": "[passkeys]\nrp_id = \"vault.example.com\"\norigins = [\"https://vault.example.com\"]\n",
		"a name below the rp id":  "[passkeys]\nrp_id = \"example.com\"\norigins = [\"https://vault.example.com:9443\", \"https://example.com\"]\n",
		"the largest port":        "[passkeys]\norigins = [\"https://localhost:65535\"]\n",
		"the smallest port":       "[passkeys]\norigins = [\"https://localhost:1\"]\n",
		"eight origins":           "[passkeys]\norigins = [\"https://localhost:1\",\"https://localhost:2\",\"https://localhost:3\",\"https://localhost:4\",\"https://localhost:5\",\"https://localhost:6\",\"https://localhost:7\",\"https://localhost:8\"]\n",
		"a one-character name":    "[passkeys]\nrp_name = \"x\"\n",
		"the longest name":        "[passkeys]\nrp_name = \"" + strings.Repeat("x", 64) + "\"\n",
		"the shortest ceremony":   "[passkeys]\nceremony_timeout = \"30s\"\n",
		"the longest ceremony":    "[passkeys]\nceremony_timeout = \"30m\"\n",
		"the longest login":       "[passkeys]\nsession_lifetime = \"24h\"\nsession_idle_timeout = \"24h\"\n",
		"the shortest idle":       "[passkeys]\nsession_idle_timeout = \"1m\"\n",
		"idle equal to lifetime":  "[passkeys]\nsession_lifetime = \"15m\"\nsession_idle_timeout = \"15m\"\n",
		"the largest numbers":     "[passkeys]\nmax_ceremonies = 1024\nmax_passkeys = 64\nmax_sessions = 256\nmax_failed_logins = 1000\nfailed_login_window = \"24h\"\n",
		"the smallest numbers":    "[passkeys]\nmax_ceremonies = 1\nmax_passkeys = 1\nmax_sessions = 1\nmax_failed_logins = 1\nfailed_login_window = \"1s\"\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPasskeyDefaultsAreShortAndLocal(t *testing.T) {
	p := Default().Passkeys
	if p.RPID != "localhost" || len(p.Origins) != 1 || p.Origins[0] != "https://localhost:8443" {
		t.Fatalf("the default passkeys are for another address: %+v", p)
	}
	// The default origin is the default listen address, and the default names
	// include its host, so the app that the vault serves can use a passkey.
	d := Default()
	if !strings.HasSuffix(d.Server.Listen, ":8443") {
		t.Fatal("the default origin names a port the vault does not listen on")
	}
	if p.SessionLifetime.D() > 8*time.Hour || p.SessionIdleTimeout.D() > time.Hour {
		t.Fatal("a login is no longer short by default")
	}
}

func TestRecoverySettingsRefusals(t *testing.T) {
	cases := map[string]string{
		"no characters":       "[recovery]\nconfirm_characters = 0\n",
		"negative characters": "[recovery]\nconfirm_characters = -1\n",
		"one character":       "[recovery]\nconfirm_characters = 1\n",
		"three characters":    "[recovery]\nconfirm_characters = 3\n",
		"too many characters": "[recovery]\nconfirm_characters = 17\n",
		"no attempts":         "[recovery]\nconfirm_attempts = 0\n",
		"too many attempts":   "[recovery]\nconfirm_attempts = 11\n",
		"unknown key":         "[recovery]\nconfirm_character = 4\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRecoverySettingsAcceptTheirEdges(t *testing.T) {
	for name, in := range map[string]string{
		"the smallest": "[recovery]\nconfirm_characters = 4\nconfirm_attempts = 1\n",
		"the largest":  "[recovery]\nconfirm_characters = 16\nconfirm_attempts = 10\n",
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRecoveryDefaultsAskForFourCharactersThreeTimes(t *testing.T) {
	r := Default().Recovery
	if r.ConfirmCharacters != 4 || r.ConfirmAttempts != 3 {
		t.Fatalf("the defaults are not the documented ones: %+v", r)
	}
}

func TestKeysSettingsRefusals(t *testing.T) {
	cases := map[string]string{
		"an unknown way":           "[keys]\nstorage = \"cloud\"\n",
		"an empty way":             "[keys]\nstorage = \"\"\n",
		"a way in capitals":        "[keys]\nstorage = \"Keychain\"\n",
		"a way with a space":       "[keys]\nstorage = \"file \"\n",
		"no time":                  "[keys]\nkeychain_timeout = \"0s\"\n",
		"a negative time":          "[keys]\nkeychain_timeout = \"-1m\"\n",
		"under a second":           "[keys]\nkeychain_timeout = \"999ms\"\n",
		"over ten minutes":         "[keys]\nkeychain_timeout = \"10m1s\"\n",
		"a time that is no time":   "[keys]\nkeychain_timeout = \"soon\"\n",
		"an unknown key":           "[keys]\nstorages = \"file\"\n",
		"a number for the storage": "[keys]\nstorage = 1\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestKeysSettingsAcceptTheirEdges(t *testing.T) {
	for name, in := range map[string]string{
		"auto":         "[keys]\nstorage = \"auto\"\n",
		"keychain":     "[keys]\nstorage = \"keychain\"\n",
		"file":         "[keys]\nstorage = \"file\"\n",
		"the shortest": "[keys]\nkeychain_timeout = \"1s\"\n",
		"the longest":  "[keys]\nkeychain_timeout = \"10m\"\n",
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeysDefaultsUseTheKeychainWhereThereIsOne(t *testing.T) {
	k := Default().Keys
	if k.Storage != "auto" || k.KeychainTimeout.D() != time.Minute {
		t.Fatalf("the defaults are not the documented ones: %+v", k)
	}
}

func TestThePairingRateLimitsHaveTheirEdges(t *testing.T) {
	for _, in := range []string{
		"[pairing]\nrate_window = \"1s\"\nmax_new_requests = 1\nmax_polls = 1\n",
		"[pairing]\nrate_window = \"1h\"\nmax_new_requests = 1000\nmax_polls = 100000\n",
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
	d := Default().Pairing
	if d.RateWindow.D() != time.Minute || d.MaxNewRequests != 10 || d.MaxPolls != 240 {
		t.Errorf("the defaults are %+v, and the example file says 1m, 10 and 240", d)
	}
}

func TestTheAgentsSettingsHaveTheirEdgesAndDefaults(t *testing.T) {
	d := Default().Agent
	if d.PollInterval.D() != 2*time.Second || d.PollMaxInterval.D() != 15*time.Second || d.MaxWait.D() != 15*time.Minute ||
		d.HTTPTimeout.D() != 15*time.Second || d.MaxResponseBytes != 64<<10 {
		t.Fatalf("the defaults are not the documented ones: %+v", d)
	}
	for name, in := range map[string]string{
		"the shortest poll":     "[agent]\npoll_interval = \"100ms\"\n",
		"the longest poll":      "[agent]\npoll_interval = \"1m\"\npoll_max_interval = \"1m\"\n",
		"max equal to interval": "[agent]\npoll_interval = \"5s\"\npoll_max_interval = \"5s\"\n",
		"the longest max":       "[agent]\npoll_max_interval = \"10m\"\n",
		"the shortest wait":     "[agent]\nmax_wait = \"1s\"\n",
		"the longest wait":      "[agent]\nmax_wait = \"24h\"\n",
		"the shortest timeout":  "[agent]\nhttp_timeout = \"1s\"\n",
		"the longest timeout":   "[agent]\nhttp_timeout = \"5m\"\n",
		"the smallest answer":   "[agent]\nmax_response_bytes = 4096\n",
		"the largest answer":    "[agent]\nmax_response_bytes = 16777216\n",
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	// Each refusal names the setting, so that the owner knows which to change.
	for in, want := range map[string]string{
		"[agent]\npoll_interval = \"1ms\"\n":         "agent.poll_interval",
		"[agent]\npoll_max_interval = \"1ms\"\n":     "agent.poll_max_interval",
		"[agent]\nmax_wait = \"0s\"\n":               "agent.max_wait",
		"[agent]\nhttp_timeout = \"0s\"\n":           "agent.http_timeout",
		"[agent]\nmax_response_bytes = 1\n":          "agent.max_response_bytes",
		"[agent]\nno_such_setting = 1\n":             "no_such_setting",
		"[agent]\npoll_interval = \"two seconds\"\n": "duration",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want a message that names %q", in, err, want)
		}
	}
}
