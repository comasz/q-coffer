package settings

import (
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
		"short code":          "[pairing]\ncode_digits = 4\n",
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
