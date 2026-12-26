package keys

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/comasz/q-coffer/internal/crypto"
	"rsc.io/qr"
)

// kitQRLevel is the error correction of the kit's QR code: high, because the
// kit is printed and kept for years, folded, in a safe. The code is bigger for
// it (41 modules a side for the key) and still easy to scan from a printed page.
const kitQRLevel = qr.H

// quietZone is the blank border round a QR code, in modules, which the standard
// asks to be at least four.
const quietZone = 4

// Kit is the recovery kit: the recovery key, as text and as a QR code, on one
// printable page, and what the owner needs to know to use it. It holds a private
// key until it is destroyed.
type Kit struct {
	key       []byte // the recovery identity as text, "AGE-SECRET-KEY-PQ-1..."
	recovery  crypto.Recipient
	owner     crypto.VerifyingKey
	audit     crypto.VerifyingKey // the server key that signs the audit log; zero when not given
	made      time.Time
	destroyed bool
}

// NewKit makes the kit for a recovery identity. owner is the owner's verifying
// key of the same vault: it is on the page so that a kit can be matched to its
// vault by the fingerprints, which hold nothing secret. The kit holds its own
// copy of the key text, so the identity can be destroyed.
func NewKit(recovery *crypto.Identity, owner crypto.VerifyingKey, made time.Time) (*Kit, error) {
	if recovery == nil || owner.IsZero() {
		return nil, errors.New("a recovery kit needs the recovery key and the owner's key")
	}
	key, err := recovery.Export()
	if err != nil {
		return nil, err
	}
	return &Kit{key: key, recovery: recovery.Recipient(), owner: owner, made: made.UTC()}, nil
}

// Destroy erases the kit's copy of the key.
func (k *Kit) Destroy() {
	if k != nil {
		clear(k.key)
		k.key = nil
		k.destroyed = true
	}
}

// RecoveryFingerprint and OwnerFingerprint are the short forms printed on the
// kit: the first 16 hex characters of the SHA-512 fingerprint of the recovery
// key's public half and of the owner's verifying key, in groups of four. They
// are how to tell, later, which vault a kit belongs to.
func (k *Kit) RecoveryFingerprint() string { return ShortFingerprint(k.recovery.Fingerprint()) }

// OwnerFingerprint is described with [Kit.RecoveryFingerprint].
func (k *Kit) OwnerFingerprint() string { return ShortFingerprint(k.owner.Fingerprint()) }

// SetAuditKey puts the server's audit-log key on the kit, as a fingerprint. The
// kit is kept on paper, away from the computer, so the fingerprint is an anchor
// that does not depend on the vault: `qcoffer audit verify` prints the fingerprint
// of the key it checked the log with, and a log checked with a key whose
// fingerprint is not the one on the paper was not signed by the server this vault
// was set up with. It must be set before the page is made. A zero key takes the
// line off the page.
func (k *Kit) SetAuditKey(key crypto.VerifyingKey) { k.audit = key }

// AuditFingerprint is the short fingerprint of the audit-log key set with
// [Kit.SetAuditKey], or "" when none was set.
func (k *Kit) AuditFingerprint() string {
	if k.audit.IsZero() {
		return ""
	}
	return ShortFingerprint(k.audit.Fingerprint())
}

// ShortFingerprint writes the first 16 characters of a hex fingerprint in groups
// of four ("a1b2 c3d4 e5f6 0718"). The empty fingerprint stays empty.
func ShortFingerprint(full string) string {
	if len(full) < 16 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 16; i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(full[i : i+4])
	}
	return b.String()
}

// Check says whether typed is the last n characters of the recovery key. The key
// is in capitals and its alphabet has no characters that look alike, so capitals
// or small letters and any spaces are accepted, and nothing else: not more
// characters, not fewer. It is how setup learns that the owner can read the kit
// they saved, before it keeps anything. A destroyed kit accepts nothing.
func (k *Kit) Check(typed string, n int) bool {
	if k == nil || k.destroyed || n < 1 || n > len(k.key) {
		return false
	}
	// Only ASCII is taken: letters of other alphabets that fold onto a letter of
	// the key when their case changes (a long s onto an s) are not the key.
	got := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		default:
			return r
		}
	}, typed)
	return got == string(k.key[len(k.key)-n:])
}

// HTML renders the kit as one printable page: no script, no link, no image file
// and nothing fetched from anywhere, so that it opens the same in any browser,
// years from now, with no network. The key is on it in clear, so the page is as
// secret as the key.
func (k *Kit) HTML() ([]byte, error) {
	if k == nil || k.destroyed || len(k.key) == 0 {
		return nil, errors.New("the recovery kit was already destroyed")
	}
	code, err := qr.Encode(string(k.key), kitQRLevel)
	if err != nil {
		return nil, fmt.Errorf("the QR code for the recovery kit could not be made: %w", err)
	}
	var buf bytes.Buffer
	err = kitTemplate.Execute(&buf, kitPage{
		Made:                k.made.Format("2 January 2006"),
		Key:                 string(k.key),
		QR:                  template.HTML(qrSVG(code)), //nolint:gosec // built from the modules of the code by qrSVG: numbers and fixed text only
		RecoveryFingerprint: k.RecoveryFingerprint(),
		OwnerFingerprint:    k.OwnerFingerprint(),
		AuditFingerprint:    k.AuditFingerprint(),
	})
	if err != nil {
		return nil, fmt.Errorf("the recovery kit could not be written: %w", err)
	}
	return buf.Bytes(), nil
}

// qrSVG draws a QR code as an SVG with a quiet zone: one path that holds a run
// of dark modules in each row, so the page stays small and prints sharp at any
// size. It holds numbers and fixed text only.
func qrSVG(code *qr.Code) string {
	var b strings.Builder
	n := code.Size + 2*quietZone
	// No xmlns: the page is HTML, where an inline svg needs none, and the page
	// holds no address of any kind.
	fmt.Fprintf(&b, `<svg viewBox="0 0 %d %d" role="img" aria-label="The recovery key as a QR code" shape-rendering="crispEdges">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; {
			if !code.Black(x, y) {
				x++
				continue
			}
			start := x
			for x < code.Size && code.Black(x, y) {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+quietZone, y+quietZone, x-start, x-start)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

type kitPage struct {
	Made                string
	Key                 string
	QR                  template.HTML
	RecoveryFingerprint string
	OwnerFingerprint    string
	AuditFingerprint    string // empty when the kit was made without the audit-log key
}

var kitTemplate = template.Must(template.New("kit").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>q-coffer recovery kit</title>
<style>
@page { size: A4; margin: 14mm; }
* { box-sizing: border-box; }
body { font: 11pt/1.45 system-ui, sans-serif; color: #000; background: #fff; max-width: 180mm; margin: 0 auto; padding: 8mm; }
h1 { font-size: 20pt; margin: 0 0 2mm; }
h2 { font-size: 12pt; margin: 6mm 0 1.5mm; }
p, ol, ul { margin: 0 0 2mm; }
.warn { border: 2px solid #000; padding: 3mm 4mm; margin: 4mm 0; font-weight: 600; }
.key { font: 600 11pt/1.5 ui-monospace, Menlo, Consolas, monospace; overflow-wrap: anywhere; word-break: break-all; border: 1px solid #000; padding: 3mm; margin: 2mm 0; }
.qr { width: 62mm; height: 62mm; margin: 2mm 0; }
.qr svg { width: 100%; height: 100%; display: block; }
.facts { font: 10pt/1.5 ui-monospace, Menlo, Consolas, monospace; }
code { font: 10pt ui-monospace, Menlo, Consolas, monospace; }
pre { font: 10pt/1.4 ui-monospace, Menlo, Consolas, monospace; border: 1px solid #888; padding: 2mm 3mm; margin: 1mm 0 2mm; white-space: pre-wrap; }
@media print { body { padding: 0; } }
</style>
</head>
<body>
<h1>q-coffer recovery kit</h1>
<p>Made on {{.Made}}.</p>
<p class="warn">Print this page and keep the paper offline, for example in a safe. Then delete the file you printed it from. Anyone who holds this page can read every secret in your vault, break-glass passwords included. Do not photograph it, email it or keep it in a cloud folder.</p>

<h2>Your recovery key</h2>
<div class="qr">{{.QR}}</div>
<p>The same key as text:</p>
<div class="key">{{.Key}}</div>
<p class="facts">Recovery key: {{.RecoveryFingerprint}}<br>Owner key: {{.OwnerFingerprint}}{{if .AuditFingerprint}}<br>Audit-log key: {{.AuditFingerprint}}{{end}}</p>
<p>The lines above are fingerprints. They hold nothing secret and tell you later which vault this kit belongs to.</p>
{{if .AuditFingerprint}}<p>The audit-log key is the server's: it signs every entry of the vault's activity log. When you check the log with <code>qcoffer audit verify</code>, it prints the fingerprint of the key it used. If that is not the fingerprint here, the key you gave is not the one this vault was set up with, so do not trust the result.</p>
{{end}}
<h2>What it is for</h2>
<p>If you lose your phone, your passkeys and the computer that holds your owner keys, this key still opens everything in your vault, break-glass items included. There is no back door: without this page, or a device that holds your keys, the data is gone.</p>
<p>It opens what was sealed to it. It does not sign you in, add agents or approve anything: to carry on, open your secrets as below and put them in a new vault.</p>

<h2>Opening your secrets without q-coffer</h2>
<p>Secrets are kept in the open age format, so the standard <code>age</code> tool (version 1.3 or newer, which can use post-quantum keys) opens an export.</p>
<ol>
<li>Type or scan the key above into a file called <code>recovery.key</code>. It is the one line that starts with <code>AGE-SECRET-KEY-PQ-1</code>.</li>
<li>Run: <pre>age -d -i recovery.key SECRET.age</pre></li>
</ol>
<p>Delete <code>recovery.key</code> when you are done.</p>
</body>
</html>
`))

// WriteKit writes the kit to a new file that only its owner can read, and never
// over a file that is there: a path that exists, whatever it is, is refused. The
// folder it goes in must exist. The kit holds the recovery key, so the file is
// as secret as the key: print it, then delete it.
func WriteKit(path string, k *Kit) error {
	page, err := k.HTML()
	if err != nil {
		return err
	}
	defer clear(page)
	// O_EXCL also refuses a link in this place, whatever it points at, so the key
	// can never be written through a link someone put there.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the path is chosen by the owner
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s exists already, so the recovery kit was not written there; give a path that is not used", path)
		}
		return fmt.Errorf("the recovery kit could not be written to %s: %w", path, err)
	}
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("the recovery kit could not be written to %s: %w", path, err)
	}
	if _, err := f.Write(page); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("the recovery kit could not be written to %s: %w", path, err)
	}
	if err := syncFolder(filepath.Dir(path)); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("the recovery kit could not be made durable in %s: %w", path, err)
	}
	return nil
}

// RemoveKit removes a kit file that WriteKit made, for a setup that did not
// finish. A missing file is not an error.
func RemoveKit(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s could not be removed: %w", path, err)
	}
	return nil
}
