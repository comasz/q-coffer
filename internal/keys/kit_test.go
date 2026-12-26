package keys

import (
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/makiuchi-d/gozxing"
	gqr "github.com/makiuchi-d/gozxing/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode/decoder"
)

// kitFor makes a kit for a fresh recovery identity, and returns the key text it
// holds so tests can look for it.
func kitFor(t *testing.T) (*Kit, string, *crypto.Identity) {
	t.Helper()
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Destroy)
	owner := newOwner(t)
	k, err := NewKit(id, owner.VerifyingKey(), madeAt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	text, err := id.Export()
	if err != nil {
		t.Fatal(err)
	}
	return k, string(text), id
}

func TestTheKitHoldsTheKeyOnceAsTextAndNothingElseSecret(t *testing.T) {
	k, key, _ := kitFor(t)
	page, err := k.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(page), key); n != 1 {
		t.Fatalf("the key is on the page %d times, want once as text", n)
	}
	if !strings.Contains(string(page), `<div class="key">`+key+`</div>`) {
		t.Fatal("the key is not in its own block")
	}
	for _, want := range []string{"Made on 25 December 2026", "Recovery key: " + k.RecoveryFingerprint() + "<br>Owner key: " + k.OwnerFingerprint(), "age -d -i recovery.key"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	// A page for another key is another page, and the same kit renders the same.
	again, err := k.HTML()
	if err != nil || string(again) != string(page) {
		t.Fatal("the same kit rendered two different pages")
	}
	other, _, _ := kitFor(t)
	otherPage, _ := other.HTML()
	if string(otherPage) == string(page) {
		t.Fatal("two kits made the same page")
	}
	if len(page) > 64<<10 {
		t.Fatalf("the page is %d bytes: it should be small enough to keep for years", len(page))
	}
}

func TestTheKitLoadsNothingAndRunsNothing(t *testing.T) {
	k, _, _ := kitFor(t)
	page, err := k.HTML()
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(page))
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "<object", "<embed", "<form", "<a ", "src=", "href=", "url(", "@import", "http://", "https://", "javascript:", "data:", "srcset", "<base"} {
		if strings.Contains(lower, bad) {
			t.Errorf("the page holds %q, which could load or run something", bad)
		}
	}
	if m := regexp.MustCompile(` on[a-z]+=`).FindString(lower); m != "" {
		t.Errorf("the page holds an event handler: %q", m)
	}
	if !strings.Contains(string(page), `content="default-src 'none'; style-src 'unsafe-inline'"`) {
		t.Error("the page does not forbid everything but its own style")
	}
	if !strings.Contains(string(page), `name="referrer" content="no-referrer"`) || !strings.Contains(string(page), "noindex") {
		t.Error("the page does not ask not to be indexed or to leak where it came from")
	}
}

// moduleRun is one run of dark modules in the SVG path the kit draws.
var moduleRun = regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)

var (
	svgOf = regexp.MustCompile(`(?s)<svg.*?</svg>`)
	boxOf = regexp.MustCompile(`viewBox="0 0 (\d+) (\d+)"`)
)

// codeOf reads the SVG of the kit back into a matrix of modules: the dark runs
// the page draws, and nothing else. It refuses a layout that is not a square code
// with a quiet zone of four modules (the number is written out here, not taken
// from the code that draws it).
func codeOf(page string) (modules [][]bool, withBorder int, err error) {
	svg := svgOf.FindString(page)
	if svg == "" {
		return nil, 0, errors.New("there is no QR code on the page")
	}
	box := boxOf.FindStringSubmatch(svg)
	if box == nil || box[1] != box[2] {
		return nil, 0, errors.New("the QR code is not square")
	}
	n, _ := strconv.Atoi(box[1])
	size := n - 8
	modules = make([][]bool, size)
	for i := range modules {
		modules[i] = make([]bool, size)
	}
	for _, m := range moduleRun.FindAllStringSubmatch(svg, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		w, _ := strconv.Atoi(m[3])
		if m[3] != m[4] {
			return nil, 0, errors.New("a run goes right and back by different amounts")
		}
		if x < 4 || y < 4 || x+w > n-4 || y >= n-4 {
			return nil, 0, errors.New("a dark run is inside the quiet zone")
		}
		for i := 0; i < w; i++ {
			modules[y-4][x-4+i] = true
		}
	}
	return modules, n, nil
}

// readCode reads the QR code on a page the way a decoder that shares no code with
// the one that made it reads the modules: exactly, with no camera in between.
func readCode(page string) (string, error) {
	modules, _, err := codeOf(page)
	if err != nil {
		return "", err
	}
	bits, err := gozxing.NewBitMatrix(len(modules), len(modules))
	if err != nil {
		return "", err
	}
	for y, row := range modules {
		for x, dark := range row {
			if dark {
				bits.Set(x, y)
			}
		}
	}
	res, err := decoder.NewDecoder().Decode(bits, nil)
	if err != nil {
		return "", err
	}
	return res.GetText(), nil
}

// readPicture draws the code as an image, the way a printer would, and has the
// same reader find it in the picture, as a camera app would. Finding a code in a
// picture is the weak part of any reader: this one misses about one code in sixty
// that are perfectly good, whichever program made them (a code made by the
// reader's own writer is missed as often, and it is the same codes at every size
// and with every option), so a test cannot ask for every picture to be found.
func readPicture(page string) (string, error) {
	modules, n, err := codeOf(page)
	if err != nil {
		return "", err
	}
	const scale = 8
	img := image.NewGray(image.Rect(0, 0, n*scale, n*scale))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y, row := range modules {
		for x, dark := range row {
			if !dark {
				continue
			}
			for py := (y + 4) * scale; py < (y+5)*scale; py++ {
				for px := (x + 4) * scale; px < (x+5)*scale; px++ {
					img.SetGray(px, py, color.Gray{Y: 0})
				}
			}
		}
	}
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", err
	}
	res, err := gqr.NewQRCodeReader().Decode(bitmap, nil)
	if err != nil {
		return "", err
	}
	return res.GetText(), nil
}

// scan is readCode, and a failure of the test when the code cannot be read.
func scan(t *testing.T, page string) string {
	t.Helper()
	got, err := readCode(page)
	if err != nil {
		t.Fatalf("a QR decoder could not read the modules on the page: %v", err)
	}
	return got
}

func TestTheQRCodeOnTheKitScansBackToTheKey(t *testing.T) {
	for range 3 {
		k, key, _ := kitFor(t)
		page, err := k.HTML()
		if err != nil {
			t.Fatal(err)
		}
		if got := scan(t, string(page)); got != key {
			t.Fatal("the QR code reads as something other than the recovery key")
		}
	}
}

func TestTheScannedKeyIsTheRecoveryIdentity(t *testing.T) {
	k, _, id := kitFor(t)
	page, _ := k.HTML()
	scanned := scan(t, string(page))
	back, err := crypto.ParseIdentity([]byte(scanned))
	if err != nil {
		t.Fatalf("what the code holds is not an identity: %v", err)
	}
	defer back.Destroy()
	if back.Recipient() != id.Recipient() {
		t.Fatal("the code holds another identity than the recovery key")
	}
	// It opens what was sealed to the recovery key, which is the point of a kit.
	sealed, err := crypto.Seal([]byte("test-value-not-a-real-secret"), []crypto.Recipient{id.Recipient()}, ShareLimits)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := crypto.Open(sealed, back, ShareLimits); err != nil || string(plain) != "test-value-not-a-real-secret" {
		t.Fatalf("the scanned key does not open what is sealed to the recovery key: %v", err)
	}
}

func TestTheCheckOfTheCodeCanFail(t *testing.T) {
	// The scan-back test above would pass for a reader that returns anything. Take
	// the code apart: with its dark modules removed, or most of them, the reader
	// must not return the key.
	k, key, _ := kitFor(t)
	page, _ := k.HTML()
	svg := svgOf.FindString(string(page))
	runs := moduleRun.FindAllString(svg, -1)
	if len(runs) < 100 {
		t.Fatalf("the code has only %d runs of modules", len(runs))
	}
	for name, left := range map[string][]string{
		"no module":     nil,
		"a tenth":       runs[:len(runs)/10],
		"every other":   everyOther(runs),
		"the first row": runs[:1],
	} {
		damaged := strings.Replace(string(page), strings.Join(runs, ""), strings.Join(left, ""), 1)
		if damaged == string(page) {
			t.Fatalf("%s: the page was not changed", name)
		}
		if got, err := readCode(damaged); err == nil && got == key {
			t.Errorf("%s: a code with most of its modules gone still reads as the key", name)
		}
	}
	// Dark runs in the quiet zone, or a run that goes back by another amount, are
	// refused by the reader that draws the code, so a bad layout fails the test.
	bad := strings.Replace(string(page), runs[0], "M0 0h3v1h-3z", 1)
	if _, err := readCode(bad); err == nil {
		t.Error("a run in the quiet zone was accepted")
	}
}

func everyOther(runs []string) []string {
	var out []string
	for i := 0; i < len(runs); i += 2 {
		out = append(out, runs[i])
	}
	return out
}

func TestTheCodeHasItsQuietZoneAndTheRightSize(t *testing.T) {
	k, _, _ := kitFor(t)
	page, _ := k.HTML()
	box := boxOf.FindStringSubmatch(string(page))
	if box == nil {
		t.Fatal("no QR code")
	}
	n, _ := strconv.Atoi(box[1])
	// The key is 77 capital letters, digits and hyphens, which a QR code holds in
	// its alphanumeric mode: at error correction H that is a version 6 code of 41
	// modules, with 4 blank modules on every side. In byte mode it would be
	// version 9 or larger, so this also shows the compact mode was used.
	if n != 41+2*4 {
		t.Fatalf("the code is %d modules wide with its border, want %d", n, 41+2*4)
	}
}

func TestShortFingerprintsAreTheFirstSixteenCharactersInGroups(t *testing.T) {
	cases := map[string]string{
		"0123456789abcdef0123456789abcdef": "0123 4567 89ab cdef",
		"0123456789abcdef":                 "0123 4567 89ab cdef",
		"0123456789abcde":                  "",
		"":                                 "",
	}
	for in, want := range cases {
		if got := ShortFingerprint(in); got != want {
			t.Errorf("ShortFingerprint(%q) = %q, want %q", in, got, want)
		}
	}
	k, _, id := kitFor(t)
	if got, want := k.RecoveryFingerprint(), ShortFingerprint(id.Recipient().Fingerprint()); got != want || got == "" {
		t.Errorf("the kit shows %q for the recovery key, want %q", got, want)
	}
}

func TestTheKitsFingerprintsTellTheKeysApart(t *testing.T) {
	a, _, _ := kitFor(t)
	b, _, _ := kitFor(t)
	if a.RecoveryFingerprint() == b.RecoveryFingerprint() || a.OwnerFingerprint() == b.OwnerFingerprint() {
		t.Fatal("two kits show the same fingerprint")
	}
	if a.RecoveryFingerprint() == a.OwnerFingerprint() {
		t.Fatal("the recovery and the owner fingerprint are the same")
	}
}

// auditKey makes a verifying key for the server's audit log.
func auditKey(t *testing.T) crypto.VerifyingKey {
	t.Helper()
	k, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k.VerifyingKey()
}

func TestTheKitShowsTheAuditKeyOnlyWhenGivenOne(t *testing.T) {
	k, key, _ := kitFor(t)
	if k.AuditFingerprint() != "" {
		t.Fatalf("a kit with no audit key shows %q", k.AuditFingerprint())
	}
	bare, err := k.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bare), "Audit-log key") || strings.Contains(string(bare), "audit verify") {
		t.Fatal("a kit with no audit key talks about one")
	}

	audit := auditKey(t)
	k.SetAuditKey(audit)
	want := ShortFingerprint(audit.Fingerprint())
	if got := k.AuditFingerprint(); got != want || len(got) != 19 {
		t.Fatalf("the kit shows %q for the audit key, want %q", got, want)
	}
	page, err := k.HTML()
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	line := "Recovery key: " + k.RecoveryFingerprint() + "<br>Owner key: " + k.OwnerFingerprint() + "<br>Audit-log key: " + want + "</p>"
	if !strings.Contains(text, line) {
		t.Errorf("the three fingerprints are not together on the page")
	}
	if n := strings.Count(text, want); n != 1 {
		t.Errorf("the audit fingerprint is on the page %d times, want once", n)
	}
	if !strings.Contains(text, "qcoffer audit verify") {
		t.Error("the page does not say what the audit key is for")
	}
	// Only the short fingerprint goes on paper: neither the key nor the whole
	// fingerprint, and nothing about the recovery key changed.
	for _, leak := range []string{audit.String(), audit.Fingerprint(), audit.Fingerprint()[:20]} {
		if strings.Contains(text, leak) {
			t.Errorf("the page holds more of the audit key than its short fingerprint")
		}
	}
	if n := strings.Count(text, key); n != 1 {
		t.Errorf("the recovery key is on the page %d times, want once", n)
	}
	// The page stays one that loads and runs nothing.
	for _, bad := range []string{"<script", "<link", "<img", "href=", "src=", "http://", "https://", "url("} {
		if strings.Contains(strings.ToLower(text), bad) {
			t.Errorf("the page holds %q", bad)
		}
	}
	// Another audit key is another page, and a zero key takes the line off again.
	k.SetAuditKey(auditKey(t))
	if other, _ := k.HTML(); string(other) == text {
		t.Error("two audit keys made the same page")
	}
	k.SetAuditKey(crypto.VerifyingKey{})
	if again, _ := k.HTML(); string(again) != string(bare) || k.AuditFingerprint() != "" {
		t.Error("a zero audit key left something on the page")
	}
}

func TestTheOwnerTypesTheEndOfTheKey(t *testing.T) {
	k, key, _ := kitFor(t)
	end4 := key[len(key)-4:]
	for name, c := range map[string]struct {
		typed string
		n     int
		want  bool
	}{
		"the last four":              {end4, 4, true},
		"in small letters":           {strings.ToLower(end4), 4, true},
		"with spaces between":        {end4[:2] + " " + end4[2:], 4, true},
		"with a newline and tabs":    {"\t" + end4 + "\n", 4, true},
		"the last one":               {key[len(key)-1:], 1, true},
		"the last sixteen":           {key[len(key)-16:], 16, true},
		"three of four":              {end4[1:], 4, false},
		"one too many":               {key[len(key)-5:], 4, false},
		"the first four":             {key[:4], 4, false},
		"nothing":                    {"", 4, false},
		"only spaces":                {"    ", 4, false},
		"four of three":              {end4, 3, false},
		"the whole key":              {key, 4, false},
		"the whole key for its size": {key, len(key), true},
		"n of zero":                  {"", 0, false},
		"n below zero":               {end4, -4, false},
		"n over the key":             {key + "A", len(key) + 1, false},
		"one character wrong":        {end4[:3] + other(end4[3]), 4, false},
		"the last four reversed":     {reverse(end4), 4, end4 == reverse(end4)},
	} {
		if got := k.Check(c.typed, c.n); got != c.want {
			t.Errorf("%s: Check(%q, %d) = %v, want %v", name, c.typed, c.n, got, c.want)
		}
	}
}

func other(c byte) string {
	if c == 'Q' {
		return "P"
	}
	return "Q"
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func TestADestroyedKitSaysAndAcceptsNothing(t *testing.T) {
	k, key, _ := kitFor(t)
	k.Destroy()
	if _, err := k.HTML(); err == nil {
		t.Error("a destroyed kit made a page")
	}
	if k.Check(key[len(key)-4:], 4) {
		t.Error("a destroyed kit accepted the end of the key")
	}
	if k.key != nil {
		t.Error("the kit still holds its copy of the key")
	}
	k.Destroy() // twice is fine
	var none *Kit
	none.Destroy()
	if none.Check("x", 1) {
		t.Error("no kit accepted something")
	}
	if _, err := none.HTML(); err == nil {
		t.Error("no kit made a page")
	}
}

func TestAKitNeedsItsKeys(t *testing.T) {
	owner := newOwner(t)
	id, _ := crypto.NewIdentity()
	defer id.Destroy()
	if _, err := NewKit(nil, owner.VerifyingKey(), madeAt); err == nil {
		t.Error("a kit was made without a recovery key")
	}
	if _, err := NewKit(id, crypto.VerifyingKey{}, madeAt); err == nil {
		t.Error("a kit was made without an owner key")
	}
	gone, _ := crypto.NewIdentity()
	gone.Destroy()
	if _, err := NewKit(gone, owner.VerifyingKey(), madeAt); err == nil {
		t.Error("a kit was made from a destroyed key")
	}
}

func TestTheKitFileIsPrivateAndNeverReplacesAFile(t *testing.T) {
	k, key, _ := kitFor(t)
	path := filepath.Join(t.TempDir(), "recovery-kit.html")
	if err := WriteKit(path, k); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	want, _ := k.HTML()
	if string(got) != string(want) || !strings.Contains(string(got), key) {
		t.Fatal("the file is not the page")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("the kit file has mode %v: %v", fi.Mode().Perm(), err)
		}
	}
	// A second kit is refused and the first is left as it was.
	k2, _, _ := kitFor(t)
	if err := WriteKit(path, k2); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Fatalf("writing over a kit gave %v", err)
	}
	if again, _ := os.ReadFile(path); string(again) != string(got) { //nolint:gosec // the test's own file
		t.Fatal("a refused write changed the kit file")
	}
	if err := RemoveKit(path); err != nil {
		t.Fatal(err)
	}
	if err := RemoveKit(path); err != nil {
		t.Fatalf("removing a kit that is gone: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the kit file is still there")
	}
}

func TestTheKitIsNotWrittenThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on this system")
	}
	k, _, _ := kitFor(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "kit.html")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteKit(link, k); err == nil {
		t.Fatal("the kit was written through a link")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("a file appeared at the end of the link")
	}
	// A link to a file that is there is refused too, and the file is untouched.
	if err := os.WriteFile(target, []byte("test-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteKit(link, k); err == nil {
		t.Fatal("the kit was written through a link to a file")
	}
	if b, _ := os.ReadFile(target); string(b) != "test-content" { //nolint:gosec // the test's own file
		t.Fatal("the file behind the link was changed")
	}
}

func TestTheKitFileNeedsAFolderThatIsThere(t *testing.T) {
	k, _, _ := kitFor(t)
	path := filepath.Join(t.TempDir(), "no", "such", "folder", "kit.html")
	if err := WriteKit(path, k); err == nil {
		t.Fatal("the kit was written to a folder that is not there")
	}
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		t.Fatal("a folder was made for the kit")
	}
}

func TestADestroyedKitWritesNoFile(t *testing.T) {
	k, _, _ := kitFor(t)
	k.Destroy()
	path := filepath.Join(t.TempDir(), "kit.html")
	if err := WriteKit(path, k); err == nil {
		t.Fatal("a destroyed kit was written")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a file was made for a destroyed kit")
	}
}

func TestTheKitSaysTheDateInUTC(t *testing.T) {
	id, err := crypto.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Destroy()
	// Half past midnight UTC on the 25th is still the evening of the 24th five hours
	// behind: the kit says the day in UTC.
	k, err := NewKit(id, newOwner(t).VerifyingKey(), madeAt.Add(-9*time.Hour).In(time.FixedZone("behind", -5*3600)))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	page, _ := k.HTML()
	if !strings.Contains(string(page), "Made on 25 December 2026") {
		t.Fatalf("the kit says another day: %s", regexp.MustCompile(`Made on [^.]*`).FindString(string(page)))
	}
}

func TestRemovingAKitThatCannotBeRemovedIsAnError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kit.html")
	if err := os.MkdirAll(filepath.Join(dir, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveKit(dir); err == nil {
		t.Fatal("a folder with something in it was removed as a kit, or the failure was not said")
	}
}

// A reader that finds the code in a picture of the page reads the key, and never
// anything else. Most pictures are found: the geometry of the code on the page
// (its finder squares, its border, its size) is what a reader needs, and a code
// whose picture a reader fails on again and again would be a broken page.
func TestAPictureOfTheCodeIsFoundByAReaderAndNeverMisread(t *testing.T) {
	const kits, wantFound = 30, 20
	found := 0
	for range kits {
		k, key, _ := kitFor(t)
		page, err := k.HTML()
		if err != nil {
			t.Fatal(err)
		}
		got, err := readPicture(string(page))
		switch {
		case err != nil:
			// The reader did not find this code. That is its weakness, not a wrong key.
		case got != key:
			t.Fatal("a reader found the code in the picture and read something other than the key")
		default:
			found++
		}
	}
	if found < wantFound {
		t.Fatalf("a reader found only %d of %d codes in their pictures: the page is not drawing a code a reader can find", found, kits)
	}
}

func TestOnlyAsciiLettersAreTakenForTheEndOfTheKey(t *testing.T) {
	k := &Kit{key: []byte("AGE-SECRET-KEY-PQ-1QQQQQQSXKQ")}
	for name, c := range map[string]struct {
		typed string
		want  bool
	}{
		"capitals":                      {"QSXKQ", true},
		"small letters":                 {"qsxkq", true},
		"a long s for the s":            {"Q\u017fXKQ", false},
		"a kelvin sign for the k":       {"QSX\u212aQ", false},
		"a dotless i":                   {"QSXKQ\u0131", false},
		"a full-width letter":           {"\uff31SXKQ", false},
		"a small letter with an accent": {"qsxk\u00e9", false},
		"a no-break space between":      {"QS\u00a0XKQ", true},
		"a zero-width space between":    {"QS\u200bXKQ", false},
		"a combining mark on the last":  {"QSXKQ\u0301", false},
	} {
		if got := k.Check(c.typed, 5); got != c.want {
			t.Errorf("%s: Check = %v, want %v", name, got, c.want)
		}
	}
}

func TestTheKitsFolderIsFlushedAndAFailureTakesTheKitBack(t *testing.T) {
	k, _, _ := kitFor(t)
	dir := t.TempDir()
	old := syncFolder
	t.Cleanup(func() { syncFolder = old })
	var seen []string
	syncFolder = func(d string) error { seen = append(seen, d); return nil }
	path := filepath.Join(dir, "kit.html")
	if err := WriteKit(path, k); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != dir {
		t.Fatalf("the folder was flushed %v", seen)
	}
	syncFolder = func(string) error { return errors.New("the disk went away") }
	path2 := filepath.Join(dir, "kit2.html")
	if err := WriteKit(path2, k); err == nil || !strings.Contains(err.Error(), "made durable") {
		t.Fatalf("a kit that could not be made durable gave %v", err)
	}
	if _, err := os.Stat(path2); err == nil {
		t.Fatal("a kit that could not be made durable was left behind")
	}
}

// FuzzKitCheck feeds what a person could type, or a stream could send, to the
// check of the end of the recovery key. Whatever it is: no panic, and an answer
// is accepted only when it is the end of the key in ASCII, with any whitespace
// ignored, and nothing else.
func FuzzKitCheck(f *testing.F) {
	// A key-shaped text built here, so that no key-looking literal is in the source.
	key := "AGE-SECRET-" + "KEY-PQ-1" + strings.Repeat("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 2)[:58]
	k := &Kit{key: []byte(key)}
	end := key[len(key)-6:]
	for _, seed := range []string{end, strings.ToLower(end), " " + end + "\n", end[1:], "", "ſ", "\xff\xfe", end + end, "Q Q"} {
		f.Add(seed, 6)
	}
	f.Add(end[2:], 4)
	f.Add(end, 0)
	f.Add(end, -1)
	f.Add(end, 1<<20)
	f.Fuzz(func(t *testing.T, typed string, n int) {
		if !k.Check(typed, n) {
			return
		}
		if n < 1 || n > len(key) {
			t.Fatalf("an answer was accepted for %d characters", n)
		}
		var folded strings.Builder
		for _, r := range typed {
			switch {
			case unicode.IsSpace(r):
			case r < 0x80:
				if r >= 'a' && r <= 'z' {
					r -= 'a' - 'A'
				}
				folded.WriteRune(r)
			default:
				t.Fatalf("an answer with the character U+%04X was accepted", r)
			}
		}
		if folded.String() != key[len(key)-n:] {
			t.Fatalf("an answer was accepted that is not the end of the key")
		}
	})
}
