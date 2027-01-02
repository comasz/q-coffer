package agentclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/privatefs"
	"github.com/comasz/q-coffer/internal/server/servertest"
)

func newOwnerKey(t testing.TB) crypto.VerifyingKey {
	t.Helper()
	k, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k.VerifyingKey()
}

// aPaired is a state that could be kept, with a certificate of its own.
func aPaired(t *testing.T) Paired {
	t.Helper()
	return Paired{
		KeyID:       KeyID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		ApprovedAt:  1_800_000_000,
		Owner:       newOwnerKey(t),
		Address:     "https://127.0.0.1:8443",
		Certificate: servertest.PEM(servertest.Certificate(t)),
	}
}

func aRequest() Request {
	r := Request{Time: 1_800_000_000, Label: "Claude Code on a test laptop"}
	for i := range r.Nonce {
		r.Nonce[i] = byte(i + 1)
	}
	return r
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "agent"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func noModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("this system has no file modes to check")
	}
}

// The request file, rebuilt from the description and not from the code.
func TestTheRequestFileIsExactlyWhatTheFormatSays(t *testing.T) {
	r := aRequest()
	got, err := marshalRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{1, 1}
	want = binary.BigEndian.AppendUint64(want, 1_800_000_000)
	want = append(want, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
	want = append(want, byte(len(r.Label))) //nolint:gosec // a label of a few bytes
	want = append(want, r.Label...)
	if !bytes.Equal(got, want) {
		t.Fatalf("% x\nwant\n% x", got, want)
	}
	back, err := parseRequest(got)
	if err != nil || back != r {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestARequestThatIsNotWholeIsNotWritten(t *testing.T) {
	for name, mutate := range map[string]func(*Request){
		"no time":       func(r *Request) { r.Time = 0 },
		"a negative":    func(r *Request) { r.Time = -5 },
		"a zero nonce":  func(r *Request) { r.Nonce = [crypto.PairingNonceSize]byte{} },
		"no label":      func(r *Request) { r.Label = "" },
		"a long label":  func(r *Request) { r.Label = strings.Repeat("a", 65) },
		"a control":     func(r *Request) { r.Label = "test\x1b[31m" },
		"a line break":  func(r *Request) { r.Label = "test\nagent" },
		"space at ends": func(r *Request) { r.Label = " test " },
	} {
		r := aRequest()
		mutate(&r)
		if b, err := marshalRequest(r); err == nil {
			t.Errorf("%s: written as % x", name, b)
		}
	}
}

func TestEveryDamageToARequestFileIsRefused(t *testing.T) {
	good, err := marshalRequest(aRequest())
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := parseRequest(good[:n]); err == nil {
			t.Errorf("a file cut to %d bytes was read", n)
		}
	}
	if _, err := parseRequest(append(bytes.Clone(good), 0)); err == nil {
		t.Error("a file with a byte more was read")
	}
	for i := range good {
		for bit := 0; bit < 8; bit++ {
			b := bytes.Clone(good)
			b[i] ^= 1 << bit
			got, err := parseRequest(b)
			if err != nil {
				continue
			}
			// A flipped bit in the time, a nonce or a letter of the label is another
			// request, which is whole: it must read as exactly what it writes.
			if again, err := marshalRequest(got); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("byte %d bit %d was read as something that is not what it writes", i, bit)
			}
		}
	}
	for name, edit := range map[string]func([]byte){
		"the kind of the paired file": func(b []byte) { b[1] = 2 },
		"kind 0":                      func(b []byte) { b[1] = 0 },
		"a zero time":                 func(b []byte) { clear(b[2:10]) },
		"a huge time":                 func(b []byte) { b[2] = 0xff },
		"a zero nonce":                func(b []byte) { clear(b[10:26]) },
		"a label of zero bytes":       func(b []byte) { b[26] = 0 },
	} {
		b := bytes.Clone(good)
		edit(b)
		if _, err := parseRequest(b); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	b := bytes.Clone(good)
	b[0] = 2
	if _, err := parseRequest(b); err == nil {
		t.Errorf("a later format was read")
	}
}

func TestThePairedFileIsExactlyWhatTheFormatSays(t *testing.T) {
	p := aPaired(t)
	got, err := marshalPaired(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{1, 2}
	want = append(want, p.KeyID[:]...)
	want = binary.BigEndian.AppendUint64(want, uint64(p.ApprovedAt)) //nolint:gosec // a positive test time
	want = append(want, p.Owner.Bytes()...)
	want = binary.BigEndian.AppendUint16(want, uint16(len(p.Address))) //nolint:gosec // a short test address
	want = append(want, p.Address...)
	want = binary.BigEndian.AppendUint16(want, uint16(len(p.Certificate))) //nolint:gosec // a certificate of a few KB
	want = append(want, p.Certificate...)
	if !bytes.Equal(got, want) {
		t.Fatal("the file is not what the format says")
	}
	back, err := parsePaired(got)
	if err != nil {
		t.Fatal(err)
	}
	if back.KeyID != p.KeyID || back.ApprovedAt != p.ApprovedAt || back.Owner != p.Owner || back.Address != p.Address || !bytes.Equal(back.Certificate, p.Certificate) {
		t.Fatal("what was read is not what was written")
	}
}

func TestAPairedStateThatIsNotWholeIsNotWritten(t *testing.T) {
	other := servertest.PEM(servertest.Certificate(t))
	for name, mutate := range map[string]func(*Paired){
		"no key id":             func(p *Paired) { p.KeyID = KeyID{} },
		"no time":               func(p *Paired) { p.ApprovedAt = 0 },
		"no owner":              func(p *Paired) { p.Owner = crypto.VerifyingKey{} },
		"no address":            func(p *Paired) { p.Address = "" },
		"an address not normal": func(p *Paired) { p.Address = "https://LOCALHOST:8443" },
		"a plain address":       func(p *Paired) { p.Address = "http://127.0.0.1:8443" },
		"no certificate":        func(p *Paired) { p.Certificate = nil },
		"a certificate that is not": func(p *Paired) {
			p.Certificate = []byte("test-not-a-certificate")
		},
		"two certificates": func(p *Paired) { p.Certificate = append(bytes.Clone(p.Certificate), other...) },
		"a certificate and more": func(p *Paired) {
			p.Certificate = append(bytes.Clone(p.Certificate), "test-more\n"...)
		},
		"a huge certificate": func(p *Paired) { p.Certificate = bytes.Repeat([]byte("A"), maxCertificate+1) },
	} {
		p := aPaired(t)
		mutate(&p)
		if b, err := marshalPaired(p); err == nil {
			t.Errorf("%s: written (%d bytes)", name, len(b))
		}
	}
}

func TestEveryDamageToAPairedFileIsRefusedOrReadAsExactlyWhatItWrites(t *testing.T) {
	good, err := marshalPaired(aPaired(t))
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n += 1 + n/40 {
		if _, err := parsePaired(good[:n]); err == nil {
			t.Fatalf("a file cut to %d bytes was read", n)
		}
	}
	if _, err := parsePaired(good[:len(good)-1]); err == nil {
		t.Error("a file cut by a byte was read")
	}
	if _, err := parsePaired(append(bytes.Clone(good), 0)); err == nil {
		t.Error("a file with a byte more was read")
	}
	// Every bit of the part before the address and certificate, and a sample of the
	// rest (the certificate is 7 KB of base64).
	for i := range good {
		if i > 2200 && i%97 != 0 {
			continue
		}
		for bit := 0; bit < 8; bit++ {
			b := bytes.Clone(good)
			b[i] ^= 1 << bit
			got, err := parsePaired(b)
			if err != nil {
				continue
			}
			if again, err := marshalPaired(got); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("byte %d bit %d was read as something that is not what it writes", i, bit)
			}
		}
	}
	b := bytes.Clone(good)
	b[0] = 9
	if _, err := parsePaired(b); err == nil {
		t.Errorf("a later format was read")
	}
	b = bytes.Clone(good)
	b[1] = 1
	if _, err := parsePaired(b); err == nil {
		t.Error("the kind of the request file was read as a paired file")
	}
}

func TestAddressesAreKeptInTheirOneFormAndNothingElse(t *testing.T) {
	for in, want := range map[string]string{
		"https://127.0.0.1:8443":          "https://127.0.0.1:8443",
		"https://LOCALHOST:8443":          "https://localhost:8443",
		"https://vault.example.com":       "https://vault.example.com",
		"https://vault.example.com/":      "https://vault.example.com",
		"https://Vault.Example.COM:443":   "https://vault.example.com:443",
		"https://[::1]:8443":              "https://[::1]:8443",
		"https://[2001:DB8::1]:8443":      "https://[2001:db8::1]:8443",
		"https://192.0.2.7:65535":         "https://192.0.2.7:65535",
		"https://a-b.example.com:1":       "https://a-b.example.com:1",
		"https://xn--bcher-kva.example/":  "https://xn--bcher-kva.example",
		"https://vault.example.com:00443": "", // a port is a plain number
	} {
		got, err := NormalizeAddress(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q was taken as %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
		if again, err := NormalizeAddress(got); err != nil || again != got {
			t.Errorf("%q is not its own normal form: %q, %v", got, again, err)
		}
	}
	for _, in := range []string{
		"", " ", "vault.example.com", "//vault.example.com", "http://vault.example.com", "HTTP://vault.example.com",
		"ftp://vault.example.com", "https://", "https:///path", "https://:8443", "https://vault.example.com:",
		"https://vault.example.com:0", "https://vault.example.com:65536", "https://vault.example.com:-1", "https://vault.example.com:80a",
		"https://user@vault.example.com", "https://user:test-password@vault.example.com", "https://vault.example.com/path",
		"https://vault.example.com//", "https://vault.example.com/?", "https://vault.example.com?x=1", "https://vault.example.com#x",
		"https://vault.example.com/#", "https://vault example.com", "https://vault.example.com\n", " https://vault.example.com",
		"https://vault.example.com ", "https://vault\t.example.com", "https://vault.example.com\x00", "https://b\u00fccher.example",
		"https://vault.example.com:8443:8443", "https://[::1", "https://::1", "https://vault.example.com%2f", "https://va%75lt.example.com",
		"https:vault.example.com", "https:/vault.example.com", "https://vault_example.com", "https://vault.example.com;x",
		strings.Repeat("a", 400), "https://" + strings.Repeat("a", 400),
	} {
		if got, err := NormalizeAddress(in); err == nil {
			t.Errorf("%q was taken as %q", in, got)
		}
	}
}

func TestTheStoreKeepsWhatItIsGivenAndOnlyOnce(t *testing.T) {
	noModes(t)
	s := newStore(t)
	if _, ok, err := s.Paired(); ok || err != nil {
		t.Fatalf("a new folder is paired: %v %v", ok, err)
	}
	if _, ok, err := s.Pending(); ok || err != nil {
		t.Fatalf("a new folder has a request: %v %v", ok, err)
	}
	r := aRequest()
	if err := s.SavePending(r); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.Pending(); err != nil || !ok || got != r {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if err := s.SavePending(aRequest()); !errors.Is(err, ErrRequestPending) {
		t.Fatalf("a second request: %v", err)
	}
	p := aPaired(t)
	if err := s.SavePaired(p); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Paired()
	if err != nil || !ok || got.KeyID != p.KeyID || got.Owner != p.Owner || got.Address != p.Address {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if err := s.SavePaired(aPaired(t)); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatalf("a second pairing: %v", err)
	}
	// The first is still what is kept.
	if got, _, _ := s.Paired(); got.Owner != p.Owner {
		t.Fatal("a second pairing replaced the first")
	}
	if names := dirNames(t, s.dir); !slices.Equal(names, []string{PairedFile, RequestFile}) {
		t.Fatalf("the folder holds %v", names)
	}
	if err := s.ClearPending(); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Pending(); ok || err != nil {
		t.Fatalf("after clearing: %v %v", ok, err)
	}
	if err := s.ClearPending(); err != nil {
		t.Fatalf("clearing what is not there: %v", err)
	}
	if got, ok, _ := s.Paired(); !ok || got.Owner != p.Owner {
		t.Fatal("clearing the request touched what the agent is paired with")
	}
}

// A file is private from the moment it is there: this looks at it before anything
// has read it, because reading tightens a loose file and would hide the mistake.
func TestFilesAreWrittenPrivateFromTheStart(t *testing.T) {
	noModes(t)
	s := newStore(t)
	if err := s.SavePending(aRequest()); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePaired(aPaired(t)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{PairedFile, RequestFile} {
		info, err := os.Stat(filepath.Join(s.dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
	if info, err := os.Stat(s.dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the folder: %v %v", info, err)
	}
}

func TestADamagedRequestFileIsRefusedAndNamedAndNotReplaced(t *testing.T) {
	s := newStore(t)
	path := filepath.Join(s.dir, RequestFile)
	for name, content := range map[string][]byte{
		"text":                   []byte("test-not-a-request"),
		"nothing":                {},
		"the paired file's kind": {1, 2, 3, 4},
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		_, ok, err := s.Pending()
		if ok || err == nil || !strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "test-not-a-request") {
			t.Fatalf("%s: %v %v", name, ok, err)
		}
		if err := s.SavePending(aRequest()); !errors.Is(err, ErrRequestPending) {
			t.Fatalf("%s: damage was written over: %v", name, err)
		}
	}
}

func TestAFileThatCannotBeForgottenIsSaidAndAForgetFlushesTheFolder(t *testing.T) {
	s := newStore(t)
	path := filepath.Join(s.dir, RequestFile)
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearPending(); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("a request that cannot be removed: %v", err)
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePending(aRequest()); err != nil {
		t.Fatal(err)
	}
	old := syncFolder
	t.Cleanup(func() { syncFolder = old })
	var flushed []string
	syncFolder = func(dir string) error { flushed = append(flushed, dir); return nil }
	if err := s.ClearPending(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(flushed, []string{s.dir}) {
		t.Fatalf("the folder was flushed %v", flushed)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the file is still there")
	}
	boom := errors.New("the disk went away")
	syncFolder = func(string) error { return boom }
	if err := s.ClearPending(); !errors.Is(err, boom) {
		t.Fatalf("a flush that failed: %v", err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestTheStoreNeverPutsTheStateUnderAnythingThatIsThere(t *testing.T) {
	s := newStore(t)
	path := filepath.Join(s.dir, PairedFile)
	if err := os.WriteFile(path, []byte("test-left-over"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePaired(aPaired(t)); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "test-left-over" { //nolint:gosec // a file of the test's own folder
		t.Fatal("a file that was there was written over")
	}
	// And it is damage, said with the file's name and none of its content.
	_, ok, err := s.Paired()
	if ok || err == nil || !strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "test-left-over") {
		t.Fatalf("%v %v", ok, err)
	}
	if !strings.Contains(err.Error(), "move it away") || !strings.Contains(err.Error(), "update q-coffer") {
		t.Fatalf("the message does not say what to do: %v", err)
	}
}

func TestAFileThatIsNotAPlainFileIsNotUsedAndNotReplaced(t *testing.T) {
	noModes(t)
	s := newStore(t)
	for _, name := range []string{PairedFile, RequestFile} {
		target := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.WriteFile(target, []byte("test-not-ours"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(s.dir, name)); err != nil {
			t.Skipf("no links here: %v", err)
		}
	}
	if _, ok, err := s.Paired(); ok || err == nil {
		t.Fatalf("a link was followed: %v %v", ok, err)
	}
	if _, ok, err := s.Pending(); ok || err == nil {
		t.Fatalf("a link was followed: %v %v", ok, err)
	}
	if err := s.SavePaired(aPaired(t)); !errors.Is(err, ErrAlreadyPaired) {
		t.Fatalf("a link was replaced: %v", err)
	}
	if err := s.SavePending(aRequest()); !errors.Is(err, ErrRequestPending) {
		t.Fatalf("a link was replaced: %v", err)
	}

	d := newStore(t)
	if err := os.Mkdir(filepath.Join(d.dir, PairedFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.Paired(); ok || err == nil {
		t.Fatalf("a folder was read as a file: %v %v", ok, err)
	}
}

func TestAStateFileThatOtherUsersCanReadIsMadePrivate(t *testing.T) {
	noModes(t)
	s := newStore(t)
	if err := s.SavePaired(aPaired(t)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.dir, PairedFile)
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, ok, err := s.Paired(); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}

func TestAFileThatIsTooLongIsNotReadWhole(t *testing.T) {
	s := newStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, PairedFile), bytes.Repeat([]byte{1}, maxStateFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Paired(); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
}

func TestAWriteThatFailsLeavesNothingBehind(t *testing.T) {
	s := newStore(t)
	old := files
	t.Cleanup(func() { files = old })
	boom := errors.New("no room left")
	for name, ops := range map[string]privatefs.Ops{
		"the link fails":   {Link: func(string, string) error { return boom }},
		"the flush fails":  {SyncFolder: func(string) error { return boom }},
		"the file exists":  {Link: func(string, string) error { return fs.ErrExist }},
		"the flush fails2": {SyncFolder: func(string) error { return boom }},
	} {
		files = ops
		err := s.SavePaired(aPaired(t))
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if name == "the file exists" && !errors.Is(err, ErrAlreadyPaired) {
			t.Fatalf("%s: %v", name, err)
		}
		if err := s.SavePending(aRequest()); err == nil {
			t.Fatalf("%s: no error for the request", name)
		}
		if names := dirNames(t, s.dir); len(names) != 0 {
			t.Fatalf("%s: the folder holds %v", name, names)
		}
	}
}

func TestAStoreNeedsAPrivateFolder(t *testing.T) {
	noModes(t)
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("a folder that other users can open was used")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(file); err == nil {
		t.Fatal("a file was used as a folder")
	}
}

func TestKeyIDsHaveOneSpelling(t *testing.T) {
	id := KeyID{0xab, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xef}
	if id.String() != "ab0102030405060708090a0b0c0d0eef" {
		t.Fatalf("%s", id)
	}
	if got, ok := ParseKeyID(id.String()); !ok || got != id {
		t.Fatal("what was written was not read")
	}
	for _, bad := range []string{
		"", "ab", strings.ToUpper(id.String()), id.String() + "0", id.String()[:31], strings.Repeat("0", 32),
		" " + id.String()[1:], id.String()[:31] + "g", "0x" + id.String()[2:],
	} {
		if _, ok := ParseKeyID(bad); ok {
			t.Errorf("%q was read", bad)
		}
	}
}

func FuzzParsePaired(f *testing.F) {
	f.Add(seedPaired(f))
	f.Add([]byte{})
	f.Add([]byte{1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parsePaired(b)
		if err != nil {
			return
		}
		again, err := marshalPaired(p)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("read as something that is not what it writes")
		}
	})
}

func FuzzParseRequest(f *testing.F) {
	good, _ := marshalRequest(aRequest())
	f.Add(good)
	f.Add([]byte{1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseRequest(b)
		if err != nil {
			return
		}
		again, err := marshalRequest(r)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("read as something that is not what it writes")
		}
	})
}

func FuzzNormalizeAddress(f *testing.F) {
	for _, s := range []string{"https://127.0.0.1:8443", "https://[::1]:1", "https://A.b", "http://x", "", "https://x/%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := NormalizeAddress(s)
		if err != nil {
			return
		}
		rest := strings.TrimPrefix(got, "https://")
		if rest == got || rest == "" || strings.ContainsAny(rest, " \t\r\n/?#@%\\") || rest != strings.ToLower(rest) {
			t.Fatalf("%q became %q", s, got)
		}
		if again, err := NormalizeAddress(got); err != nil || again != got {
			t.Fatalf("%q is not its own normal form: %q %v", got, again, err)
		}
	})
}

// seedPaired is a good paired file, as a seed for the fuzzer.
func seedPaired(tb testing.TB) []byte {
	tb.Helper()
	k, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	defer k.Destroy()
	p := Paired{
		KeyID: KeyID{1}, ApprovedAt: 1_800_000_000, Owner: k.VerifyingKey(),
		Address: "https://127.0.0.1:8443", Certificate: servertest.PEM(servertest.Certificate(tb)),
	}
	b, err := marshalPaired(p)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}
