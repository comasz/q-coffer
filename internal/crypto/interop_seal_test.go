package crypto

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// "Decrypt without q-coffer" is a promise to the owner: with the recovery key and
// the standard age tool, what q-coffer sealed can be opened even if q-coffer is
// gone. These tests keep it, and check the other direction too. They skip when
// the age tool is missing or too old, unless QCOFFER_TEST_REQUIRE_AGE is set, as
// it is in CI (see interop_test.go). `task test-interop` runs them.

// keyFile writes an identity file that the age tool accepts and returns its name.
func keyFile(t *testing.T, dir, name string, id *Identity) string {
	t.Helper()
	data, err := id.ExportFile(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, name), data)
	return name
}

func TestInteropAgeToolOpensWhatSealWrites(t *testing.T) {
	tools := requireAgeTools(t)
	ids := newTestIdentities(t, 3)
	dir := t.TempDir()
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = keyFile(t, dir, fmt.Sprintf("key%d.txt", i), id)
	}

	// Sizes either side of the chunk boundaries, where the file changes shape.
	for _, size := range []int{0, 29, chunkSize, chunkSize + 1, 2*chunkSize + 999} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			plaintext := patterned(size)
			writeFile(t, filepath.Join(dir, "sealed.age"), mustAgeFile(t, mustSeal(t, plaintext, recipientsOf(ids...)...)))

			// Every recipient can open it with the tool. All three for the short
			// message; the others only need to show the chunks work.
			who := keys
			if size > 100 {
				who = keys[:1]
			}
			for _, key := range who {
				tools.mustRun(t, dir, tools.age, "-d", "-i", key, "-o", "opened.bin", "sealed.age")
				if !bytes.Equal(readFile(t, filepath.Join(dir, "opened.bin")), plaintext) {
					t.Fatalf("the age tool opened the file with %s to different data", key)
				}
				if err := os.Remove(filepath.Join(dir, "opened.bin")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}

	t.Run("several identities at once, and only one of them fits", func(t *testing.T) {
		outsider := keyFile(t, dir, "outsider.txt", newTestIdentity(t))
		writeFile(t, filepath.Join(dir, "sealed.age"), mustAgeFile(t, mustSeal(t, []byte(fakeSecret), ids[2].Recipient())))
		tools.mustRun(t, dir, tools.age, "-d", "-i", outsider, "-i", keys[0], "-i", keys[2], "-o", "opened.txt", "sealed.age")
		if string(readFile(t, filepath.Join(dir, "opened.txt"))) != fakeSecret {
			t.Fatal("the age tool opened the file to different data")
		}
	})

	// The tool and Open agree about who is refused, and both give nothing.
	t.Run("a key that is not a recipient", func(t *testing.T) {
		outsider := newTestIdentity(t)
		sealed := mustSeal(t, []byte(fakeSecret), ids[0].Recipient())
		writeFile(t, filepath.Join(dir, "sealed.age"), mustAgeFile(t, sealed))
		writeFile(t, filepath.Join(dir, "refused.txt"), nil)
		out, err := tools.run(t, dir, nil, tools.age, "-d", "-i", keyFile(t, dir, "outsider2.txt", outsider), "-o", "refused.txt", "sealed.age")
		if err == nil {
			t.Fatalf("the age tool opened a file that was not sealed for the key:\n%s", out)
		}
		if got := readFile(t, filepath.Join(dir, "refused.txt")); len(got) != 0 {
			t.Fatal("the age tool wrote data although it refused")
		}
		if _, err := Open(sealed, outsider, testLimits); err != ErrWrongKey { //nolint:errorlint // sentinel returned as is
			t.Fatalf("Open: got %v, want ErrWrongKey", err)
		}
	})

	// The control for AgeFile: a stored message, header and all, is not an age
	// file, so what an export writes has to be what AgeFile returns.
	t.Run("the message with its header is not an age file", func(t *testing.T) {
		sealed := mustSeal(t, []byte(fakeSecret), ids[0].Recipient())
		writeFile(t, filepath.Join(dir, "whole.age"), sealed)
		if out, err := tools.run(t, dir, nil, tools.age, "-d", "-i", keys[0], "-o", "x.txt", "whole.age"); err == nil {
			t.Fatalf("the age tool opened a message that still has its header:\n%s", out)
		}
		writeFile(t, filepath.Join(dir, "inside.age"), mustAgeFile(t, sealed))
		tools.mustRun(t, dir, tools.age, "-d", "-i", keys[0], "-o", "x.txt", "inside.age")
		if string(readFile(t, filepath.Join(dir, "x.txt"))) != fakeSecret {
			t.Fatal("the age tool opened the file inside to different data")
		}
	})

	t.Run("a file that was changed", func(t *testing.T) {
		sealed := mustSeal(t, patterned(chunkSize+1), ids[0].Recipient())
		changed := flipBit(sealed, len(sealed)-20, 2)
		writeFile(t, filepath.Join(dir, "changed.age"), mustAgeFile(t, changed))
		if out, err := tools.run(t, dir, nil, tools.age, "-d", "-i", keys[0], "-o", "x.bin", "changed.age"); err == nil {
			t.Fatalf("the age tool opened a changed file:\n%s", out)
		}
		if _, err := Open(changed, ids[0], testLimits); err != ErrCorrupt { //nolint:errorlint // sentinel returned as is
			t.Fatalf("Open: got %v, want ErrCorrupt", err)
		}
	})
}

func TestInteropOpenReadsFilesFromTheAgeTool(t *testing.T) {
	tools := requireAgeTools(t)
	dir := t.TempDir()

	// Keys made by the tool itself, as the recovery kit's would be.
	const n = 3
	ids := make([]*Identity, n)
	recipients := make([]string, n)
	for i := range n {
		name := fmt.Sprintf("tool%d.txt", i)
		tools.mustRun(t, dir, tools.keygen, "-pq", "-o", name)
		id, err := ParseIdentity(readFile(t, filepath.Join(dir, name)))
		if err != nil {
			t.Fatalf("q-coffer cannot read a key made by age-keygen: %v", err)
		}
		ids[i] = id
		recipients[i] = strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", name))
	}
	writeFile(t, filepath.Join(dir, "recipients.txt"), []byte("# the recipients\n"+strings.Join(recipients, "\n")+"\n"))

	for _, size := range []int{0, 29, chunkSize + 1} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			plaintext := patterned(size)
			writeFile(t, filepath.Join(dir, "plain.bin"), plaintext)
			for name, args := range map[string][]string{
				"-r flags":    {"-r", recipients[0], "-r", recipients[1], "-r", recipients[2]},
				"a -R file":   {"-R", "recipients.txt"},
				"one -r only": {"-r", recipients[0]},
			} {
				tools.mustRun(t, dir, tools.age, append(args, "-o", "tool.age", "plain.bin")...)
				tool := readFile(t, filepath.Join(dir, "tool.age"))
				who := ids
				if name == "one -r only" {
					who = ids[:1]
				}
				for i, id := range who {
					got, err := Open(enveloped(tool), id, testLimits)
					if err != nil || !bytes.Equal(got, plaintext) {
						t.Fatalf("%s: Open could not read recipient %d's file from the age tool: %v", name, i, err)
					}
				}
				if name == "one -r only" {
					if _, err := Open(enveloped(tool), ids[1], testLimits); err != ErrWrongKey { //nolint:errorlint // sentinel returned as is
						t.Fatalf("%s: a key that is not a recipient: got %v", name, err)
					}
				}
			}
		})
	}

	// A classic key is refused by q-coffer, and what the tool makes for one is
	// refused too, whoever holds the file.
	t.Run("a file for a classic key", func(t *testing.T) {
		tools.mustRun(t, dir, tools.keygen, "-o", "classic.txt")
		classic := strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", "classic.txt"))
		writeFile(t, filepath.Join(dir, "plain.bin"), []byte(fakeSecret))
		tools.mustRun(t, dir, tools.age, "-r", classic, "-o", "classic.age", "plain.bin")
		if _, err := Open(enveloped(readFile(t, filepath.Join(dir, "classic.age"))), ids[0], testLimits); err != ErrUnsupportedSealed { //nolint:errorlint // sentinel returned as is
			t.Fatalf("a file made for a classic key: got %v, want ErrUnsupportedSealed", err)
		}
	})

	// The files that Open refuses, because they are meant for a classic key as well
	// as a hybrid one, are not ones the age tool will make: it refuses to mix them,
	// so that a file is never only as safe as its weakest recipient. They can only
	// be written by hand, or by someone who already holds the file key.
	t.Run("the tool will not mix a classic key with a hybrid one", func(t *testing.T) {
		tools.mustRun(t, dir, tools.keygen, "-o", "classic-for-mixing.txt")
		classic := strings.TrimSpace(tools.mustRun(t, dir, tools.keygen, "-y", "classic-for-mixing.txt"))
		writeFile(t, filepath.Join(dir, "plain-for-mixing.bin"), []byte(fakeSecret))
		out, err := tools.run(t, dir, nil, tools.age, "-r", classic, "-r", recipients[0], "-o", "mixed.age", "plain-for-mixing.bin")
		if err == nil {
			t.Fatalf("the age tool made a file for a classic and a hybrid key:\n%s", out)
		}
		if !strings.Contains(out, "can't mix post-quantum and classic") {
			t.Fatalf("the age tool refused for another reason:\n%s", out)
		}
	})
}
