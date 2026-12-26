package keys

import (
	"bytes"
	"errors"
	"testing"

	"github.com/comasz/q-coffer/internal/crypto"
)

// FuzzParseWrapped checks the wrapped file's reader against a second reading of
// the format: two header bytes that must be 1 and 1, 16 bytes of id, and a sealed
// message of the shape one bundle for one recipient makes. What is read has one
// spelling, and what is returned is a copy.
func FuzzParseWrapped(f *testing.F) {
	owner, err := NewOwner()
	if err != nil {
		f.Fatal(err)
	}
	defer owner.Destroy()
	device, err := crypto.NewIdentity()
	if err != nil {
		f.Fatal(err)
	}
	defer device.Destroy()
	bundle, err := marshalBundle(owner)
	if err != nil {
		f.Fatal(err)
	}
	sealed, err := crypto.Seal(bundle, []crypto.Recipient{device.Recipient()}, wrapLimits)
	if err != nil {
		f.Fatal(err)
	}
	good := marshalWrapped(keyID{1, 2, 3}, sealed)
	f.Add(good)
	f.Add(good[:wrappedHeaderSize])
	f.Add(good[:wrappedHeaderSize+2])
	f.Add(good[:len(good)-1])
	f.Add(append(bytes.Clone(good), 0))
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add([]byte{1, 1})
	f.Add([]byte{2, 1})
	f.Add([]byte{1, 2})
	f.Add(append([]byte{1, 1}, make([]byte, 16)...))
	f.Add(sealed)
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		id, got, err := parseWrapped(data)
		if !bytes.Equal(before, data) {
			t.Fatal("the reader changed its input")
		}
		header := len(data) >= 2 && data[0] == 1 && data[1] == 1
		whole := header && len(data) >= 18 && crypto.CheckSealed(data[18:], wrapLimits) == nil
		if (err == nil) != whole {
			t.Fatalf("read: %v, but the model says %v", err, whole)
		}
		if err != nil {
			want := errNotWrapped
			if len(data) >= 2 && !header {
				want = errWrappedFormat
			}
			if !errors.Is(err, want) {
				t.Fatalf("the error is %v, want %v", err, want)
			}
			return
		}
		if !bytes.Equal(marshalWrapped(id, got), data) {
			t.Fatal("what was read is not written back the same: there are two spellings of one file")
		}
		if len(got) > 0 {
			got[0] ^= 0xff
			if !bytes.Equal(before, data) {
				t.Fatal("the sealed part shares memory with the input")
			}
		}
	})
}

// FuzzParseBundle checks the reader of the two keys against its model: exactly
// 111 bytes, the signing key and then the identity, each read by the parser of
// its own; and what is read is written back the same.
func FuzzParseBundle(f *testing.F) {
	owner, err := NewOwner()
	if err != nil {
		f.Fatal(err)
	}
	defer owner.Destroy()
	good, err := marshalBundle(owner)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add(append(bytes.Clone(good), '\n'))
	f.Add(append(bytes.Clone(good[:crypto.SigningKeySize]), bytes.ToLower(good[crypto.SigningKeySize:])...))
	f.Add(append(bytes.Clone(good[crypto.SigningKeySize:]), good[:crypto.SigningKeySize]...))
	f.Add(make([]byte, bundleSize))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		o, err := parseBundle(data)
		if !bytes.Equal(before, data) {
			t.Fatal("the reader changed its input")
		}
		want := false
		if len(data) == 111 {
			sk, e1 := crypto.ParseSigningKey(data[:34])
			id, e2 := crypto.ParseIdentity(data[34:])
			want = e1 == nil && e2 == nil
			if sk != nil {
				sk.Destroy()
			}
			if id != nil {
				id.Destroy()
			}
		}
		if (err == nil) != want {
			t.Fatalf("read: %v, but the model says %v", err, want)
		}
		if err != nil {
			if o != nil {
				t.Fatal("keys came back with an error")
			}
			return
		}
		defer o.Destroy()
		again, err := marshalBundle(o)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("what was read is not written back the same: %v", err)
		}
		clear(again)
	})
}
