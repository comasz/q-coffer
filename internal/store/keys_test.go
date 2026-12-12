package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/crypto"
)

var at = time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)

func TestPublicKeysRoundTrip(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	vk, rc, _ := newTestKeys(t)
	vk2, _, _ := newTestKeys(t)
	_, rc2, _ := newTestKeys(t)
	entries := []PublicKey{
		{ID: testID(1), Kind: KeyOwner, Signing: vk, Recipient: rc, AddedAt: at},
		{ID: testID(2), Kind: KeyRecovery, Recipient: rc2, AddedAt: at.Add(time.Hour)},
		{ID: testID(3), Kind: KeyDevice, Signing: vk2, AddedAt: at.Add(2 * time.Hour)},
	}
	for _, e := range entries {
		if err := s.AddPublicKey(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range entries {
		got, err := s.PublicKey(ctx, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != e.ID || got.Kind != e.Kind || got.Signing.String() != e.Signing.String() ||
			got.Recipient.String() != e.Recipient.String() || !got.AddedAt.Equal(e.AddedAt) || got.AddedAt.Location() != time.UTC {
			t.Errorf("entry %s came back different: %+v", e.ID, got)
		}
		if e.Signing.IsZero() != got.Signing.IsZero() || e.Recipient.IsZero() != got.Recipient.IsZero() {
			t.Errorf("entry %s: a key appeared or disappeared", e.ID)
		}
	}
	owners, err := s.PublicKeys(ctx, KeyOwner)
	if err != nil || len(owners) != 1 || owners[0].ID != testID(1) {
		t.Fatalf("owners: %v %v", owners, err)
	}
	agents, err := s.PublicKeys(ctx, KeyAgent)
	if err != nil || len(agents) != 0 {
		t.Fatalf("agents: %v %v", agents, err)
	}
	if _, err := s.PublicKey(ctx, testID(77)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing key gave %v", err)
	}
}

func TestPublicKeysListOldestFirst(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	for i, n := range []byte{30, 10, 20} {
		_, rc, _ := newTestKeys(t)
		if err := s.AddPublicKey(ctx, PublicKey{ID: testID(n), Kind: KeyAgent, Recipient: rc, AddedAt: at.Add(time.Duration(3-i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.PublicKeys(ctx, KeyAgent)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	// Added at +3, +2, +1 minutes (ids 30, 10, 20): oldest first is 20, 10, 30.
	if got[0].ID != testID(20) || got[1].ID != testID(10) || got[2].ID != testID(30) {
		t.Fatalf("order: %s %s %s", got[0].ID, got[1].ID, got[2].ID)
	}
}

func TestAddPublicKeyRefusals(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	vk, rc, _ := newTestKeys(t)
	good := PublicKey{ID: testID(1), Kind: KeyAgent, Signing: vk, Recipient: rc, AddedAt: at}
	if err := s.AddPublicKey(ctx, good); err != nil {
		t.Fatal(err)
	}
	vk2, rc2, _ := newTestKeys(t)
	cases := map[string]struct {
		k    PublicKey
		want error
	}{
		"same id":                    {PublicKey{ID: testID(1), Kind: KeyAgent, Signing: vk2, Recipient: rc2, AddedAt: at}, ErrExists},
		"same verifying key, new id": {PublicKey{ID: testID(2), Kind: KeyOwner, Signing: vk, AddedAt: at}, ErrExists},
		"same recipient, new id":     {PublicKey{ID: testID(3), Kind: KeyBreakGlass, Recipient: rc, AddedAt: at}, ErrExists},
		"no id":                      {PublicKey{Kind: KeyAgent, Signing: vk2, AddedAt: at}, ErrInvalid},
		"kind zero":                  {PublicKey{ID: testID(4), Signing: vk2, AddedAt: at}, ErrInvalid},
		"kind too large":             {PublicKey{ID: testID(4), Kind: KeyDevice + 1, Signing: vk2, AddedAt: at}, ErrInvalid},
		"negative kind":              {PublicKey{ID: testID(4), Kind: -1, Signing: vk2, AddedAt: at}, ErrInvalid},
		"neither a signing key nor an age recipient": {PublicKey{ID: testID(4), Kind: KeyAgent, AddedAt: at}, ErrInvalid},
	}
	for name, c := range cases {
		if err := s.AddPublicKey(ctx, c.k); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	all, err := s.PublicKeys(ctx, KeyAgent)
	if err != nil || len(all) != 1 {
		t.Fatalf("a refused key was stored anyway: %v %v", all, err)
	}
	// The refused key is not half stored: its new verifying key can still be added.
	if err := s.AddPublicKey(ctx, PublicKey{ID: testID(5), Kind: KeyAgent, Signing: vk2, AddedAt: at}); err != nil {
		t.Fatal(err)
	}
}

// The store parses what it reads. If a file has been edited, or a bug stored
// the wrong thing in a column, a private key or garbage must not come out as a
// public key, and the error must not repeat what was found.
func TestAReadRefusesWhatIsNotAPublicKey(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	_, _, identity := newTestKeys(t)
	secretText, err := identity.Export()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	secretKey, err := sk.Export()
	if err != nil {
		t.Fatal(err)
	}
	vk, rc, _ := newTestKeys(t)

	insert := func(n byte, kind int, signing, recipient any) ID {
		id := testID(n)
		if _, err := s.db.Exec(`INSERT INTO public_keys (id, kind, verifying_key, recipient, created_at) VALUES (?, ?, ?, ?, 1)`, id[:], kind, signing, recipient); err != nil {
			t.Fatal(err)
		}
		return id
	}
	rows := map[string]ID{
		"identity text in the recipient column": insert(1, 4, nil, secretText),
		"signing key in the verifying column":   insert(2, 4, secretKey, nil),
		"garbage verifying key":                 insert(3, 4, []byte("not a key at all, but long enough"), nil),
		"recipient with trailing text":          insert(4, 4, nil, []byte(rc.String()+" extra")),
		"unknown kind":                          insert(5, 99, vk.Bytes(), nil),
		"classic age recipient":                 insert(6, 4, nil, []byte("age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq")),
		"verifying key with one byte cut off":   insert(7, 4, vk.Bytes()[:len(vk.Bytes())-1], nil),
	}
	for name, id := range rows {
		_, err := s.PublicKey(ctx, id)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: got %v, want %v", name, err, ErrCorrupt)
			continue
		}
		for _, secret := range [][]byte{secretText, secretKey} {
			if strings.Contains(err.Error(), string(secret[:20])) {
				t.Errorf("%s: the error repeats what was stored: %v", name, err)
			}
		}
	}
	if _, err := s.PublicKeys(ctx, KeyAgent); !errors.Is(err, ErrCorrupt) {
		t.Errorf("a list with damaged rows gave %v", err)
	}
}

func TestACorruptRowIsNotMissingAndNotFound(t *testing.T) {
	s, _ := openTemp(t)
	// Both columns NULL cannot be stored at all.
	id := testID(1)
	if _, err := s.db.Exec(`INSERT INTO public_keys (id, kind, created_at) VALUES (?, 4, 1)`, id[:]); err == nil {
		t.Fatal("a key row with no key was stored")
	}
}
