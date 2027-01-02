package servertest

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// Vault is the real server, with a database of its own in a folder that the test
// removes, an audit log, and one owner whose key the vault knows: what the tests of
// the agent's side of pairing talk to, and what the owner's device does to it, done
// by hand. It is for tests only.
type Vault struct {
	*Fake
	// Store is the vault's database.
	Store *store.Store
	// Owner is the owner's signing key, and OwnerID the id the vault knows it by.
	Owner   *crypto.SigningKey
	OwnerID store.ID

	client *http.Client
}

// StartVault starts the real server on a loopback port with the settings after
// mutate (which may be nil), and stops it when the test ends.
func StartVault(tb testing.TB, mutate func(*settings.Settings)) *Vault {
	tb.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(tb.TempDir(), "vault.db"), store.Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = st.Close() })

	owner, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(owner.Destroy)
	ownerID := store.ID{0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 1}
	if err := st.AddPublicKey(ctx, store.PublicKey{ID: ownerID, Kind: store.KeyOwner, Signing: owner.VerifyingKey(), AddedAt: time.Now()}); err != nil {
		tb.Fatal(err)
	}
	logKey, err := crypto.NewSigningKey()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(logKey.Destroy)
	log, err := audit.New(st, logKey, time.Now)
	if err != nil {
		tb.Fatal(err)
	}

	set := settings.Default()
	set.Server.Listen = "127.0.0.1:0"
	if mutate != nil {
		mutate(&set)
	}
	cert := Certificate(tb)
	srv, err := server.New(server.Options{Settings: set, Certificate: cert, Store: st, Log: log})
	if err != nil {
		tb.Fatal(err)
	}
	ln, err := srv.Listen()
	if err != nil {
		tb.Fatal(err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(serveCtx, ln) }()
	tb.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			tb.Errorf("the vault stopped with %v", err)
		}
	})

	pem := PEM(cert)
	tlsCfg, err := server.ClientTLSConfig(pem)
	if err != nil {
		tb.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg, DisableKeepAlives: true}
	tb.Cleanup(tr.CloseIdleConnections)
	return &Vault{
		Fake:    &Fake{URL: "https://" + ln.Addr().String(), CertPEM: pem},
		Store:   st,
		Owner:   owner,
		OwnerID: ownerID,
		client:  &http.Client{Transport: tr, Timeout: 30 * time.Second},
	}
}

// Send is a request the owner's device signs and sends, and the status and body of
// the answer.
func (v *Vault) Send(tb testing.TB, method, path string, body []byte) (int, string) {
	tb.Helper()
	req, err := http.NewRequest(method, v.URL+path, bytes.NewReader(body))
	if err != nil {
		tb.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := server.SignHTTPRequest(req, body, v.OwnerID, v.Owner, time.Now()); err != nil {
		tb.Fatal(err)
	}
	res, err := v.client.Do(req)
	if err != nil {
		tb.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck // read only
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		tb.Fatal(err)
	}
	return res.StatusCode, string(data)
}

// Approve is what the owner's device does when the owner approves a request: it
// seals the agent's name to two keys of its own (the owner's and the recovery key,
// which the agent has neither of), signs the record of the request's own keys and id
// with the owner's key, and sends both. It returns the status the vault answered with.
func (v *Vault) Approve(tb testing.TB, r crypto.PairingRequest, name string) int {
	tb.Helper()
	return v.ApproveAs(tb, r, name, v.Owner, time.Now().Unix())
}

// ApproveAs is [Vault.Approve] with the key that signs the record and the time in it.
// A record signed by another key than the owner's, or dated far from the vault's
// clock, is refused by the vault; it is here for the test that wants to see that.
func (v *Vault) ApproveAs(tb testing.TB, r crypto.PairingRequest, name string, signer *crypto.SigningKey, at int64) int {
	tb.Helper()
	raw, err := r.ID()
	if err != nil {
		tb.Fatal(err)
	}
	var rcpts []crypto.Recipient
	for range 2 {
		id, err := crypto.NewIdentity()
		if err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(id.Destroy)
		rcpts = append(rcpts, id.Recipient())
	}
	sealed, err := crypto.Seal([]byte(name), rcpts, crypto.Limits{MaxPlaintext: 1024, MaxRecipients: 4})
	if err != nil {
		tb.Fatal(err)
	}
	sig, err := crypto.SignAgentRecord(signer, crypto.AgentRecord{KeyID: raw, ApprovedAt: at, Signing: r.Signing, Recipient: r.Recipient, Label: sealed})
	if err != nil {
		tb.Fatal(err)
	}
	enc := base64.RawURLEncoding
	body := fmt.Sprintf(`{"approved_at":%d,"label":%q,"signature":%q}`, at, enc.EncodeToString(sealed), enc.EncodeToString(sig))
	status, _ := v.Send(tb, http.MethodPost, fmt.Sprintf("/v1/pairings/%x/approve", raw), []byte(body))
	return status
}

// Deny is what the owner's device does when the owner says no.
func (v *Vault) Deny(tb testing.TB, r crypto.PairingRequest) int {
	tb.Helper()
	raw, err := r.ID()
	if err != nil {
		tb.Fatal(err)
	}
	status, _ := v.Send(tb, http.MethodPost, fmt.Sprintf("/v1/pairings/%x/deny", raw), nil)
	return status
}
