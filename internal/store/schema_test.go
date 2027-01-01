package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// column is one column as SQLite reports it.
type column struct {
	table, name, typ string
}

func readSchema(t *testing.T, db *sql.DB) (cols []column, strict map[string]bool, other []string) {
	t.Helper()
	ctx := context.Background()
	strict = map[string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		var st int
		if err := rows.Scan(&name, &st); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
		strict[name] = st == 1
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	for _, tb := range tables {
		// table_xinfo also lists hidden and generated columns.
		cr, err := db.QueryContext(ctx, `SELECT name, type FROM pragma_table_xinfo(?)`, tb)
		if err != nil {
			t.Fatal(err)
		}
		for cr.Next() {
			c := column{table: tb}
			if err := cr.Scan(&c.name, &c.typ); err != nil {
				t.Fatal(err)
			}
			cols = append(cols, c)
		}
		_ = cr.Close()
	}
	// Anything in the schema that is not a table or an index: views, triggers.
	or, err := db.QueryContext(ctx, `SELECT type, name FROM sqlite_master WHERE type NOT IN ('table', 'index')`)
	if err != nil {
		t.Fatal(err)
	}
	for or.Next() {
		var typ, name string
		if err := or.Scan(&typ, &name); err != nil {
			t.Fatal(err)
		}
		other = append(other, typ+" "+name)
	}
	_ = or.Close()
	return cols, strict, other
}

// TestNoColumnCanHoldText is the rule behind "the server stores ciphertext
// only": the schema has no text column, so no table can hold a name, a note or a
// value in the clear. It reads the live schema, so it covers every future
// migration without being edited.
func TestNoColumnCanHoldText(t *testing.T) {
	s, _ := openTemp(t)
	cols, strict, other := readSchema(t, s.db)
	if len(cols) == 0 {
		t.Fatal("the schema has no columns: the test is looking at nothing")
	}
	for _, c := range cols {
		if c.typ != "INTEGER" && c.typ != "BLOB" {
			t.Errorf("%s.%s has type %q: only INTEGER and BLOB are allowed, so that nothing can be stored as text", c.table, c.name, c.typ)
		}
	}
	for name, ok := range strict {
		if !ok {
			t.Errorf("table %s is not STRICT: SQLite would store a text value in a BLOB column without complaint", name)
		}
	}
	if len(other) != 0 {
		t.Errorf("views and triggers can hide what is stored: %v", other)
	}
}

// TestSchemaIsPinned lists every column by hand. Adding a column must be a
// decision someone writes down here, with a reason, not a side effect of a
// migration.
func TestSchemaIsPinned(t *testing.T) {
	s, _ := openTemp(t)
	cols, _, _ := readSchema(t, s.db)
	var got []string
	for _, c := range cols {
		got = append(got, fmt.Sprintf("%s.%s %s", c.table, c.name, c.typ))
	}
	sort.Strings(got)
	want := []string{
		"grants.agent BLOB",     // SHA-512 of the agent's verifying key
		"grants.item_id BLOB",   // opaque id of the item
		"grants.serial INTEGER", // 1, 2, 3 ...; the highest is the current grant
		"grants.issued_at INTEGER",
		"grants.expires_at INTEGER", // 0 with the no-expiry flag
		"grants.flags INTEGER",      // reveal, ask every time, no expiry
		"grants.hosts BLOB",         // the host names the secret may be sent to, as bytes
		"grants.commands BLOB",      // the programs it may be given to, as bytes
		"grants.signature BLOB",     // the owner's signature on the grant
		"audit_entries.seq INTEGER", // 1, 2, 3 ... with no gaps
		"audit_entries.created_at INTEGER",
		"audit_entries.actor_kind INTEGER", // owner, agent, device, server
		"audit_entries.actor BLOB",         // the id of the actor's key entry, or zeros for the server
		"audit_entries.action INTEGER",     // a number from the audit package's list
		"audit_entries.result INTEGER",
		"audit_entries.item_id BLOB",   // opaque id of the item, or zeros
		"audit_entries.request BLOB",   // hash of the signed request that caused it, or zeros
		"audit_entries.prev BLOB",      // hash of the entry before, zeros in entry 1
		"audit_entries.host BLOB",      // the host an agent used, as bytes, or empty
		"audit_entries.command BLOB",   // the program an agent ran, as bytes, or empty
		"audit_entries.signature BLOB", // the server's signature on the entry
		"item_versions.created_at INTEGER",
		"item_versions.item_id BLOB",    // opaque id of the item
		"item_versions.metadata BLOB",   // sealed: name, note
		"item_versions.value BLOB",      // sealed: the secret
		"item_versions.version INTEGER", // 1, 2, 3 ...
		"item_records.item_id BLOB",
		"item_records.signature BLOB",  // the owner's signature on the version
		"item_records.removed INTEGER", // 1 if the signature is on the owner's removal of the item
		"item_records.version INTEGER",
		"items.created_at INTEGER",
		"items.id BLOB",                     // opaque id; the name is sealed in metadata
		"request_nonces.signer BLOB",        // the id of the key that signed the request
		"request_nonces.nonce BLOB",         // 16 random bytes of an accepted request
		"request_nonces.expires_at INTEGER", // when it may be forgotten
		"passkeys.id BLOB",                  // the vault's own id for the passkey
		"passkeys.owner BLOB",               // the owner key entry that registered it
		"passkeys.credential_id BLOB",       // what the device calls it
		"passkeys.public_key BLOB",          // the passkey's public key, COSE form
		"passkeys.sign_count INTEGER",       // the device's use counter
		"passkeys.flags INTEGER",            // copyable, copied
		"passkeys.created_at INTEGER",
		"passkeys.last_used_at INTEGER",    // 0 before the first login
		"breakglass_shares.key_id BLOB",    // the break-glass key entry the share belongs to
		"breakglass_shares.holder INTEGER", // 1 the owner's share (sealed), 2 the server's
		"breakglass_shares.share BLOB",     // sealed to the owner, or a share of the key
		"breakglass_shares.created_at INTEGER",
		"recipient_records.role INTEGER",    // 1 the recovery key, 2 the break-glass key
		"recipient_records.serial INTEGER",  // 1, 2, 3 ...; the highest is the current key
		"recipient_records.key_id BLOB",     // the public_keys entry the owner signed for
		"recipient_records.signature BLOB",  // the owner's signature on the record
		"agent_records.key_id BLOB",         // the public_keys entry of the agent the owner approved
		"agent_records.approved_at INTEGER", // when the owner approved it
		"agent_records.label BLOB",          // sealed: the agent's name
		"agent_records.signature BLOB",      // the owner's signature on the record
		"public_keys.created_at INTEGER",
		"public_keys.id BLOB",
		"public_keys.kind INTEGER",
		"public_keys.recipient BLOB",     // public age recipient
		"public_keys.verifying_key BLOB", // public ML-DSA-65 key
	}
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the schema changed.\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestTheTypeCheckSeesATextColumn proves the check above can fail: with a text
// column added, it must complain.
func TestTheTypeCheckSeesATextColumn(t *testing.T) {
	s, _ := openTemp(t)
	if _, err := s.db.Exec(`CREATE TABLE sneaky (id BLOB PRIMARY KEY, name TEXT) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TABLE loose (id BLOB PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE VIEW peek AS SELECT id FROM loose`); err != nil {
		t.Fatal(err)
	}
	cols, strict, other := readSchema(t, s.db)
	var text bool
	for _, c := range cols {
		if c.table == "sneaky" && c.name == "name" && c.typ == "TEXT" {
			text = true
		}
	}
	if !text || strict["loose"] || !strict["sneaky"] || len(other) != 1 {
		t.Fatalf("the schema reader missed what was added: text=%v strict=%v other=%v", text, strict, other)
	}
}

// TestStrictTablesRefuseTextInBlobColumns shows why STRICT matters: without it
// SQLite would keep a string in a BLOB column.
func TestStrictTablesRefuseTextInBlobColumns(t *testing.T) {
	s, _ := openTemp(t)
	_, err := s.db.Exec(`INSERT INTO items (id, created_at) VALUES ('0123456789abcdef', 1)`)
	if err == nil {
		t.Fatal("a string was accepted in a BLOB column")
	}
	_, err = s.db.Exec(`INSERT INTO items (id, created_at) VALUES (x'00112233445566778899aabbccddeeff', 'yesterday')`)
	if err == nil {
		t.Fatal("a string was accepted in an INTEGER column")
	}
}

func TestChecksRefuseShortIDsAndEmptySealedBlobs(t *testing.T) {
	s, _ := openTemp(t)
	id := testID(1)
	if _, err := s.db.Exec(`INSERT INTO items (id, created_at) VALUES (?, 1)`, id[:15]); err == nil {
		t.Error("a 15 byte id was accepted")
	}
	if _, err := s.db.Exec(`INSERT INTO items (id, created_at) VALUES (?, 1)`, id[:]); err != nil {
		t.Fatal(err)
	}
	sealed := []byte("\x01\x01xxxxxxxx")
	other := testID(9)
	for name, args := range map[string][]any{
		"empty value":      {id[:], 1, []byte{}, sealed},
		"header-only":      {id[:], 1, []byte{1, 1}, sealed},
		"empty metadata":   {id[:], 1, sealed, []byte{}},
		"version zero":     {id[:], 0, sealed, sealed},
		"no such item":     {other[:], 1, sealed, sealed},
		"negative version": {id[:], -1, sealed, sealed},
	} {
		_, err := s.db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, ?, ?, ?, 1)`, args...)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 1, ?, ?, 1)`, id[:], sealed, sealed); err != nil {
		t.Fatalf("a good version was refused: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO item_versions (item_id, version, value, metadata, created_at) VALUES (?, 1, ?, ?, 1)`, id[:], sealed, sealed); err == nil {
		t.Error("version 1 of an item was stored twice")
	}
}
