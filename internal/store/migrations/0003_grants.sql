-- The owner's grants: which agent may use which item, in what way and until
-- when (see the crypto spec, "Grant records"). One row per grant the owner has
-- made, never edited: a change is a new row with a higher serial, so the row of
-- the highest serial for an agent and an item is the current grant, and the
-- older rows are history.
--
-- The columns are the fields of the grant, because the signed bytes are not
-- stored: they are built again from these columns whenever the signature is
-- checked, so a column that was changed no longer matches its signature.
-- Blob and integer only, like every other column: hosts and commands are the
-- two lists as the grant writes them (a count, then each entry with its length),
-- not text.
--
-- agent is the SHA-512 hash of the agent's verifying key. It is not a foreign
-- key: a hash cannot be matched to a key by SQL, and the server learns the
-- agent's key when the owner approves the pairing, which is a later step.
CREATE TABLE grants (
    agent      BLOB    NOT NULL CHECK (length(agent) = 64),
    item_id    BLOB    NOT NULL REFERENCES items (id),
    serial     INTEGER NOT NULL CHECK (serial >= 1),
    issued_at  INTEGER NOT NULL CHECK (issued_at >= 0),
    -- 0 only with the no-expiry flag; the signature check refuses any other mix.
    expires_at INTEGER NOT NULL CHECK (expires_at >= 0),
    -- bit 0 reveal, bit 1 ask every time, bit 2 no expiry.
    flags      INTEGER NOT NULL CHECK (flags BETWEEN 0 AND 7),
    hosts      BLOB    NOT NULL CHECK (length(hosts) >= 1),
    commands   BLOB    NOT NULL CHECK (length(commands) >= 1),
    signature  BLOB    NOT NULL CHECK (length(signature) > 2),
    CHECK (length(item_id) = 16),
    PRIMARY KEY (agent, item_id, serial)
) STRICT, WITHOUT ROWID;
