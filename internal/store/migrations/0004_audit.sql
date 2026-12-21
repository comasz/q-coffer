-- The audit log (see the crypto spec, "Audit chain"): one row for each thing
-- that happened, signed by the server and linked to the row before it by the
-- hash of that row. The rows are the fields of the entry, because the signed
-- bytes are not stored: they are built again from these columns whenever the
-- signature is checked, so a column that was changed no longer matches its
-- signature. Blob and integer only, like every other column.
--
-- There is no foreign key to items or keys on purpose: the log keeps saying what
-- happened to an item after it is gone. There is no way to change or remove a
-- row through the store, and no trigger to forbid it (a file can always be
-- edited by whoever holds it): a row that was changed, removed, moved or
-- inserted breaks the chain, and `qcoffer audit verify` says where.
--
-- item_id is all zeros when the entry is about no item, request is all zeros
-- when no signed request caused it, and prev is all zeros only in entry 1.
-- host and command are empty when the entry has none.
CREATE TABLE audit_entries (
    seq        INTEGER NOT NULL PRIMARY KEY CHECK (seq >= 1),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    -- 1 owner, 2 agent, 3 device, 4 server.
    actor_kind INTEGER NOT NULL CHECK (actor_kind BETWEEN 1 AND 4),
    actor      BLOB    NOT NULL CHECK (length(actor) = 16),
    action     INTEGER NOT NULL CHECK (action BETWEEN 1 AND 65535),
    result     INTEGER NOT NULL CHECK (result BETWEEN 1 AND 255),
    item_id    BLOB    NOT NULL CHECK (length(item_id) = 16),
    request    BLOB    NOT NULL CHECK (length(request) = 64),
    prev       BLOB    NOT NULL CHECK (length(prev) = 64),
    host       BLOB    NOT NULL CHECK (length(host) <= 255),
    command    BLOB    NOT NULL CHECK (length(command) <= 255),
    signature  BLOB    NOT NULL CHECK (length(signature) > 2)
) STRICT;
