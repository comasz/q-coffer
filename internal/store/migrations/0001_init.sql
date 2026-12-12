-- The first schema. Every table is STRICT and has only INTEGER and BLOB
-- columns: nothing here can hold text, so a name or a note cannot be written
-- in the clear. Blobs hold sealed messages (value, metadata) or public keys.

-- An item is only an opaque id. Its name lives in the sealed metadata of its
-- versions, never in a column.
CREATE TABLE items (
    id         BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    created_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- One row per version of an item. Old versions are kept: rotating a secret adds
-- a row. value and metadata are sealed messages (two header bytes and an age
-- file); a sealed message is never shorter than its header.
CREATE TABLE item_versions (
    item_id    BLOB    NOT NULL REFERENCES items (id),
    version    INTEGER NOT NULL CHECK (version >= 1),
    value      BLOB    NOT NULL CHECK (length(value) > 2),
    metadata   BLOB    NOT NULL CHECK (length(metadata) > 2),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (item_id, version)
) STRICT, WITHOUT ROWID;

-- Public keys only: the owner, recovery and break-glass recipients, and the
-- keys of agents and devices. verifying_key is an ML-DSA-65 verifying key in
-- the q-coffer key format; recipient is an age hybrid recipient written as
-- text, kept as a blob so that no column here has a text type. A row may have
-- either or both.
CREATE TABLE public_keys (
    id            BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    kind          INTEGER NOT NULL CHECK (kind > 0),
    verifying_key BLOB    UNIQUE CHECK (verifying_key IS NULL OR length(verifying_key) > 2),
    recipient     BLOB    UNIQUE CHECK (recipient IS NULL OR length(recipient) > 0),
    created_at    INTEGER NOT NULL,
    CHECK (verifying_key IS NOT NULL OR recipient IS NOT NULL)
) STRICT, WITHOUT ROWID;
