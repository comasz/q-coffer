-- The owner's signed statement of which public key the recovery role and the
-- break-glass role seal to (see the crypto spec, "Recipient records"). The
-- vault is a file that someone else may be able to write, and a device that is
-- about to seal a secret reads these two keys from it: without a signature, a
-- key in public_keys could be replaced, and every secret sealed afterwards would
-- open for whoever made the new one.
--
-- One row per role and serial, never edited: a new key for a role would be a new
-- row with a higher serial, and the row of the highest serial is the current one.
-- The columns are the fields of the record, because the signed bytes are not
-- stored: they are built again from these columns and from the key that key_id
-- names whenever the signature is checked, so a column that was changed, or a
-- key that was swapped in public_keys, no longer matches its signature. Blob and
-- integer only, like every other column.
--
-- role is 1 for the recovery key and 2 for the break-glass key; the code refuses
-- a role it does not know when it reads, so that a later role needs no new
-- migration.
CREATE TABLE recipient_records (
    role      INTEGER NOT NULL CHECK (role >= 1),
    serial    INTEGER NOT NULL CHECK (serial >= 1),
    key_id    BLOB    NOT NULL REFERENCES public_keys (id) CHECK (length(key_id) = 16),
    signature BLOB    NOT NULL CHECK (length(signature) > 2),
    PRIMARY KEY (role, serial)
) STRICT, WITHOUT ROWID;
