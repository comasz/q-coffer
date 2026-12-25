-- The shares of the break-glass key (see the crypto spec, "Break-glass key
-- splitting"). The break-glass identity is split as soon as it is made and the
-- whole key is wiped, so the vault never holds it: it holds shares, and each
-- share alone says nothing about the key.
--
-- key_id is the break-glass entry of public_keys that the shares belong to.
-- holder says who the share is for: 1 is the owner's share (D), a sealed message
-- that only the owner's identity opens; 2 is the server's share (S), a share
-- as crypto.Share.Export writes it, which the server keeps in the clear because
-- it has to hand it out, encrypted for one device, once the owner has approved
-- (that release is not built yet). Further holders are added by later
-- migrations of the code, not of this table: the number only has to be positive.
--
-- A share of the server's is a secret-sharing share of a 16 to 1024 byte
-- secret, so it is between 38 and 1046 bytes (the secret and 22 bytes of
-- header). One row for each holder of each key: a new split replaces the rows,
-- and a share of an old split is never kept beside a new one.
CREATE TABLE breakglass_shares (
    key_id     BLOB    NOT NULL REFERENCES public_keys (id) CHECK (length(key_id) = 16),
    holder     INTEGER NOT NULL CHECK (holder >= 1),
    share      BLOB    NOT NULL CHECK (length(share) BETWEEN 1 AND 8192 AND (holder != 2 OR length(share) BETWEEN 38 AND 1046)),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    PRIMARY KEY (key_id, holder)
) STRICT, WITHOUT ROWID;
