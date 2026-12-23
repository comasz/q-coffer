-- The passkeys the owner has registered, to log in with (see the app spec,
-- "Passkeys and sessions"). A passkey is a key pair kept by a phone or a laptop;
-- the vault keeps only the public half, the number of times it has been used,
-- and two facts about how the device keeps it. Nothing here is a secret, and
-- nothing here says what the device is called: there is no place for a name.
--
-- owner is the owner's key entry that registered it. credential_id is what the
-- device calls the passkey, between 16 and 1023 bytes as the WebAuthn standard
-- says, and no two passkeys have the same one. public_key is the passkey's
-- public key in the COSE form the standard defines (an ML-DSA key is about 2 KB,
-- the largest there is today); it is parsed again by whoever uses it.
--
-- sign_count is the device's own use counter, which only ever goes up (a device
-- that keeps none always says 0). flags: bit 0 the passkey can be copied to
-- other devices of the same account (backup eligible), bit 1 it has been (backup
-- state). A passkey that has been copied must have been allowed to be.
-- last_used_at is 0 until the first login.
CREATE TABLE passkeys (
    id            BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    owner         BLOB    NOT NULL REFERENCES public_keys (id) CHECK (length(owner) = 16),
    credential_id BLOB    NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1023),
    public_key    BLOB    NOT NULL CHECK (length(public_key) BETWEEN 8 AND 8192),
    sign_count    INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    flags         INTEGER NOT NULL CHECK (flags BETWEEN 0 AND 3 AND (flags & 2 = 0 OR flags & 1 = 1)),
    created_at    INTEGER NOT NULL CHECK (created_at >= 0),
    last_used_at  INTEGER NOT NULL CHECK (last_used_at >= 0)
) STRICT;
