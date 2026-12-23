-- The nonces of signed requests that were accepted (see the crypto spec,
-- "Request signing"): a request is accepted once, so the nonce of every accepted
-- request is written down until the request could no longer pass the time check.
-- They are kept in the vault file, not in memory, so that restarting the server
-- does not give an old request a second chance.
--
-- A row is written only for a request whose signature was checked against the
-- key it names, so nobody who cannot sign can add one. expires_at is when the
-- nonce may be forgotten; rows past it are deleted by the next request that
-- comes in. The signer is a foreign key because a nonce belongs to a key that is
-- in the list; there is nothing here that says what the request was.
CREATE TABLE request_nonces (
    signer     BLOB    NOT NULL REFERENCES public_keys (id),
    nonce      BLOB    NOT NULL CHECK (length(nonce) = 16),
    expires_at INTEGER NOT NULL CHECK (expires_at >= 0),
    CHECK (length(signer) = 16),
    PRIMARY KEY (signer, nonce)
) STRICT, WITHOUT ROWID;

CREATE INDEX request_nonces_expiry ON request_nonces (expires_at);
