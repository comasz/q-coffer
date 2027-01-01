-- The owner's signed approval of each agent (see the crypto spec, "Pairing
-- records"). The vault keeps an agent's two public keys in public_keys, which is
-- a list that anyone who can write the file can add to or change, and the owner's
-- device is about to seal secrets to an agent's recipient: without a signature, a
-- key put there would be sealed to like any other. The owner's signature names
-- the entry, the time, both keys and the agent's sealed label, so a key that was
-- swapped in public_keys, a label moved from one agent to another, or an entry
-- that the owner never approved, no longer matches.
--
-- One row per agent, never edited. The columns are the fields of the record
-- except the keys themselves, which are read from the entry key_id names: the
-- signed bytes are not stored, they are built again from these columns and from
-- that entry whenever the signature is checked. label is a sealed message, the
-- agent's name as the owner chose it, sealed to the owner and the recovery key
-- like the name of a secret; nothing here can hold a name in the clear. Blob and
-- integer only, like every other column.
CREATE TABLE agent_records (
    key_id      BLOB    NOT NULL PRIMARY KEY REFERENCES public_keys (id) CHECK (length(key_id) = 16),
    approved_at INTEGER NOT NULL CHECK (approved_at >= 1),
    label       BLOB    NOT NULL CHECK (length(label) > 2),
    signature   BLOB    NOT NULL CHECK (length(signature) > 2)
) STRICT, WITHOUT ROWID;
