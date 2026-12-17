-- The owner's signature on each version of an item (a signed item record, see
-- the crypto spec). The signature covers the item, the version number, the time
-- and a hash of the whole sealed value and metadata, so a stored version can be
-- tied to its place and its maker. The signed bytes are not stored: they are
-- built again from the version's own row whenever the signature is checked.
-- Blob only, like every other column.
--
-- Versions that were stored before this migration have no row here and are
-- refused when they are read, because nothing says who made them.
CREATE TABLE item_records (
    item_id   BLOB    NOT NULL,
    version   INTEGER NOT NULL,
    signature BLOB    NOT NULL CHECK (length(signature) > 2),
    PRIMARY KEY (item_id, version),
    FOREIGN KEY (item_id, version) REFERENCES item_versions (item_id, version)
) STRICT, WITHOUT ROWID;
