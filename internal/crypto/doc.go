// Package crypto is the only package that touches cryptography: seal, open,
// sign, verify, split, combine and identities.
//
// # Identities and recipients
//
// An [Identity] is a private key and a [Recipient] is its public half. Both
// are age hybrid post-quantum keys (ML-KEM-768 combined with X25519, the age
// recipient type "mlkem768x25519"), written in the standard age text formats
// so that the age tool can use them too:
//
//	age1pq1...             public key (recipient)
//	AGE-SECRET-KEY-PQ-1... private key (identity)
//
// These are the only key types q-coffer accepts. Classic X25519 keys, SSH
// keys and plugin or hardware-token keys are refused wherever a key is read,
// with an error that says why. This package has no classical-only key type, so
// nothing built on it can encrypt to one.
//
// Parsing is strict. A key must be exactly its canonical text, with no spaces,
// no capitals where there are none in the canonical form and nothing added or
// missing; an identity file may also hold blank lines and # comments, as
// age-keygen writes them. An error never contains the text that was being
// read, because that text may be a private key, and an [Identity] never turns
// into text by accident: printing it, logging it or encoding it as JSON, TOML
// or XML gives a placeholder or an error.
//
// A recipient whose X25519 half is a point of small order is well-formed text
// and can be read, but encrypting to it fails, so the hybrid can never quietly
// be only as strong as ML-KEM.
//
// # Sealing and opening
//
// [Seal] encrypts a message to one or more recipients and [Open] decrypts it
// with the identity of any one of them. What Seal writes starts with the two bytes
// that every q-coffer object starts with (see below), and then is an ordinary age
// file with one hybrid post-quantum recipient stanza per recipient. [AgeFile]
// takes the two bytes off, and the age tool opens what is left. Both Seal and Open
// take [Limits] on the size of the message and the number of recipients, which the
// caller fills from the settings.
//
// Open returns all of a message or nothing. It checks the whole file, to the
// last byte, before it returns any plaintext, so data that was cut short, added
// to, rearranged or changed, which is what a server that stores it could do,
// gives an error and no data. It also refuses any file that is meant for a key
// that is not a hybrid post-quantum key as well, even where the age
// specification says a reader should ignore that. Its errors are constants that
// say what went wrong in plain language; the age library's own errors are never
// passed on, because they quote the start of what they were given, which may be a
// secret that was passed in the wrong place.
//
// Seal and Open protect a message from being read and from being changed by
// anyone who does not hold a recipient's key. They do not say who sealed a
// message: a recipient is a public key, so anyone who knows it can seal a
// message that its owner will open without complaint. They do not bind a message
// to a place either, so a stored file can be handed back in place of another one
// sealed for the same recipients, or in place of a newer version of itself.
// Whatever stores sealed data has to cover it with something that does, which is
// what signed records are for. A sealed file also shows how long its message is
// and how many recipients it has, and it does not hide the age header's format
// version. Sealing again without a recipient closes the new file to them but
// does not take back an old file they may have kept.
//
// The copies of a message that the age library makes while it works cannot be
// erased from Go, so wiping is a best effort: [Open] erases what it decrypted
// into its result when it fails, and the caller should erase the result when it
// is done with it.
//
// # Signing and verifying
//
// [Sign] signs a message with a [SigningKey] for one [Purpose], and [Verify]
// checks the result against the matching [VerifyingKey] and the same purpose.
// Signatures are ML-DSA-65 (FIPS 204) and nothing else. The purpose is the
// context string of the signature scheme itself ("q-coffer/v1/grant" and so on),
// so a signature made for one purpose fails for every other one, with the same
// key and the same message. There is no default purpose, and a program cannot
// pass text of its own.
//
// Keys and signatures, like sealed messages and shares, start with two bytes, the
// format version and the algorithm, and a reader refuses every pair it does not
// know, before it looks at anything else. The algorithm byte is scoped to the kind
// of object, so the header does not say what kind an object is: a reader knows that
// from where the object came from. A [VerifyingKey]
// can be compared, used as a map key and written as text (unpadded URL-safe
// base64, one text for each key). A [SigningKey] never turns into text by
// accident, like an [Identity]; it is the 32-byte seed the key is made from, and
// leaves only through [SigningKey.Export].
//
// A signature says that the holder of the key signed exactly these bytes for this
// purpose, and nothing more. It does not say when, so what is signed must carry
// what makes it fresh and unique. It does not say what the bytes mean, so a record
// must be written so that two different records never have the same bytes. And it
// does not choose its own key or purpose: both must come from the code that is
// checking, never from the signature or the data it covers. Every error is a
// constant that says what went wrong in plain language and contains none of the
// data.
//
// # Grants
//
// [SignGrant] and [VerifyGrant] are the owner's permission for one agent to use
// one item: who (the hash of the agent's key), what (an item id), how (the hosts
// and programs, reveal, ask every time), until when, and which in a series (the
// serial). The signed bytes have fixed fields and length-prefixed lists, and what
// a host or a program may look like is strict, so one grant has one spelling.
// [VerifyGrant] cannot be called without the time, so the expiry cannot be
// forgotten. It does not say a grant is the newest or who is asking: the caller
// keeps the highest serial it has seen and has the agent prove its key.
//
// # The server's TLS certificate
//
// [NewTLSCertificate] makes the one certificate the server's TLS listener uses:
// self-signed, for a server only, with an ML-DSA-65 key, so that what proves the
// server is who it says is post-quantum as well as the key exchange. A client
// trusts it by holding the certificate itself, not through an authority.
// [TLSCertificate] checks a stored certificate against its key and the time and
// refuses anything that is not exactly what NewTLSCertificate makes. The result
// signs through the [SigningKey], so destroying the key stops the handshakes.
// The TLS key is a key of its own: the audit key and the owner's key are never
// used for it.
//
// # Splitting and combining
//
// [Split] divides a secret into [Share] objects, any threshold of which give it
// back with [Combine], and fewer of which say nothing about it, whatever a
// computer can try. It is Shamir's secret sharing from OpenBao's SDK, and nothing
// that divides a secret is written here: 2-of-2 is a threshold of 2 with 2 shares.
// What is split is a key, 16 to 1024 bytes, into at most 16 shares.
//
// A share is a versioned binary object with a strict parser ([ParseShare]): a
// share that was cut short, has something added, claims a threshold or size that
// no split makes, or sits at x = 0 (which would hand the secret to whoever wrote
// it) is refused on its own, and shares of different splits, thresholds or sizes
// are refused together. Like an [Identity], a Share never turns into text by
// accident, and [Share.Destroy] really overwrites its bytes.
//
// Split tries its own work before it hands it out: the shares must give the
// secret back, and fewer than the threshold must not. Given more shares than the
// threshold, Combine makes every extra one lead to the same secret, so a changed
// share is noticed when there is one to spare. With exactly the threshold number
// it cannot be: any shares at all lead to some secret, and nothing in a share is
// authenticated. The caller must therefore check what Combine returns against
// something it trusts, which for a key is that it parses as one identity with the
// public key on record.
package crypto
