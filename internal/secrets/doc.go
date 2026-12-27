// Package secrets is the owner's side of keeping secrets: it seals a new secret
// to the owner and the recovery key, signs it, hands it to the vault, and reads
// the list back by opening the sealed names with the owner's key.
//
// The vault never sees a value, a name or a note: all three are sealed here, on
// the owner's device, before anything is stored. Two keys are trusted here and
// neither is taken from the vault's own list of keys: the owner's, which comes
// from the keys folder of this device and checks every signature on what is
// read, and the recovery key, which is taken only through the record the owner
// signed (see [store.Store.TrustedRecipient]). A vault whose file somebody
// changed can lose or hide secrets, but it cannot get one sealed to a key of its
// own, and it cannot make the owner read a name or a value that the owner did not
// write.
//
// Items are never sealed to the break-glass key: that is only ever done by the
// break-glass code, never by an ordinary add.
package secrets
