// Package seen is what the owner's device remembers of the vault: the newest
// version of each secret that it has checked, so that a vault which later shows an
// older version, a different version under the same number, or no secret where
// there was one, is noticed.
//
// A signature shows that a version is the owner's. It cannot show that the version
// is the newest: a vault that hides the newest versions of a secret shows an older
// one with its own good signature. Only a reader that kept the highest number it
// saw can tell, and it cannot keep it in the vault, which is the party that rolls
// back. So the memory is a folder on the owner's own computer, next to the owner's
// keys.
//
// The folder holds one small file for each version that was the newest when it was
// seen, named by the item and the number, and a file is only ever added, never
// changed. That is the whole design: two commands that run at the same time
// cannot lose each other's note, a power cut leaves a file whole or not there, and
// a version that is remembered can only go up. Files for older versions of the
// same item are removed once a newer one is safely there; the highest number is
// what counts, and a leftover older file changes nothing.
//
// What it does not do: a computer that has no memory of the vault (a new one, or
// one where the memory was forgotten) takes what the vault shows as its starting
// point, on trust, and a vault that was already rolled back at that moment is not
// noticed. Someone who can write the folder can take the memory away; they can
// already read everything else the owner's computer holds.
//
// The memory holds no name, no note and no value: an item's random id, a version
// number and a digest of the signed record. It does no cryptography of its own.
package seen
