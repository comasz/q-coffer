package crypto

import (
	"bytes"
	"errors"
	"io"
	"math"

	"filippo.io/age"
)

// Facts about the age file format that the limits below are built on. They are
// not settings: they describe what an age file can hold, not what the owner
// prefers.
const (
	// sealIntro is the first line of every age file.
	sealIntro = "age-encryption.org/v1\n"

	// hybridStanzaType is the type of the recipient stanza that a hybrid
	// post-quantum recipient writes. It is the only type Seal writes and the only
	// one Open accepts.
	hybridStanzaType = "mlkem768x25519"

	// maxFormatRecipients is the most recipient stanzas one age file may have.
	// The age library refuses to read a file with more, so a message sealed for
	// more recipients could never be opened. A test checks it against the library.
	maxFormatRecipients = 1024

	// An age file is encrypted in chunks of 64 KiB, each with a 16-byte tag.
	chunkSize     = 64 * 1024
	chunkOverhead = 16

	// headerBase and headerPerRecipient are generous upper bounds for the size of
	// the header (about 70 bytes and 1557 bytes for each recipient in age 1.3).
	// They only decide how large a file Open will start to look at; the exact
	// size is checked once the file is authenticated.
	headerBase         = 1024
	headerPerRecipient = 2048
)

// Limits bounds the size of what Seal and Open handle. Callers fill it from the
// settings (limits.max_secret_bytes or limits.max_metadata_bytes for the
// message, and limits.max_recipients). Both fields must be set: the zero Limits
// is refused with [ErrBadLimits], so that forgetting them can never mean "no
// limit".
//
// Open applies the limits too, because the data it reads may come from a
// server that is not trusted. Pass limits that are at least as generous as the
// ones the data was sealed with, or data sealed under a larger limit can no
// longer be opened.
type Limits struct {
	// MaxPlaintext is the largest message in bytes that Seal accepts and Open
	// returns.
	MaxPlaintext int

	// MaxRecipients is the most distinct recipients Seal seals a message for and
	// the most recipient stanzas Open accepts. It must not be more than 1024,
	// which is all one age file can hold.
	MaxRecipients int
}

func (l Limits) validate() error {
	if l.MaxPlaintext <= 0 || l.MaxRecipients <= 0 || l.MaxRecipients > maxFormatRecipients {
		return ErrBadLimits
	}
	return nil
}

// maxSealedSize is the size above which Open refuses to look at data at all. It
// is the size of the whole sealed message, the two header bytes included. It
// leaves some room above the largest message these limits allow, and it stops at
// the largest size there is, so that an absurdly large limit cannot overflow into
// a bound that refuses everything.
func (l Limits) maxSealedSize() int64 {
	message := int64(l.MaxPlaintext)
	extra := headerLen + headerBase + headerPerRecipient*int64(l.MaxRecipients) + (message/chunkSize+1)*chunkOverhead
	if message > math.MaxInt64-extra {
		return math.MaxInt64
	}
	return message + extra
}

// MaxSealedSize is the size in bytes of the largest sealed message, header
// included, that Open reads under these limits, and so the most that a store has
// any reason to keep for one value. It is zero if the limits are not valid.
func (l Limits) MaxSealedSize() int64 {
	if l.validate() != nil {
		return 0
	}
	return l.maxSealedSize()
}

// CheckSealed says whether data has the outer shape of a sealed message that
// [Open] would read under lim: the header of this format, a size within what the
// limits allow, and the first line of an age file. It decrypts nothing and has no
// key, so it cannot tell a whole message from a damaged one or from one sealed to
// somebody else; it exists so that a place that only stores ciphertext (the vault
// database, which never holds a key) can refuse plaintext, text or any other kind
// of object that was put where a sealed message belongs. It returns
// [ErrBadLimits], [ErrNotSealed], [ErrUnsupportedFormat] or [ErrTooLarge].
func CheckSealed(data []byte, lim Limits) error {
	if err := lim.validate(); err != nil {
		return err
	}
	_, err := ageFile(data, lim.maxSealedSize())
	return err
}

// Seal encrypts plaintext so that each of the recipients, and nobody else, can
// open it with [Open]. The result is a sealed message: the two-byte header that
// every q-coffer object starts with (the format version and the algorithm), then a
// standard age file. [AgeFile] returns that file, which the age tool decrypts
// ("age -d -i KEY FILE") with the identity of any one recipient.
//
// Every recipient is a hybrid post-quantum key (ML-KEM-768 with X25519), and
// that is the only kind of recipient there is, so a classic key cannot be
// sealed to. A recipient named twice is written once, and counts once towards
// the limit. Seal refuses an empty list ([ErrNoRecipients]), an empty
// [Recipient] ([ErrNoKey]), more distinct recipients than Limits.MaxRecipients
// ([ErrTooManyRecipients]), a message longer than Limits.MaxPlaintext
// ([ErrTooLarge]) and a recipient that cannot be encrypted to
// ([ErrUnusableRecipient]). On any error nothing is returned.
//
// Every call uses fresh randomness, so sealing the same message twice gives two
// different results. Seal does not change plaintext and does not keep it. The
// result does not hide how long the message is or how many recipients it has,
// and it does not say who sealed it: anyone who knows a recipient's public key
// can seal a message to it, so a reader that needs to know who wrote something
// must check a signature as well.
//
// Seal is safe for concurrent use.
func Seal(plaintext []byte, recipients []Recipient, lim Limits) ([]byte, error) {
	if err := lim.validate(); err != nil {
		return nil, err
	}
	if len(plaintext) > lim.MaxPlaintext {
		return nil, ErrTooLarge
	}
	targets, err := hybridTargets(recipients, lim.MaxRecipients)
	if err != nil {
		return nil, err
	}

	var sealed bytes.Buffer
	sealed.Write([]byte{formatV1, algAgeHybrid})
	w, err := age.Encrypt(&sealed, targets...)
	if err != nil {
		// With a valid list of hybrid recipients the only thing left that can go
		// wrong is encrypting to one of the keys (see ErrUnusableRecipient). The
		// library's own message is dropped: it quotes the key.
		return nil, ErrUnusableRecipient
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, ErrSealFailed
	}
	if err := w.Close(); err != nil {
		return nil, ErrSealFailed
	}
	return sealed.Bytes(), nil
}

// hybridTargets turns the recipients into the age library's recipients, leaving
// out the ones named twice. It reads each recipient's text again, rather than
// trusting what is in memory, so a Recipient stays nothing but text.
func hybridTargets(recipients []Recipient, most int) ([]age.Recipient, error) {
	if len(recipients) == 0 {
		return nil, ErrNoRecipients
	}
	seen := make(map[Recipient]struct{}, min(len(recipients), most))
	targets := make([]age.Recipient, 0, min(len(recipients), most))
	for _, r := range recipients {
		if r.IsZero() {
			return nil, ErrNoKey
		}
		if _, dup := seen[r]; dup {
			continue
		}
		if len(targets) == most {
			return nil, ErrTooManyRecipients
		}
		seen[r] = struct{}{}
		target, err := age.ParseHybridRecipient(r.text)
		if err != nil {
			// A Recipient is always a valid key, so this cannot happen. If it
			// does, the library's message would quote the key, so it is dropped.
			return nil, ErrMalformedKey
		}
		targets = append(targets, target)
	}
	return targets, nil
}

// Open decrypts a sealed message that [Seal] made, using the identity of one of
// its recipients. It returns all of the message or nothing: the whole file is
// checked, to its last byte, before any plaintext is returned. Data that was cut
// short, added to, rearranged or changed anywhere gives an error and no
// plaintext, however cleverly it was done.
//
// The header comes first. Data that starts with a format version or an algorithm
// that this version does not know is refused as such, whatever follows, and so is
// a plain age file, which has no header: it can only have come from outside
// q-coffer. The two header bytes are not protected by the encryption, so they say
// which reader to use and nothing more; whatever must be sure that a stored message
// is the one that was stored covers every byte of it, these two included.
//
// The errors say what went wrong, in plain language, and never contain any of
// the data:
//
//   - [ErrNoKey]: the identity is nil, empty or destroyed.
//   - [ErrUnsupportedFormat]: it starts with a format version or algorithm that
//     this version of q-coffer does not know.
//   - [ErrTooLarge]: the data is larger than the limits allow.
//   - [ErrNotSealed]: it has fewer than two bytes, or no age file after the
//     header.
//   - [ErrTooManyRecipients]: it names more recipients than Limits.MaxRecipients.
//   - [ErrUnsupportedSealed]: it is also meant for a key that is not a hybrid
//     post-quantum key, which q-coffer never writes and never accepts, even where
//     the age specification says such a recipient can be ignored.
//   - [ErrWrongKey]: it is sealed for other keys. Sealed data does not say who
//     it is for, so a damaged part meant for this key reads the same way.
//   - [ErrCorrupt]: the header or the message was damaged or changed.
//
// The caller owns the returned slice, which is new and shares nothing with
// sealed, and should erase it with clear when done. Open does not change
// sealed. Go cannot erase the copies of the message that the age library makes
// while decrypting, so this is a best effort.
//
// Open is safe for concurrent use.
func Open(sealed []byte, id *Identity, lim Limits) ([]byte, error) {
	if err := lim.validate(); err != nil {
		return nil, err
	}
	key := id.loadKey()
	if key == nil {
		return nil, ErrNoKey
	}
	return open(sealed, key, lim, func(n int) []byte { return make([]byte, n) })
}

// open is Open once the limits and the key are known to be good. The key is a
// plain age.Identity and the allocation of the result is a parameter, so that a
// test can watch whether the key is tried at all, and look at the buffer that
// failed data was decrypted into.
func open(sealed []byte, key age.Identity, lim Limits, alloc func(size int) []byte) ([]byte, error) {
	file, err := ageFile(sealed, lim.maxSealedSize())
	if err != nil {
		return nil, err
	}

	policy := &openPolicy{key: key, most: lim.MaxRecipients}
	// DecryptReaderAt decrypts and checks the last chunk of the file before it
	// returns, which proves where the message ends and how long it is. That lets
	// the size be checked against the limit, and the result allocated once at the
	// right size, before any of the message is decrypted into memory.
	message, size, err := age.DecryptReaderAt(bytes.NewReader(file), int64(len(file)), policy)
	if err != nil {
		return nil, policy.classify(err)
	}
	if size > int64(lim.MaxPlaintext) {
		return nil, ErrTooLarge
	}

	out := alloc(int(size))
	n, err := message.ReadAt(out, 0)
	if int64(n) != size || (err != nil && !errors.Is(err, io.EOF)) {
		// A chunk in the middle did not check out. Whatever was decrypted before
		// it is erased, and none of it is returned.
		clear(out)
		return nil, ErrCorrupt
	}
	return out, nil
}

// ageFile returns the age file inside a sealed message. It shares memory with
// sealed. It checks, in this order, the header, then that sealed is no larger than
// most bytes, then that the file starts like an age file.
//
// The header comes first, as in every other object, so that a message of a later
// format, which may well be larger, is reported as one that is not known and not
// as one that is too large. The size comes before anything else is looked at. The
// first line is checked here, rather than left to the library, so that something
// that is not an age file at all is told apart from a damaged one, and because the
// library's message quotes the start of what it was given.
func ageFile(sealed []byte, most int64) ([]byte, error) {
	if err := checkHeader(sealed, algAgeHybrid, ErrNotSealed); err != nil {
		return nil, err
	}
	if int64(len(sealed)) > most {
		return nil, ErrTooLarge
	}
	file := sealed[headerLen:]
	if !bytes.HasPrefix(file, []byte(sealIntro)) {
		return nil, ErrNotSealed
	}
	return file, nil
}

// AgeFile returns the age file inside a sealed message: what [Seal] wrote, without
// the two header bytes. It is what a backup or an export writes, so that people can
// decrypt it with the age tool and their recovery key, without q-coffer
// ("age -d -i KEY FILE").
//
// It checks the header and that what follows starts like an age file
// ([ErrUnsupportedFormat], [ErrNotSealed]) and nothing else: it decrypts nothing,
// and it does not check that the file is whole, is meant for hybrid recipients only
// or is not larger than some limit. That is for [Open], and a message that Open
// refuses is not made better by being exported. The caller owns the returned
// slice, which is new and shares nothing with sealed.
func AgeFile(sealed []byte) ([]byte, error) {
	file, err := ageFile(sealed, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(file), nil
}

// openPolicy is the age.Identity that Open gives the library. Before the real
// key is tried it applies q-coffer's rules to the header, which the library has
// parsed by then, and it remembers which rule refused the file, because the
// library does not pass on errors in a form that can be told apart.
type openPolicy struct {
	key     age.Identity
	most    int
	refusal error // the rule that refused the file, if one did
}

// Unwrap implements age.Identity.
func (p *openPolicy) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) > p.most {
		p.refusal = ErrTooManyRecipients
		return nil, p.refusal
	}
	for _, s := range stanzas {
		if s.Type != hybridStanzaType {
			p.refusal = ErrUnsupportedSealed
			return nil, p.refusal
		}
	}
	return p.key.Unwrap(stanzas)
}

// classify turns an error from the library into one of the package's own.
func (p *openPolicy) classify(err error) error {
	var noMatch *age.NoIdentityMatchError
	switch {
	case p.refusal != nil:
		return p.refusal
	case errors.As(err, &noMatch):
		return ErrWrongKey
	default:
		return ErrCorrupt
	}
}
