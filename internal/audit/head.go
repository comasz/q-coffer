package audit

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/store"
)

// Head is the number and the hash of the newest entry of the log. A reader that
// keeps the head of a log it has checked can later tell whether entries up to it
// were removed or rewritten, which the log cannot tell about itself.
type Head = store.AuditHead

// ErrBadHead means text is not a kept head. It is a constant: it never repeats
// what was typed.
var ErrBadHead = errors.New("this is not a head of the audit log: it should look like 42: followed by 128 characters 0-9 and a-f, exactly as q-coffer printed it")

// FormatHead writes a head as its entry number, a colon and the hash in 128
// lower-case hex characters, the form [ParseHead] reads. The head of an empty log
// has nothing to keep and is written as "0", which ParseHead refuses.
func FormatHead(h Head) string {
	if h.Seq == 0 {
		return "0"
	}
	return strconv.FormatUint(h.Seq, 10) + ":" + hex.EncodeToString(h.Hash[:])
}

// ParseHead reads what [FormatHead] writes, and nothing else: a number from 1 to
// the largest the log can hold, written without a sign, spaces or leading zeros,
// then a colon, then exactly 128 lower-case hex characters that are not all
// zeros. One head has exactly one spelling.
func ParseHead(text string) (Head, error) {
	num, hash, ok := strings.Cut(text, ":")
	if !ok || num == "" || len(num) > 19 || num[0] == '0' || len(hash) != 2*crypto.AuditHashSize {
		return Head{}, ErrBadHead
	}
	for _, c := range []byte(num) {
		if c < '0' || c > '9' {
			return Head{}, ErrBadHead
		}
	}
	seq, err := strconv.ParseUint(num, 10, 63)
	if err != nil {
		return Head{}, ErrBadHead
	}
	for _, c := range []byte(hash) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return Head{}, ErrBadHead
		}
	}
	var h Head
	h.Seq = seq
	if _, err := hex.Decode(h.Hash[:], []byte(hash)); err != nil || h.Hash.IsZero() {
		return Head{}, ErrBadHead
	}
	return h, nil
}
