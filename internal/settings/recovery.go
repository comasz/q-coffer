package settings

import "fmt"

// The bounds of the recovery kit settings. The recovery key is 77 characters
// long and the checksum at its end is the last six, so 16 characters is far
// short of the whole key, which the owner is never asked to type. At least four
// are asked for, so that a person who never saved the kit cannot pass the check
// by guessing: each character is one of 32, and four are a chance in a million.
const (
	minConfirmCharacters = 4
	maxConfirmCharacters = 16
	maxConfirmAttempts   = 10
)

// Recovery controls how setup checks that the owner can read the recovery kit
// before anything is kept.
type Recovery struct {
	// ConfirmCharacters is how many characters from the end of the recovery key
	// the owner types to show the saved kit can be read, 4 to 16.
	ConfirmCharacters int `toml:"confirm_characters"`
	// ConfirmAttempts is how many times the owner may try, 1 to 10. After that
	// setup stops and nothing is kept.
	ConfirmAttempts int `toml:"confirm_attempts"`
}

func (r Recovery) validate() error {
	if r.ConfirmCharacters < minConfirmCharacters || r.ConfirmCharacters > maxConfirmCharacters {
		return fmt.Errorf("recovery.confirm_characters must be between %d and %d", minConfirmCharacters, maxConfirmCharacters)
	}
	if r.ConfirmAttempts < 1 || r.ConfirmAttempts > maxConfirmAttempts {
		return fmt.Errorf("recovery.confirm_attempts must be between 1 and %d", maxConfirmAttempts)
	}
	return nil
}
