// Package jsonsites exercises redactguard's json call-site check.
package jsonsites

import (
	"encoding/json"
	"errors"
	"fmt"
)

var errRefused = errors.New("refused")

// Secret redacts and refuses JSON both ways.
type Secret struct{ Value string }

func (Secret) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("jsonsites.Secret(redacted)")) }
func (Secret) MarshalJSON() ([]byte, error) { return nil, errRefused }
func (Secret) MarshalText() ([]byte, error) { return nil, errRefused }
func (*Secret) UnmarshalJSON([]byte) error  { return errRefused }

// Holder reaches the secret through an exported field.
type Holder struct{ Inner struct{ S Secret } }

// Tagged hides the secret from JSON.
type Tagged struct {
	S Secret `json:"-"`
}

// Cleared reaches the secret through a field the allowlist clears.
type Cleared struct{ S Secret }

// canonical re-encodes its decoded target, as the sealed-output decoders do.
func canonical(plain []byte, target any) error {
	if err := json.Unmarshal(plain, target); err != nil {
		return err
	}
	_, err := json.Marshal(target)
	return err
}

// Sites writes and reads each case.
func Sites(plain []byte) {
	_, _ = json.Marshal(Holder{})
	_, _ = json.Marshal(Tagged{})
	_, _ = json.Marshal(Cleared{})
	var holder Holder
	_ = canonical(plain, &holder)
	var secret Secret
	_ = json.Unmarshal(plain, &secret)
}
