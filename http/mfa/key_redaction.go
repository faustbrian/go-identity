package mfahttp

import (
	"fmt"
	"github.com/faustbrian/go-identity/session"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x securityKeyAssertState) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (securityKeyAssertState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x securityKeyAssertState) MarshalText() ([]byte, error) { return x.MarshalJSON() }
