package impersonationpostgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (UserAnonymizeReasonContributor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.UserAnonymizeReasonContributor(redacted)")
}
func (UserAnonymizeReasonContributor) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.UserAnonymizeReasonContributor(redacted)")
}
func (UserAnonymizeReasonContributor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (UserAnonymizeReasonContributor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
