package organizationhttp

import (
	"fmt"
	"io"
	"log/slog"

	organization "github.com/faustbrian/go-organization"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (*adminRateState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organizationhttp.adminRateState(redacted)")
}
func (*adminRateState) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.adminRateState(redacted)")
}
func (*adminRateState) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (*adminRateState) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
