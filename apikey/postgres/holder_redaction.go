package postgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/apikey"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (OrganizationDeletionAPIKeyConsumer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OrganizationDeletionAPIKeyConsumer(redacted)")
}
func (OrganizationDeletionAPIKeyConsumer) LogValue() slog.Value {
	return slog.StringValue("postgres.OrganizationDeletionAPIKeyConsumer(redacted)")
}
func (OrganizationDeletionAPIKeyConsumer) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (OrganizationDeletionAPIKeyConsumer) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
