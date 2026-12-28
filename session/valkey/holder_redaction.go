package sessionvalkey

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (OrganizationDeletionCacheConsumer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionvalkey.OrganizationDeletionCacheConsumer(redacted)")
}
func (OrganizationDeletionCacheConsumer) LogValue() slog.Value {
	return slog.StringValue("sessionvalkey.OrganizationDeletionCacheConsumer(redacted)")
}
func (OrganizationDeletionCacheConsumer) MarshalJSON() ([]byte, error) { return nil, ErrInvalidInput }
func (OrganizationDeletionCacheConsumer) MarshalText() ([]byte, error) { return nil, ErrInvalidInput }
