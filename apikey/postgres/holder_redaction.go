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

func (administrativeRevocationPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.administrativeRevocationPhase(redacted)")
}
func (administrativeRevocationPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.administrativeRevocationPhase(redacted)")
}
func (administrativeRevocationPhase) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (administrativeRevocationPhase) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (creationInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.creationInput(redacted)")
}
func (creationInput) LogValue() slog.Value {
	return slog.StringValue("postgres.creationInput(redacted)")
}
func (creationInput) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (creationInput) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (creationPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.creationPhase(redacted)")
}
func (creationPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.creationPhase(redacted)")
}
func (creationPhase) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (creationPhase) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (expiryPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.expiryPhase(redacted)")
}
func (expiryPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.expiryPhase(redacted)")
}
func (expiryPhase) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (expiryPhase) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
