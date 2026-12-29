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

func (activeTeamSetState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organizationhttp.activeTeamSetState(redacted)")
}
func (activeTeamSetState) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.activeTeamSetState(redacted)")
}
func (activeTeamSetState) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (activeTeamSetState) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (invitationInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organizationhttp.invitationInput(redacted)")
}
func (invitationInput) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.invitationInput(redacted)")
}
func (invitationInput) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (invitationInput) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (requestInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organizationhttp.requestInput(redacted)")
}
func (requestInput) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.requestInput(redacted)")
}
func (requestInput) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (requestInput) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
