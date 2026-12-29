package magiclinkpostgres

import (
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (ConsumeService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkpostgres.ConsumeService(redacted)")
}
func (ConsumeService) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.ConsumeService(redacted)")
}
func (ConsumeService) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (ConsumeService) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (requestPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkpostgres.requestPhase(redacted)")
}
func (requestPhase) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.requestPhase(redacted)")
}
func (requestPhase) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (requestPhase) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (RequestDeliveryConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkpostgres.RequestDeliveryConfig(redacted)")
}
func (RequestDeliveryConfig) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.RequestDeliveryConfig(redacted)")
}
func (RequestDeliveryConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (RequestDeliveryConfig) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (consumePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkpostgres.consumePhase(redacted)")
}
func (consumePhase) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.consumePhase(redacted)")
}
func (consumePhase) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (consumePhase) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (requestKey) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkpostgres.requestKey(redacted)")
}
func (requestKey) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.requestKey(redacted)")
}
func (requestKey) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (requestKey) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
