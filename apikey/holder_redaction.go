package apikey

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (AuthenticatorAdapter) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.AuthenticatorAdapter(redacted)")
}
func (AuthenticatorAdapter) LogValue() slog.Value {
	return slog.StringValue("apikey.AuthenticatorAdapter(redacted)")
}
func (AuthenticatorAdapter) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (AuthenticatorAdapter) MarshalText() ([]byte, error) { return nil, ErrDisclosure }

func (PositiveProjectionCodec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.PositiveProjectionCodec(redacted)")
}
func (PositiveProjectionCodec) LogValue() slog.Value {
	return slog.StringValue("apikey.PositiveProjectionCodec(redacted)")
}
func (PositiveProjectionCodec) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (PositiveProjectionCodec) MarshalText() ([]byte, error) { return nil, ErrDisclosure }

func (pepperState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.pepperState(redacted)")
}
func (pepperState) LogValue() slog.Value         { return slog.StringValue("apikey.pepperState(redacted)") }
func (pepperState) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (pepperState) MarshalText() ([]byte, error) { return nil, ErrDisclosure }
