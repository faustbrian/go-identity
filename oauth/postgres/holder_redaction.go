package postgres

import (
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (OneTapCompletionService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OneTapCompletionService(redacted)")
}
func (OneTapCompletionService) LogValue() slog.Value {
	return slog.StringValue("postgres.OneTapCompletionService(redacted)")
}
func (OneTapCompletionService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (OneTapCompletionService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (OneTapLinkCompletionService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OneTapLinkCompletionService(redacted)")
}
func (OneTapLinkCompletionService) LogValue() slog.Value {
	return slog.StringValue("postgres.OneTapLinkCompletionService(redacted)")
}
func (OneTapLinkCompletionService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (OneTapLinkCompletionService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (OneTapStartService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OneTapStartService(redacted)")
}
func (OneTapStartService) LogValue() slog.Value {
	return slog.StringValue("postgres.OneTapStartService(redacted)")
}
func (OneTapStartService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (OneTapStartService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (anonymizationLedger) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.anonymizationLedger(redacted)")
}
func (anonymizationLedger) LogValue() slog.Value {
	return slog.StringValue("postgres.anonymizationLedger(redacted)")
}
func (anonymizationLedger) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (anonymizationLedger) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (linkTokenPresentation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.linkTokenPresentation(redacted)")
}
func (linkTokenPresentation) LogValue() slog.Value {
	return slog.StringValue("postgres.linkTokenPresentation(redacted)")
}
func (linkTokenPresentation) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (linkTokenPresentation) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (oneTapCallbackPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.oneTapCallbackPhase(redacted)")
}
func (oneTapCallbackPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.oneTapCallbackPhase(redacted)")
}
func (oneTapCallbackPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapCallbackPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (oneTapLinkCallbackPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.oneTapLinkCallbackPhase(redacted)")
}
func (oneTapLinkCallbackPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.oneTapLinkCallbackPhase(redacted)")
}
func (oneTapLinkCallbackPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapLinkCallbackPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (signinPopupPresentation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.signinPopupPresentation(redacted)")
}
func (signinPopupPresentation) LogValue() slog.Value {
	return slog.StringValue("postgres.signinPopupPresentation(redacted)")
}
func (signinPopupPresentation) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinPopupPresentation) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

func (signinTokenPresentation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.signinTokenPresentation(redacted)")
}
func (signinTokenPresentation) LogValue() slog.Value {
	return slog.StringValue("postgres.signinTokenPresentation(redacted)")
}
func (signinTokenPresentation) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinTokenPresentation) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
