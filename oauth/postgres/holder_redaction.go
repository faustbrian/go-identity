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

func (keyedUnlinkPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.keyedUnlinkPhase(redacted)")
}
func (keyedUnlinkPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.keyedUnlinkPhase(redacted)")
}
func (keyedUnlinkPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (keyedUnlinkPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (logoutStartPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.logoutStartPhase(redacted)")
}
func (logoutStartPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.logoutStartPhase(redacted)")
}
func (logoutStartPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (logoutStartPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.oneTapCallbackRequest(redacted)")
}
func (oneTapCallbackRequest) LogValue() slog.Value {
	return slog.StringValue("postgres.oneTapCallbackRequest(redacted)")
}
func (oneTapCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapCallbackRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapLinkStart) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.oneTapLinkStart(redacted)")
}
func (oneTapLinkStart) LogValue() slog.Value {
	return slog.StringValue("postgres.oneTapLinkStart(redacted)")
}
func (oneTapLinkStart) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (oneTapLinkStart) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (providerAccessTokenPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerAccessTokenPhase(redacted)")
}
func (providerAccessTokenPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.providerAccessTokenPhase(redacted)")
}
func (providerAccessTokenPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (providerAccessTokenPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (providerRefreshPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerRefreshPhase(redacted)")
}
func (providerRefreshPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.providerRefreshPhase(redacted)")
}
func (providerRefreshPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (providerRefreshPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (proxyPreviewBindPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.proxyPreviewBindPhase(redacted)")
}
func (proxyPreviewBindPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.proxyPreviewBindPhase(redacted)")
}
func (proxyPreviewBindPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (proxyPreviewBindPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (proxyPreviewCallbackInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.proxyPreviewCallbackInput(redacted)")
}
func (proxyPreviewCallbackInput) LogValue() slog.Value {
	return slog.StringValue("postgres.proxyPreviewCallbackInput(redacted)")
}
func (proxyPreviewCallbackInput) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (proxyPreviewCallbackInput) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (reauthenticationPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.reauthenticationPhase(redacted)")
}
func (reauthenticationPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.reauthenticationPhase(redacted)")
}
func (reauthenticationPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (reauthenticationPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (reauthenticationStartPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.reauthenticationStartPhase(redacted)")
}
func (reauthenticationStartPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.reauthenticationStartPhase(redacted)")
}
func (reauthenticationStartPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (reauthenticationStartPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (rpDenialPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.rpDenialPhase(redacted)")
}
func (rpDenialPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.rpDenialPhase(redacted)")
}
func (rpDenialPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (rpDenialPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (rpStartPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.rpStartPhase(redacted)")
}
func (rpStartPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.rpStartPhase(redacted)")
}
func (rpStartPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (rpStartPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinBrowserScope) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.signinBrowserScope(redacted)")
}
func (signinBrowserScope) LogValue() slog.Value {
	return slog.StringValue("postgres.signinBrowserScope(redacted)")
}
func (signinBrowserScope) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinBrowserScope) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinCallbackPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.signinCallbackPhase(redacted)")
}
func (signinCallbackPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.signinCallbackPhase(redacted)")
}
func (signinCallbackPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinCallbackPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinStartPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.signinStartPhase(redacted)")
}
func (signinStartPhase) LogValue() slog.Value {
	return slog.StringValue("postgres.signinStartPhase(redacted)")
}
func (signinStartPhase) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (signinStartPhase) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
