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

func (approvalPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.approvalPhase(redacted)")
}
func (approvalPhase) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.approvalPhase(redacted)")
}
func (approvalPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (approvalPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (authenticatedActor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.authenticatedActor(redacted)")
}
func (authenticatedActor) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.authenticatedActor(redacted)")
}
func (authenticatedActor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (authenticatedActor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedApprovalInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.keyedApprovalInvocation(redacted)")
}
func (keyedApprovalInvocation) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.keyedApprovalInvocation(redacted)")
}
func (keyedApprovalInvocation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedApprovalInvocation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedDirectStartInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.keyedDirectStartInvocation(redacted)")
}
func (keyedDirectStartInvocation) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.keyedDirectStartInvocation(redacted)")
}
func (keyedDirectStartInvocation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedDirectStartInvocation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedRequestInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.keyedRequestInvocation(redacted)")
}
func (keyedRequestInvocation) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.keyedRequestInvocation(redacted)")
}
func (keyedRequestInvocation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedRequestInvocation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedStartInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "impersonationpostgres.keyedStartInvocation(redacted)")
}
func (keyedStartInvocation) LogValue() slog.Value {
	return slog.StringValue("impersonationpostgres.keyedStartInvocation(redacted)")
}
func (keyedStartInvocation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (keyedStartInvocation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
