package postgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/risk"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (UserAnonymizeContributor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.UserAnonymizeContributor(redacted)")
}
func (UserAnonymizeContributor) LogValue() slog.Value {
	return slog.StringValue("postgres.UserAnonymizeContributor(redacted)")
}
func (UserAnonymizeContributor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (UserAnonymizeContributor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (durableCounterState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.durableCounterState(redacted)")
}
func (durableCounterState) LogValue() slog.Value {
	return slog.StringValue("postgres.durableCounterState(redacted)")
}
func (durableCounterState) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (durableCounterState) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (lockoutMutationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.lockoutMutationState(redacted)")
}
func (lockoutMutationState) LogValue() slog.Value {
	return slog.StringValue("postgres.lockoutMutationState(redacted)")
}
func (lockoutMutationState) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (lockoutMutationState) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (velocityJournal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.velocityJournal(redacted)")
}
func (velocityJournal) LogValue() slog.Value {
	return slog.StringValue("postgres.velocityJournal(redacted)")
}
func (velocityJournal) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (velocityJournal) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (velocityRecoveryLease) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.velocityRecoveryLease(redacted)")
}
func (velocityRecoveryLease) LogValue() slog.Value {
	return slog.StringValue("postgres.velocityRecoveryLease(redacted)")
}
func (velocityRecoveryLease) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (velocityRecoveryLease) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
