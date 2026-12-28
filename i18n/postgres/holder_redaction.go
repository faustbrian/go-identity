package postgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (DeletionPreferenceContributor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.DeletionPreferenceContributor(redacted)")
}
func (DeletionPreferenceContributor) LogValue() slog.Value {
	return slog.StringValue("postgres.DeletionPreferenceContributor(redacted)")
}
func (DeletionPreferenceContributor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (DeletionPreferenceContributor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (UserAnonymizePreferenceContributor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.UserAnonymizePreferenceContributor(redacted)")
}
func (UserAnonymizePreferenceContributor) LogValue() slog.Value {
	return slog.StringValue("postgres.UserAnonymizePreferenceContributor(redacted)")
}
func (UserAnonymizePreferenceContributor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (UserAnonymizePreferenceContributor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (preferenceStoreState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.preferenceStoreState(redacted)")
}
func (preferenceStoreState) LogValue() slog.Value {
	return slog.StringValue("postgres.preferenceStoreState(redacted)")
}
func (preferenceStoreState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (preferenceStoreState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// PreferenceStore redacts its own output but would otherwise promote
// LogValue from its embedded state.
func (PreferenceStore) LogValue() slog.Value {
	return slog.StringValue("postgres.PreferenceStore(redacted)")
}
