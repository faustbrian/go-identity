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

func (AdminMFARecoveryIssueExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AdminMFARecoveryIssueExecutor(redacted)")
}
func (AdminMFARecoveryIssueExecutor) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueExecutor(redacted)")
}
func (AdminMFARecoveryIssueExecutor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueExecutor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AnonymizedSessionCacheCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AnonymizedSessionCacheCompletion(redacted)")
}
func (AnonymizedSessionCacheCompletion) LogValue() slog.Value {
	return slog.StringValue("postgres.AnonymizedSessionCacheCompletion(redacted)")
}
func (AnonymizedSessionCacheCompletion) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AnonymizedSessionCacheCompletion) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AnonymizedSessionCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AnonymizedSessionCompletion(redacted)")
}
func (AnonymizedSessionCompletion) LogValue() slog.Value {
	return slog.StringValue("postgres.AnonymizedSessionCompletion(redacted)")
}
func (AnonymizedSessionCompletion) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AnonymizedSessionCompletion) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OrganizationDeletionSessionConsumer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OrganizationDeletionSessionConsumer(redacted)")
}
func (OrganizationDeletionSessionConsumer) LogValue() slog.Value {
	return slog.StringValue("postgres.OrganizationDeletionSessionConsumer(redacted)")
}
func (OrganizationDeletionSessionConsumer) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OrganizationDeletionSessionConsumer) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (PrivacyDownloadIssuer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyDownloadIssuer(redacted)")
}
func (PrivacyDownloadIssuer) LogValue() slog.Value {
	return slog.StringValue("postgres.PrivacyDownloadIssuer(redacted)")
}
func (PrivacyDownloadIssuer) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PrivacyDownloadIssuer) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (PrivacyDownloader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyDownloader(redacted)")
}
func (PrivacyDownloader) LogValue() slog.Value {
	return slog.StringValue("postgres.PrivacyDownloader(redacted)")
}
func (PrivacyDownloader) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (PrivacyDownloader) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (cookieUpdateProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.cookieUpdateProfile(redacted)")
}
func (cookieUpdateProfile) LogValue() slog.Value {
	return slog.StringValue("postgres.cookieUpdateProfile(redacted)")
}
func (cookieUpdateProfile) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (cookieUpdateProfile) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (oauthAccountSelectionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.oauthAccountSelectionState(redacted)")
}
func (oauthAccountSelectionState) LogValue() slog.Value {
	return slog.StringValue("postgres.oauthAccountSelectionState(redacted)")
}
func (oauthAccountSelectionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (oauthAccountSelectionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (sessionSnapshotCandidate) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.sessionSnapshotCandidate(redacted)")
}
func (sessionSnapshotCandidate) LogValue() slog.Value {
	return slog.StringValue("postgres.sessionSnapshotCandidate(redacted)")
}
func (sessionSnapshotCandidate) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (sessionSnapshotCandidate) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (adminRevokeAllParticipant) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.adminRevokeAllParticipant(redacted)")
}
func (adminRevokeAllParticipant) LogValue() slog.Value {
	return slog.StringValue("postgres.adminRevokeAllParticipant(redacted)")
}
func (adminRevokeAllParticipant) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (adminRevokeAllParticipant) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (activeSessionRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.activeSessionRequest(redacted)")
}
func (activeSessionRequest) LogValue() slog.Value {
	return slog.StringValue("postgres.activeSessionRequest(redacted)")
}
func (activeSessionRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (activeSessionRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// The stored session records below hold the session lookup and CSRF
// digests and are persisted as JSON, so they redact fmt and slog only.
func (storedRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.storedRecord(redacted)")
}
func (storedRecord) LogValue() slog.Value {
	return slog.StringValue("postgres.storedRecord(redacted)")
}

func (mfaRecoveryDispositionRow) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.mfaRecoveryDispositionRow(redacted)")
}
func (mfaRecoveryDispositionRow) LogValue() slog.Value {
	return slog.StringValue("postgres.mfaRecoveryDispositionRow(redacted)")
}
func (mfaRecoveryDispositionRow) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaRecoveryDispositionRow) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
