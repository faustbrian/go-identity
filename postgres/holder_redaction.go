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

func (AdminRoleService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AdminRoleService(redacted)")
}
func (AdminRoleService) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminRoleService(redacted)")
}
func (AdminRoleService) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (AdminRoleService) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (AdminUserDeleteService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AdminUserDeleteService(redacted)")
}
func (AdminUserDeleteService) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminUserDeleteService(redacted)")
}
func (AdminUserDeleteService) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (AdminUserDeleteService) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (PlatformCatalogService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PlatformCatalogService(redacted)")
}
func (PlatformCatalogService) LogValue() slog.Value {
	return slog.StringValue("postgres.PlatformCatalogService(redacted)")
}
func (PlatformCatalogService) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (PlatformCatalogService) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (PlatformCatalogSetup) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PlatformCatalogSetup(redacted)")
}
func (PlatformCatalogSetup) LogValue() slog.Value {
	return slog.StringValue("postgres.PlatformCatalogSetup(redacted)")
}
func (PlatformCatalogSetup) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (PlatformCatalogSetup) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (PrivacyExportWorkerStore) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyExportWorkerStore(redacted)")
}
func (PrivacyExportWorkerStore) LogValue() slog.Value {
	return slog.StringValue("postgres.PrivacyExportWorkerStore(redacted)")
}
func (PrivacyExportWorkerStore) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (PrivacyExportWorkerStore) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

func (privacyWorkerJob) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.privacyWorkerJob(redacted)")
}
func (privacyWorkerJob) LogValue() slog.Value {
	return slog.StringValue("postgres.privacyWorkerJob(redacted)")
}
func (privacyWorkerJob) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }
func (privacyWorkerJob) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }
