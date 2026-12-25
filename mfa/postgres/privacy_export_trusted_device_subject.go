package mfapostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportTrustedDeviceSubjectMigrationSource optionally appends the
// nonpartial subject/device index needed to inspect complete retained device
// metadata. Base must contain the exact native issuance migration; allocate
// Version permanently after every Base version. Existing issuance/revocation
// histories, partial indexes, rows and events remain unchanged. This source
// enables no reader, trusted-device acceptance, tracked cut or privacy export;
// the existing TOTP-only exporter remains unchanged.
//
// Its one CREATE INDEX CONCURRENTLY stage uses TransactionModeNone through the
// native migrations Runner. It must not be wrapped in a schema transaction.
// Ordinary reads/writes remain available, but the build consumes disk/I/O and
// may wait for older transactions; the caller must bound the runner's lifetime.
// Failure can leave dirty history as well as a partial index. Verify the physical
// state and recover the exact version and checksum through Runner.Recover before
// retrying. No existing object is silently adopted. Reverting code can retain
// this additive index; no destructive down migration, rewrite or backfill is provided.
type PrivacyExportTrustedDeviceSubjectMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = PrivacyExportTrustedDeviceSubjectMigrationSource{}

// Load returns copied forward-only history without IO. Missing, substituted,
// duplicated or unordered native issuance history and invalid versions deny
// without a partial result. Cancellation and Base errors are preserved.
func (s PrivacyExportTrustedDeviceSubjectMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_trusted_device_subject_migration"}
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	value := reflect.ValueOf(s.Base)
	switch value.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil, invalid
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var issuance bool
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		switch step.Name() {
		case "identity_mfa_trusted_device_issuance":
			if issuance || step.UpSQL() != trustedDeviceIssueSQL || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			issuance = true
		case "identity_mfa_privacy_trusted_device_subject_index":
			return nil, invalid
		}
	}
	if !issuance {
		return nil, invalid
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_privacy_trusted_device_subject_index", migrations.TransactionModeNone, privacyTrustedDeviceSubjectIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

const privacyTrustedDeviceSubjectIndexSQL = `CREATE INDEX CONCURRENTLY mfa_trusted_device_privacy_subject ON identity_mfa.trusted_devices(tenant_id,user_id,device_id);`
