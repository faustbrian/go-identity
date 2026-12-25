package mfapostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TrustedDeviceRevokeProofOriginIndexMigrationSource appends the exact native
// consumed-proof origin access path used by committed revoke-output disposition.
// Base must include the original FactorVerificationMigrationSource and all three
// TrustedDeviceRevokeFactorMigrationSource purpose-admission phases. Allocate
// Version permanently after that history in the selected native namespace.
// It adds no authentication, ownership, uniqueness or cleanup authority.
//
// The one CREATE INDEX CONCURRENTLY stage uses TransactionModeNone through the
// native migrations runner. Install it before selecting dependent disposition.
// Build work consumes I/O/disk and can wait for old transactions; the caller
// owns a bounded runner context. A failed build can leave an invalid index and
// dirty history. Inspect the physical object, remove only confirmed partial
// effects concurrently, then use checksum-bound Runner.Recover before retrying.
// Same-name objects are not adopted. Runtime rollback can retain the additive
// index; there is no destructive down migration, row rewrite or backfill.
type TrustedDeviceRevokeProofOriginIndexMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = TrustedDeviceRevokeProofOriginIndexMigrationSource{}

// Load is pure and copies forward-only native history. Missing, substituted,
// duplicate or unordered original proof/purpose history and invalid versions
// return no partial source. Cancellation and Base errors are preserved.
func (s TrustedDeviceRevokeProofOriginIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "trusted_device_revoke_proof_origin_index_migration"}
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	v := reflect.ValueOf(s.Base)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if v.IsNil() {
			return nil, invalid
		}
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array, reflect.String, reflect.Struct, reflect.UnsafePointer:
		// Matches the sibling migration sources; s.Base == nil already rejected Invalid.
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var proofs bool
	matched := 0
	stages := []struct{ name, sql string }{
		{"identity_mfa_trusted_device_revoke_factor_expand", trustedDeviceRevokeFactorExpansionSQL},
		{"identity_mfa_trusted_device_revoke_factor_validate", trustedDeviceRevokeFactorValidationSQL},
		{"identity_mfa_trusted_device_revoke_factor_cutover", trustedDeviceRevokeFactorCutoverSQL},
	}
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == "identity_mfa_trusted_device_revoke_proof_origin_index" {
			return nil, invalid
		}
		previous = step.Version()
		if step.Name() == "identity_mfa_factor_verifications" {
			if proofs || matched != 0 || step.UpSQL() != factorVerificationSQL || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			proofs = true
		}
		for i, stage := range stages {
			if step.Name() != stage.name {
				continue
			}
			if !proofs || i != matched || step.UpSQL() != stage.sql || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			matched++
		}
	}
	if !proofs || matched != len(stages) {
		return nil, invalid
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_trusted_device_revoke_proof_origin_index", migrations.TransactionModeNone, trustedDeviceRevokeProofOriginIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// Keep the index nonunique: native disposition must detect ambiguous original
// use, not retroactively grant ownership by imposing a new uniqueness rule.
// proof_id supplies the native lookup's stable ordering and two-row ambiguity
// witness without scanning all of a subject's historical issued proofs.
const trustedDeviceRevokeProofOriginIndexSQL = `CREATE INDEX CONCURRENTLY mfa_trusted_device_revoke_proof_origin ON identity_mfa.factor_verifications(tenant_id,user_id,used_command_id,used_purpose,proof_id) WHERE used_purpose='identity.mfa.trusted-device-revoke' AND used_command_id IS NOT NULL;`
