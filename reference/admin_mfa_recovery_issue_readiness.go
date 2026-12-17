package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

func adminMFARecoveryIssueMigrationOwners() []ModuleID {
	return []ModuleID{"identity/postgres", "identity/session/postgres", "identity/mfa/postgres",
		"capability/postgres/identity", "identity/delivery/postgres", "identity/risk/postgres",
		"audit/postgres", "outbox/postgres/identity"}
}

func adminMFARecoveryIssueMigrationStatusesReady(statuses []ModuleMigrationStatus) bool {
	expected := adminMFARecoveryIssueMigrationOwners()
	if len(statuses) != len(expected) {
		return false
	}
	for _, owner := range expected {
		matches := 0
		for _, status := range statuses {
			if status.Module != string(owner) {
				continue
			}
			if status.Compatibility != MigrationCompatible {
				return false
			}
			matches++
		}
		if matches != 1 {
			return false
		}
	}
	return true
}

// Invoke during Initialize before publishing features.ready. Native module
// receipt compatibility is necessary but does not prove a concurrent index is
// live; verify its actual fixed catalog identity as well. This never repairs,
// migrates, adopts, captures approval, issues or performs a reset.
func (s StoreSet) requireAdminMFARecoveryIssueMigrations(ctx context.Context) error {
	if s.state == nil || s.state.features == nil || s.state.features.adminMFARecoveryIssue == nil {
		return identity.UnavailableError{}
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: adminMFARecoveryIssueMigrationOwners()})
	if err != nil {
		return err
	}
	if !adminMFARecoveryIssueMigrationStatusesReady(checked.Statuses) {
		return identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	present, err := readinessSchemaPresent(ctx, s.state, catalog)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	var capabilityReady bool
	// Constant OID point lookups inspect only this native table's metadata;
	// there is no capability/customer-row scan or mutable request binding.
	err = s.state.pool.Raw().QueryRow(ctx, adminMFARecoveryIssueCapabilityReadySQL).Scan(&capabilityReady)
	if err != nil {
		return checkFailure(ctx, err)
	}
	if !capabilityReady {
		return identity.UnavailableError{}
	}
	return nil
}

const adminMFARecoveryIssueCapabilityReadySQL = `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_admin_mfa_recovery_supersession_candidates')
  AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
  AND i.indisvalid AND i.indisready AND i.indislive)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
  AND c.conname='capability_magiclink_supersession_shape' AND c.contype='c' AND c.convalidated
  AND position('identity.mfa.admin-account-recovery' in pg_catalog.pg_get_constraintdef(c.oid))>0)`
