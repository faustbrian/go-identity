package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// The caller must retain the exact admitted, unheld user's primary lock until
// acknowledgement commits. Selected physical history is required even when an
// earlier class contains residue; missing storage cannot establish a drain.
func hasAnonymizedSessionResidue(ctx context.Context, reader snapshotSweepStorageReader, config Config, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	if ctx == nil || reader == nil || !validSchema(config.Schema) || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return false, identity.InvalidInputError{Field: "session_anonymization_residual"}
	}
	call, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return false, readError(call, err)
	}
	if err := requireAccountMemberSweepIndex(call, reader, config.Schema); err != nil {
		return false, err
	}
	if err := requireUpdateSnapshotSweepStorage(call, reader, config.Schema); err != nil {
		return false, err
	}
	if err := requireRotationSnapshotSweepStorage(call, reader, config.Schema); err != nil {
		return false, err
	}
	if err := requireOrganizationSelectionSnapshotSweepStorage(call, reader, config.Schema); err != nil {
		return false, err
	}
	if err := requireSSORecoverySweepStorage(call, reader, config.Schema); err != nil {
		return false, err
	}
	if err := requireSSOPreAuthSweepStorage(call, reader, config.Schema); err != nil {
		return false, err
	}
	aliasesInstalled, err := bearerAliasInstalled(call, reader, pgx.Identifier{config.Schema}.Sanitize())
	if err != nil {
		return false, err
	}
	if aliasesInstalled {
		remaining, err := hasBearerAliasPayloads(call, reader, pgx.Identifier{config.Schema}.Sanitize(), string(scope.TenantID), string(scope.UserID))
		if err != nil || remaining {
			return remaining, err
		}
	}
	var remaining bool
	err = reader.QueryRow(call, anonymizedSessionResidueSQL(config.Schema), string(scope.TenantID), string(scope.UserID)).Scan(&remaining)
	if err != nil || call.Err() != nil {
		// A scalar EXISTS always returns one row. Missing or invalid selected
		// history is unavailable, not an absent record or an empty result.
		return false, readError(call, nil)
	}
	return remaining, nil
}

func anonymizedSessionResidueSQL(schema string) string {
	table := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
	projection := table("sso_preauth_recipient_id") + "(record)"
	// Retain the native index order on the two non-partial probes. Plain
	// EXISTS can prefer a whole-table scan for a skewed tenant/subject miss.
	return `SELECT
 COALESCE((SELECT true FROM ` + table("sessions") + ` WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id LIMIT 1), false)
 OR EXISTS (SELECT 1 FROM ` + table("session_account_members") + ` WHERE tenant_id=$1 AND user_id=$2)
 OR COALESCE((SELECT true FROM ` + table("last_login_methods") + ` WHERE tenant_id=$1 AND user_id=$2 ORDER BY namespace LIMIT 1), false)
 OR EXISTS (SELECT 1 FROM ` + table("session_updates") + ` WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ` + table("session_rotations") + ` WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ` + table("organization_selections") + ` WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ` + table("sso_recovery_sessions") + ` WHERE tenant_id=$1 AND recipient_id=$2 AND record IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ` + table("preauth_transactions") + ` WHERE tenant_id=$1 AND record IS NOT NULL AND ` + projection + ` IS NOT NULL
 AND ` + projection + ` COLLATE "C"=$2)`
}
