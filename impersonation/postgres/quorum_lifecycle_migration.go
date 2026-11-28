package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConfigurableQuorumLifecycleMigrationSource appends v11 lifecycle storage to
// the byte-identical ConfigurableQuorumMigrationSource v1-v10 history. Apply it
// before selecting configurable activation, denial or revocation writers; no
// constructor applies DDL. The immutable threshold on the original grant remains
// the sole threshold authority. This suffix only widens representable lifecycle
// versions; the selected native writers must verify each exact derived version.
//
// Version eleven is maintenance-only. Replacing validated checks scans the
// existing active-grant, revocation and denial tables while holding exclusive
// locks until the transaction ends. The five-second local lock timeout bounds
// acquisition, not validation or transaction duration. The caller owns the
// offline/maintenance window and bounded migration context. Transactional mode
// permits Reference to commit schema and its migration receipt atomically.
//
// Existing fixed-one active v3, terminal v4 and denial/revocation rows remain
// valid without rewriting payloads. All other checks, keys and terminal fences
// remain installed. Reverting code retains the expanded storage and immutable
// lineage; there is no destructive down migration.
type ConfigurableQuorumLifecycleMigrationSource struct{}

var _ migrations.Source = ConfigurableQuorumLifecycleMigrationSource{}

// Load builds fresh forward-only history without database I/O. The unchanged
// predecessor rejects nil/cancelled contexts without returning partial history.
// Resolve migration failures before enabling the selected lifecycle writers.
func (ConfigurableQuorumLifecycleMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (ConfigurableQuorumMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	lifecycle, err := migrations.NewMigration(11, "identity_impersonation_configurable_quorum_lifecycle", migrations.TransactionModeDefault, configurableQuorumLifecycleSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(history, lifecycle), nil
}

// These predecessor names were verified against PostgreSQL's installed v10
// catalog. active_grants_check5 owns only state/version; the earlier anonymous
// checks protect command separation, identity lineage and the original deadline.
// revocations_check2 already enforces exact +1 and is deliberately retained.
// Denial's old fixed after=2 check must become +1 when its predecessor widens.
const configurableQuorumLifecycleSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_impersonation.active_grants
 DROP CONSTRAINT active_grants_check5,
 ADD CONSTRAINT active_grants_quorum_state_check CHECK((state='active' AND version BETWEEN 3 AND 34) OR (state IN ('stopped','revoked','expired') AND version BETWEEN 4 AND 35));

ALTER TABLE identity_impersonation.revocations
 DROP CONSTRAINT revocations_before_version_check,
 ADD CONSTRAINT revocations_quorum_before_version_check CHECK(before_version BETWEEN 1 AND 34);

ALTER TABLE identity_impersonation.denials
 DROP CONSTRAINT denials_before_version_check,
 DROP CONSTRAINT denials_after_version_check,
 ADD CONSTRAINT denials_quorum_before_version_check CHECK(before_version BETWEEN 1 AND 32),
 ADD CONSTRAINT denials_quorum_after_version_check CHECK(after_version=before_version+1);

CREATE OR REPLACE FUNCTION identity_impersonation.preserve_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'impersonation activation is retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-'state'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'version')
  OR OLD.state<>'active' OR OLD.version NOT BETWEEN 3 AND 34
  OR NEW.state NOT IN ('stopped','revoked','expired') OR NEW.version<>OLD.version+1 THEN
  RAISE EXCEPTION 'impersonation activation lineage is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
`
