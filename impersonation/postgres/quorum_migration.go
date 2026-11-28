package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConfigurableQuorumMigrationSource explicitly selects positive approval quorum
// storage. It preserves DenialMigrationSource v1-v9 byte-for-byte and appends v10
// to the same history; no separate journal or authority owner is introduced.
// Apply before enabling configurable quorum. Constructors never apply DDL.
//
// Version ten is maintenance-only. Replacing the grants check and approvals
// primary key validates existing rows and rebuilds approval uniqueness indexes
// while holding exclusive table locks until the transaction ends. The local
// five-second lock timeout bounds acquisition, not validation, index work or
// transaction duration. The caller must supply an offline/maintenance window
// and bounded migration context. Transactional execution permits Reference to
// commit this schema change and its migration receipt atomically.
//
// Existing rows receive the constant threshold/request-version default of one:
// pending v1 and approved v2 retain their old meaning. Old approval writers
// cannot advance higher-threshold grants using their fixed approved-v2 update.
// The existing command uniqueness, request binding and approver-separation
// constraints remain installed, as do denial and revocation fences. Reverting
// code retains this schema; there is no destructive down migration.
type ConfigurableQuorumMigrationSource struct{}

var _ migrations.Source = ConfigurableQuorumMigrationSource{}

// Load returns fresh forward-only history without I/O. Nil and cancelled
// contexts return no partial history through the unchanged predecessor source.
// Resolve migration failures before enabling the selected quorum writers.
func (ConfigurableQuorumMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (DenialMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	quorum, err := migrations.NewMigration(10, "identity_impersonation_configurable_quorum", migrations.TransactionModeDefault, configurableQuorumSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(history, quorum), nil
}

// The v1-v9 history has no incoming FK to approvals' tenant/grant primary key.
// Replace only that key, without CASCADE: an unexpected dependent constraint
// must reject installation rather than silently discard its binding. Preserve
// the existing five-column request FK and tenant/command unique constraint.
// The v1 anonymous state/version check is grants_check2; grants_check and
// grants_check1 protect requester/target separation and the original deadline.
const configurableQuorumSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_impersonation.grants
 ADD COLUMN required_approvals smallint NOT NULL DEFAULT 1 CHECK(required_approvals BETWEEN 1 AND 32),
 DROP CONSTRAINT grants_check2,
 ADD CONSTRAINT grants_quorum_state_check CHECK((state='pending_approval' AND version BETWEEN 1 AND required_approvals) OR (state='approved' AND version=required_approvals+1));

ALTER TABLE identity_impersonation.approvals
 ADD COLUMN request_version smallint NOT NULL DEFAULT 1 CHECK(request_version BETWEEN 1 AND 32),
 DROP CONSTRAINT approvals_pkey,
 ADD CONSTRAINT approvals_pkey PRIMARY KEY(tenant_id,grant_id,approver_id),
 ADD CONSTRAINT approvals_request_version_key UNIQUE(tenant_id,grant_id,request_version);

CREATE OR REPLACE FUNCTION identity_impersonation.preserve_request() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF ROW(NEW.tenant_id,NEW.grant_id,NEW.requester_id,NEW.target_id,NEW.request_digest,NEW.encrypted_payload,NEW.requested_at,NEW.expires_at,NEW.required_approvals)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.grant_id,OLD.requester_id,OLD.target_id,OLD.request_digest,OLD.encrypted_payload,OLD.requested_at,OLD.expires_at,OLD.required_approvals)
  OR OLD.state<>'pending_approval' OR OLD.version NOT BETWEEN 1 AND OLD.required_approvals
  OR NEW.version<>OLD.version+1
  OR NOT ((NEW.state='pending_approval' AND NEW.version BETWEEN 1 AND NEW.required_approvals)
   OR (NEW.state='approved' AND NEW.version=NEW.required_approvals+1)) THEN
  RAISE EXCEPTION 'impersonation request is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
`
