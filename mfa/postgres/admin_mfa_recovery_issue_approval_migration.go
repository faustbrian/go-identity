package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminMFARecoveryIssueApprovalMigrationSource selects one additive native
// recovery-issue approval custody table, not a capture or issuance operation.
// Allocate Version permanently after installed identity/MFA/commands histories.
// Apply before selecting future capture/readers. There is one forward schema
// owner, no predecessor rewrite, backfill, IF NOT EXISTS adoption or destructive
// downgrade. Runtime rollback may retain the table. The bounded migration runner
// owns statement lifetime; lock_timeout bounds referenced-owner metadata locks.
type AdminMFARecoveryIssueApprovalMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = AdminMFARecoveryIssueApprovalMigrationSource{}

// Load returns only this unselected forward migration, without IO. The caller
// remains responsible for complete native prerequisites and permanent ordering.
func (s AdminMFARecoveryIssueApprovalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "mfa_admin_recovery_issue_approval_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_admin_recovery_issue_approval_custody", migrations.TransactionModeDefault, adminMFARecoveryIssueApprovalSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// Command rows transitively retain the native global command-ID claim. Separate
// generated purposes forbid reset/capture/issue ID substitution; they do not
// establish journal commit, keyed admission, policy or channel verification.
// Historical channel references deliberately do not FK-lock a mutable current
// identifier row. The issue owner must fence its exact approved versions and
// deny issuance after removal or change, without preventing those mutations.
const adminMFARecoveryIssueApprovalSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_mfa.admin_recovery_issue_approvals(
 tenant_id identity.directory_id NOT NULL,
 approval_id bytea NOT NULL CHECK(octet_length(approval_id)=16 AND approval_id<>decode(repeat('00',16),'hex')),
 approval_purpose text COLLATE "C" GENERATED ALWAYS AS ('identity.mfa.admin-recovery-issue-approval'::text) STORED,
 user_id identity.directory_id NOT NULL,
 administrator_id identity.directory_id NOT NULL,
 approver_id identity.directory_id NOT NULL,
 reset_command_id bytea NOT NULL CHECK(octet_length(reset_command_id)=16 AND reset_command_id<>decode(repeat('00',16),'hex') AND reset_command_id<>approval_id),
 reset_purpose text COLLATE "C" GENERATED ALWAYS AS ('identity.admin.mfa-reset'::text) STORED,
 reset_factor_authority_version identity.version NOT NULL CHECK(reset_factor_authority_version>=2),
 reset_cascade_id text COLLATE "C" NOT NULL CHECK(reset_cascade_id~'^[A-Za-z0-9_-]{21}[AQgw]$' AND reset_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 reset_cascade_generation identity.version NOT NULL,
 identifier_kind text COLLATE "C" NOT NULL CHECK(identifier_kind IN('email','phone')),
 identifier_id identity.directory_id NOT NULL,
 identifier_version identity.version NOT NULL,
 verification_version identity.version NOT NULL,
 intent_digest bytea NOT NULL CHECK(octet_length(intent_digest)=32),
 policy_id identity.directory_id NOT NULL,
 policy_version identity.version NOT NULL,
 authority_namespace text COLLATE "C" NOT NULL CHECK(octet_length(authority_namespace) BETWEEN 1 AND 128),
 approver_user_version identity.version NOT NULL,
 approver_authority_version identity.version NOT NULL,
 captured_at timestamptz NOT NULL CHECK(isfinite(captured_at)),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until) AND valid_until>captured_at),
 reserved_command_id bytea,
 reserved_purpose text COLLATE "C" GENERATED ALWAYS AS ('identity.admin.mfa-recovery-issue'::text) STORED,
 PRIMARY KEY(tenant_id,approval_id),
 CHECK(approver_id<>administrator_id AND approver_id<>user_id),
 CHECK(reserved_command_id IS NULL OR (octet_length(reserved_command_id)=16 AND reserved_command_id<>decode(repeat('00',16),'hex') AND reserved_command_id<>approval_id AND reserved_command_id<>reset_command_id)),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,administrator_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,approver_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,approval_purpose,approval_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,reset_purpose,reset_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,reserved_purpose,reserved_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE UNIQUE INDEX admin_recovery_issue_approval_reserved_command
 ON identity_mfa.admin_recovery_issue_approvals(tenant_id,reserved_command_id)
 WHERE reserved_command_id IS NOT NULL;

CREATE FUNCTION identity_mfa.admin_recovery_issue_approval_immutable_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF ROW(NEW.tenant_id,NEW.approval_id,NEW.user_id,NEW.administrator_id,NEW.approver_id,
        NEW.reset_command_id,NEW.reset_factor_authority_version,NEW.reset_cascade_id,NEW.reset_cascade_generation,
        NEW.identifier_kind,NEW.identifier_id,NEW.identifier_version,NEW.verification_version,NEW.intent_digest,
        NEW.policy_id,NEW.policy_version,NEW.authority_namespace,NEW.approver_user_version,
        NEW.approver_authority_version,NEW.captured_at,NEW.valid_until)
 IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.approval_id,OLD.user_id,OLD.administrator_id,OLD.approver_id,
        OLD.reset_command_id,OLD.reset_factor_authority_version,OLD.reset_cascade_id,OLD.reset_cascade_generation,
        OLD.identifier_kind,OLD.identifier_id,OLD.identifier_version,OLD.verification_version,OLD.intent_digest,
        OLD.policy_id,OLD.policy_version,OLD.authority_namespace,OLD.approver_user_version,
        OLD.approver_authority_version,OLD.captured_at,OLD.valid_until) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_admin_recovery_issue_approval_original',MESSAGE='recovery issue approval original is immutable';
 END IF;
 IF OLD.reserved_command_id IS NOT NULL AND NEW.reserved_command_id IS DISTINCT FROM OLD.reserved_command_id THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_admin_recovery_issue_approval_reservation',MESSAGE='recovery issue approval command reservation is immutable';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.admin_recovery_issue_approval_immutable_v1() FROM PUBLIC;
CREATE TRIGGER mfa_admin_recovery_issue_approval_immutable BEFORE UPDATE ON identity_mfa.admin_recovery_issue_approvals
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.admin_recovery_issue_approval_immutable_v1();
`
