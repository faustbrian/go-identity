package mfapostgres

import (
	migrations "github.com/faustbrian/go-migrations/v3"
)

// One forward schema owner, deliberately not wired into any installed history
// or public capture service. The integration owner must allocate one permanent
// version after MFA base history and apply it before selecting future readers.
// No backfill, destructive downgrade, IF NOT EXISTS adoption or second history
// exists. The new empty table's primary key and checks require no live-row scan;
// lock_timeout bounds referenced-owner metadata locks. The bounded migration
// runner owns statement lifetime. Reverting runtime code can retain this table.
func newAdminMFAResetApprovalMigration(version migrations.Version) (migrations.Migration, error) {
	return migrations.NewMigration(version, "identity_mfa_admin_reset_approval_custody", migrations.TransactionModeDefault, adminMFAResetApprovalSchemaSQL, "")
}

const adminMFAResetApprovalSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_mfa.admin_reset_approvals(
 tenant_id identity.directory_id NOT NULL,
 approval_id bytea NOT NULL CHECK(octet_length(approval_id)=16 AND approval_id<>decode(repeat('00',16),'hex')),
 user_id identity.directory_id NOT NULL,
 administrator_id identity.directory_id NOT NULL,
 approver_id identity.directory_id NOT NULL,
 factor_target smallint NOT NULL CHECK(factor_target IN(1,2)),
 factor_id text COLLATE "C" NOT NULL,
 factor_authority_version identity.version NOT NULL CHECK(factor_authority_version<18446744073709551615),
 intent_digest bytea NOT NULL CHECK(octet_length(intent_digest)=32),
 policy_id identity.directory_id NOT NULL,
 policy_version identity.version NOT NULL,
 authority_namespace text COLLATE "C" NOT NULL CHECK(octet_length(authority_namespace) BETWEEN 1 AND 128),
 approver_user_version identity.version NOT NULL,
 approver_authority_version identity.version NOT NULL,
 captured_at timestamptz NOT NULL CHECK(isfinite(captured_at)),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until) AND valid_until>captured_at),
 reserved_command_id bytea,
 reserved_purpose text COLLATE "C" GENERATED ALWAYS AS ('identity.admin.mfa-reset'::text) STORED,
 PRIMARY KEY(tenant_id,approval_id),
 CHECK(approver_id<>administrator_id AND approver_id<>user_id),
 CHECK((factor_target=1 AND factor_id~'^[A-Za-z0-9_-]{21}[AQgw]$' AND factor_id<>'AAAAAAAAAAAAAAAAAAAAAA') OR (factor_target=2 AND factor_id='')),
 CHECK(reserved_command_id IS NULL OR (octet_length(reserved_command_id)=16 AND reserved_command_id<>decode(repeat('00',16),'hex') AND reserved_command_id<>approval_id)),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,administrator_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,approver_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,reserved_purpose,reserved_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE UNIQUE INDEX admin_reset_approval_reserved_command
 ON identity_mfa.admin_reset_approvals(tenant_id,reserved_command_id)
 WHERE reserved_command_id IS NOT NULL;

CREATE FUNCTION identity_mfa.admin_reset_approval_immutable_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF ROW(NEW.tenant_id,NEW.approval_id,NEW.user_id,NEW.administrator_id,NEW.approver_id,
        NEW.factor_target,NEW.factor_id,NEW.factor_authority_version,NEW.intent_digest,
        NEW.policy_id,NEW.policy_version,NEW.authority_namespace,NEW.approver_user_version,
        NEW.approver_authority_version,NEW.captured_at,NEW.valid_until)
 IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.approval_id,OLD.user_id,OLD.administrator_id,OLD.approver_id,
        OLD.factor_target,OLD.factor_id,OLD.factor_authority_version,OLD.intent_digest,
        OLD.policy_id,OLD.policy_version,OLD.authority_namespace,OLD.approver_user_version,
        OLD.approver_authority_version,OLD.captured_at,OLD.valid_until) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_admin_reset_approval_original',MESSAGE='reset approval original is immutable';
 END IF;
 IF OLD.reserved_command_id IS NOT NULL AND NEW.reserved_command_id IS DISTINCT FROM OLD.reserved_command_id THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_admin_reset_approval_reservation',MESSAGE='reset approval command reservation is immutable';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.admin_reset_approval_immutable_v1() FROM PUBLIC;
CREATE TRIGGER mfa_admin_reset_approval_immutable BEFORE UPDATE ON identity_mfa.admin_reset_approvals
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.admin_reset_approval_immutable_v1();
`
