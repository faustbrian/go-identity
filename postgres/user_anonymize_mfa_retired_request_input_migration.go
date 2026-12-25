package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFARetiredRequestInputMigrationSource lets identity/mfa erase
// the sealed input of a keyed MFA command ID that another owner has already
// retired, such as an expired request key: no command row exists and none can
// ever start, but the retiring owner left the input in place. Install it after
// both UserAnonymizeMFARequestInputMigrationSource phases. It adds one
// admission function and replaces only the MFA input guard body installed by
// that source; installed steps and sibling guards are unchanged. Forward-only.
//
// The step also takes ACCESS EXCLUSIVE on identity_command_id_claims and
// request_key_mappings under lock_timeout='2s'. It replaces only functions
// and recreates no trigger, so the lock is not required; it is kept because
// the landed SQL and its checksum are immutable. On a busy primary the step
// can fail after two seconds; rerun it. Future function-only steps take no
// table lock.
type UserAnonymizeMFARetiredRequestInputMigrationSource struct {
	Version migrations.Version
}

// Load supplies the single bounded-lock step without rewriting history.
func (s UserAnonymizeMFARetiredRequestInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_retired_request_input_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_retired_request_input_disposition", migrations.TransactionModeDefault, mfaRetiredRequestInputSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const mfaRequestInputGuardHeader = "CREATE FUNCTION identity.guard_mfa_request_input_disposition() RETURNS trigger\n LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$"

// previousMFARequestInputGuardBody is the exact installed guard body.
func previousMFARequestInputGuardBody() string {
	_, body, _ := strings.Cut(mfaRequestInputDispositionSQL, mfaRequestInputGuardHeader)
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

// mfaRetiredRequestInputGuardBody adds the foreign-retirement branch after the
// MFA retirement branch of the installed body.
func mfaRetiredRequestInputGuardBody() string {
	const anchor = "  RETURN NEW;\n END IF;\n -- Keyed MFA routes are self-user"
	branch := `  RETURN NEW;
 END IF;
 -- Another owner already retired this command ID, leaving the input: the
 -- command can never start, so the admitted cascade may erase the input.
 IF EXISTS (SELECT 1 FROM identity.identity_command_id_claims k
  WHERE k.command_id=OLD.command_id AND k.retired AND k.mfa_preparation_retired_by IS NULL) THEN
  IF NOT identity.mfa_retired_preparation_admitted(OLD.command_id,NEW.request_preparation_erased_by) THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_mfa_request_input_disposition_guard', MESSAGE='retired MFA input requires exact admitted custody';
  END IF;
  RETURN NEW;
 END IF;
 -- Keyed MFA routes are self-user`
	return strings.Replace(previousMFARequestInputGuardBody(), anchor, branch, 1)
}

func mfaRetiredRequestInputSQL() string {
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_retired_request_input_prerequisites$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.identity_command_id_claims'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_mfa_preparation_retirement_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='MFA preparation retirement must be validated';
 END IF;
END
$identity_mfa_retired_request_input_prerequisites$;

CREATE FUNCTION identity.mfa_retired_preparation_admitted(original bytea,marker bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $mfa_retired_admitted$
 SELECT EXISTS (SELECT 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id AND k.retired AND k.mfa_preparation_retired_by IS NULL
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=r.tenant_id AND a.user_id=r.actor_id
  AND a.operation='identity.user.anonymize' AND a.command_key=marker
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE r.command_id=original AND r.actor_kind='user' AND r.method='POST' AND r.route_id IN (` + userAnonymizeMFARequestInputRoutesSQL + `)
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + anonymizeFactorOwner + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned') AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(r.tenant_id,r.route_id,r.command_id)))
$mfa_retired_admitted$;

CREATE OR REPLACE FUNCTION identity.guard_mfa_request_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$` + mfaRetiredRequestInputGuardBody() + `$$;`
}
