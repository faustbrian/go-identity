package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFARequestInputMigrationSource permits input-only disposition
// of a keyed MFA request input under the admitted user's own actor: the input
// of a terminal command, or of a key resolved without execution, whose command
// ID is permanently retired in the same transaction so it can never start.
// Install it after the validated shared request-key disposition history and
// UserAnonymizePasswordChangeInputMigrationSource, which splits the shared
// guard into insert and route-qualified update triggers. Installed sibling
// guards and the SCIM predicate are preserved. Version adds the guards and a
// nullable claims marker under bounded locks; ValidationVersion separately
// validates the marker shape. Forward-only: retirements are irreversible.
type UserAnonymizeMFARequestInputMigrationSource struct {
	Version, ValidationVersion migrations.Version
}

// Load supplies the two bounded-lock phases without rewriting history.
func (s UserAnonymizeMFARequestInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_request_input_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_request_input_disposition", migrations.TransactionModeDefault, mfaRequestInputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_request_input_disposition_validate", migrations.TransactionModeDefault, mfaRequestInputValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const mfaRequestInputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_request_input_prerequisites$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard must be validated';
 END IF;
END
$identity_mfa_request_input_prerequisites$;

ALTER TABLE identity.identity_command_id_claims
 ADD COLUMN mfa_preparation_retired_by bytea,
 ADD CONSTRAINT identity_mfa_preparation_retirement_shape CHECK (
  mfa_preparation_retired_by IS NULL OR (retired
  AND octet_length(mfa_preparation_retired_by)=16
  AND mfa_preparation_retired_by<>command_id
  AND mfa_preparation_retired_by<>decode(repeat('00',16),'hex'))) NOT VALID;

CREATE FUNCTION identity.guard_mfa_preparation_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $mfa_retirement$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'permanent command identity' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.mfa_preparation_retired_by IS NULL THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'irreversible MFA preparation retirement' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.mfa_preparation_retired_by IS NULL AND NEW.mfa_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'irreversible MFA preparation retirement' USING ERRCODE='23514';
 END IF;
 IF NEW.mfa_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
 -- One global original cannot acquire competing refusal custody.
 IF (to_jsonb(NEW)->>'request_key_expiry_fingerprint') IS NOT NULL OR (to_jsonb(NEW)->>'scim_preparation_retired_by') IS NOT NULL
  OR (to_jsonb(NEW)->>'phone_reset_request_preparation_retired_by') IS NOT NULL OR (to_jsonb(NEW)->>'password_change_preparation_retired_by') IS NOT NULL THEN
  RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
 END IF;
 -- Deferred closure rejects a retirement without its same-transaction erasure.
 RETURN NEW;
END
$mfa_retirement$;
CREATE TRIGGER mfa_preparation_retirement_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION identity.guard_mfa_preparation_retirement();
CREATE TRIGGER mfa_preparation_retirement_no_truncate BEFORE TRUNCATE
 ON identity.identity_command_id_claims FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_mfa_preparation_retirement();

CREATE FUNCTION identity.mfa_unclaimed_preparation_admitted(original bytea,marker bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $mfa_admitted$
 SELECT EXISTS (SELECT 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id AND k.retired AND k.mfa_preparation_retired_by=marker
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
$mfa_admitted$;

CREATE FUNCTION identity.require_mfa_unclaimed_preparation_erased() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $mfa_erased$
BEGIN
 IF NOT identity.mfa_unclaimed_preparation_admitted(NEW.command_id,NEW.mfa_preparation_retired_by)
 OR NOT EXISTS (SELECT 1 FROM identity.request_key_mappings r WHERE r.command_id=NEW.command_id
  AND r.request_preparation_erased_by=NEW.mfa_preparation_retired_by AND r.request_preparation_ciphertext IS NULL) THEN
  RAISE EXCEPTION 'MFA preparation retirement requires exact same-transaction erasure' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$mfa_erased$;
CREATE CONSTRAINT TRIGGER mfa_preparation_retirement_requires_erasure AFTER INSERT
 ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.mfa_preparation_retired_by IS NOT NULL)
 EXECUTE FUNCTION identity.require_mfa_unclaimed_preparation_erased();

CREATE FUNCTION identity.guard_mfa_request_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 prior_mapping identity.request_key_mappings%ROWTYPE;
 next_mapping identity.request_key_mappings%ROWTYPE;
BEGIN
 IF (OLD.actor_kind='user' AND OLD.method='POST' AND OLD.route_id IN (` + userAnonymizeMFARequestInputRoutesSQL + `)
  AND OLD.request_preparation_identity IS NOT NULL
  AND OLD.request_preparation_ciphertext IS NOT NULL AND octet_length(OLD.request_preparation_ciphertext) BETWEEN 1 AND 1048576
  AND OLD.request_preparation_erased_by IS NULL AND NEW.request_preparation_erased_by IS NOT NULL
  AND NEW.request_preparation_ciphertext IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_mfa_request_input_disposition_guard', MESSAGE='immutable request correlation';
 END IF;
 -- Compare every other typed column without serializing the encrypted input.
 prior_mapping := OLD;
 next_mapping := NEW;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_mfa_request_input_disposition_guard', MESSAGE='immutable request correlation';
 END IF;
 -- A key resolved without execution is erased only together with the
 -- permanent retirement of its command ID by the same admitted cascade.
 IF EXISTS (SELECT 1 FROM identity.identity_command_id_claims k
  WHERE k.command_id=OLD.command_id AND k.retired AND k.mfa_preparation_retired_by=NEW.request_preparation_erased_by) THEN
  IF NOT identity.mfa_unclaimed_preparation_admitted(OLD.command_id,NEW.request_preparation_erased_by) THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_mfa_request_input_disposition_guard', MESSAGE='unclaimed MFA input requires exact admitted retirement custody';
  END IF;
  RETURN NEW;
 END IF;
 -- Keyed MFA routes are self-user: the mapping's user actor is the admitted
 -- subject. A pending command keeps its input for its own retry.
 PERFORM 1 FROM identity.commands c
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=c.tenant_id AND a.command_key=NEW.request_preparation_erased_by
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (c.tenant_id,c.purpose,c.command_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id) AND a.user_id=OLD.actor_id
 AND c.state IN ('committed','aborted')
 AND a.operation='identity.user.anonymize' AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + anonymizeFactorOwner + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF c,a,m,u,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_mfa_request_input_disposition_guard', MESSAGE='MFA request input disposition requires current admission';
 END IF;
 RETURN NEW;
END;
$$;

-- Preserve the installed SCIM predicate and every sibling trigger.
DO $identity_mfa_request_input$
DECLARE
 definition text;
 header text;
 predicate text;
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.scim_standalone_preparation_guard()';
BEGIN
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::pg_catalog.regclass AND t.tgname='request_key_mapping_preparation_guard';
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at=0 OR right(header,1)<>')' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation predicate';
 END IF;
 predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
 header := left(header,when_at-1);
 EXECUTE 'DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings';
 EXECUTE header || ' WHEN ((' || predicate || ') AND OLD.route_id NOT IN (` + mfaRequestInputRoutesQuotedSQL + `))' || execution_clause;
END
$identity_mfa_request_input$;

CREATE TRIGGER request_key_mapping_mfa_request_input_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id IN (` + userAnonymizeMFARequestInputRoutesSQL + `))
 EXECUTE FUNCTION identity.guard_mfa_request_input_disposition();`

const mfaRequestInputValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.identity_command_id_claims VALIDATE CONSTRAINT identity_mfa_preparation_retirement_shape;`

// The route list doubled for a literal inside the dynamic EXECUTE string.
const mfaRequestInputRoutesQuotedSQL = `''identity.mfa.enable'',''identity.mfa.factor-update'',''identity.mfa.disable'',''identity.mfa.totp-uri'',` +
	`''identity.mfa.otp-send'',''identity.mfa.otp-verify'',''identity.mfa.security-key-register-options''`
