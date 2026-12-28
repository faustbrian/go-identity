package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource adds
// permanent refusal custody for one exact authenticated historical phone input.
// Base must include the exact native admission, shared/committed phone input,
// provenance and cutoff histories. Existing migrations and committed erasure
// semantics remain unchanged. Version expands under bounded metadata locks;
// ValidationVersion separately validates the new nullable claim-marker shape.
// Install both before selecting retirement. Code rollback retains irreversible
// refusals and dispositions; there is no destructive down migration or default
// activation. No old rows are attributed, erased or retired by this migration.
type UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends two forward-only native steps without database access. The
// existing runner owns application, finite execution budgets and retry.
func (s UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) > migrations.MaxMigrationFiles-2 {
		return nil, invalidRequestKey()
	}
	required := historicalPhoneRetirementPrerequisites()
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, m := range history {
		if m.Version() <= previous || m.Version() >= s.Version {
			return nil, invalidRequestKey()
		}
		previous = m.Version()
		if m.Name() == "identity_phone_reset_request_historical_input_retirement" || m.Name() == "identity_phone_reset_request_historical_input_retirement_validate" {
			return nil, invalidRequestKey()
		}
		for i, want := range required {
			want = acceptedPhonePrerequisite(want, m)
			if m.Name() != want.name {
				continue
			}
			exact, e := migrations.NewMigration(m.Version(), want.name, migrations.TransactionModeDefault, want.sql, "")
			if e != nil || seen[i] || m != exact {
				return nil, invalidRequestKey()
			}
			seen[i] = true
		}
	}
	for _, found := range seen {
		if !found {
			return nil, invalidRequestKey()
		}
	}
	expand, err := migrations.NewMigration(s.Version, "identity_phone_reset_request_historical_input_retirement", migrations.TransactionModeDefault, historicalPhoneRetirementMigrationSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_phone_reset_request_historical_input_retirement_validate", migrations.TransactionModeDefault, historicalPhoneRetirementValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

// acceptedPhonePrerequisite lets the composing signup input step stand in for
// the original one in a phone prerequisite list: both install the same
// signup input disposition. Every other prerequisite must match exactly.
func acceptedPhonePrerequisite(want struct{ name, sql string }, step migrations.Migration) struct{ name, sql string } {
	if want.name == "identity_signup_input_disposition" && step.Name() == signupInputComposingName {
		return struct{ name, sql string }{signupInputComposingName, signupInputComposingSQL}
	}
	return want
}

func historicalPhoneRetirementPrerequisites() []struct{ name, sql string } {
	return []struct{ name, sql string }{
		{"identity_user_anonymize_cascade", userAnonymizeCascadeSQL},
		{"identity_scim_standalone_preparation_disposition", scimStandalonePreparationDispositionSQL},
		{"identity_scim_standalone_preparation_validate", scimStandalonePreparationValidationSQL},
		{"identity_password_change_input_disposition", passwordChangeInputDispositionSQL},
		{"identity_signup_input_disposition", signupInputDispositionSQL},
		{"identity_phone_reset_request_input_disposition", phoneResetRequestInputDispositionSQL},
		{"identity_phone_reset_request_preparation_provenance", phoneResetRequestPreparationProvenanceSQL},
		{"identity_phone_reset_request_preparation_provenance_validate", phoneResetRequestPreparationProvenanceValidateSQL},
		{"identity_phone_reset_request_preparation_provenance_cutoff", phoneResetRequestPreparationProvenanceCutoffSQL},
	}
}

func previousPhoneInputDispositionBody() string {
	_, body, _ := strings.Cut(phoneResetRequestInputDispositionSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func historicalPhoneRetirementMigrationSQL() string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	oldBody := previousPhoneInputDispositionBody()
	branch := `
 IF EXISTS (SELECT 1 FROM identity.identity_command_id_claims k
  WHERE k.command_id=OLD.command_id AND k.retired
  AND k.phone_reset_request_preparation_retired_by=NEW.request_preparation_erased_by) THEN
  PERFORM identity.require_phone_historical_input_disposition(OLD,NEW);
  RETURN NEW;
 END IF;
`
	newBody := strings.Replace(oldBody, "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
	cutoffQuery := strings.NewReplacer("$1", quote(historicalPhoneCutoffDefinition()), "$2", quote(historicalPhoneCutoffBody())).Replace(userAnonymizePhoneResetRequestHistoricalInputStorageSQL)
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims IN ACCESS EXCLUSIVE MODE;
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $phone_historical_retirement_prerequisites$
BEGIN
 IF NOT (` + cutoffQuery + `) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact native phone cutoff must be installed';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_request_preparation_disposition_shape'
  AND contype='c' AND convalidated) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='shared request preparation disposition must be validated';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
  WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='request_key_mapping_phone_reset_request_guard'
  AND t.tgfoid='identity.guard_phone_reset_request_input_disposition()'::regprocedure
  AND t.tgtype=19 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgconstraint=0
  AND t.tgnargs=0 AND t.tgattr::text='' AND t.tgqual IS NOT NULL
  AND p.proowner=c.relowner AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
  AND p.prosrc=` + quote(oldBody) + `) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact committed phone input guard must be installed';
 END IF;
END
$phone_historical_retirement_prerequisites$;
ALTER TABLE identity.identity_command_id_claims
 ADD COLUMN phone_reset_request_preparation_retired_by bytea,
 ADD CONSTRAINT identity_phone_historical_preparation_retirement_shape CHECK (
  phone_reset_request_preparation_retired_by IS NULL OR (retired
  AND octet_length(phone_reset_request_preparation_retired_by)=16
  AND phone_reset_request_preparation_retired_by<>command_id
  AND phone_reset_request_preparation_retired_by<>decode(repeat('00',16),'hex'))) NOT VALID;

CREATE FUNCTION identity.guard_phone_historical_preparation_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_retirement$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'permanent command identity' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.phone_reset_request_preparation_retired_by IS NULL THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'irreversible phone preparation retirement' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.phone_reset_request_preparation_retired_by IS NULL AND NEW.phone_reset_request_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'irreversible phone preparation retirement' USING ERRCODE='23514';
 END IF;
 IF NEW.phone_reset_request_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
 -- Typed refusal owners cannot be combined. These two optional existing
 -- owners may be installed before or after this additive profile.
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=TG_RELID AND attname='request_key_expiry_fingerprint' AND NOT attisdropped) THEN
  IF NEW.request_key_expiry_fingerprint IS NOT NULL THEN
   RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
  END IF;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=TG_RELID AND attname='scim_preparation_retired_by' AND NOT attisdropped) THEN
  IF NEW.scim_preparation_retired_by IS NOT NULL THEN
   RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
  END IF;
 END IF;
 -- No input or root is inspected here: original execution arbitrates this
 -- same PK before its root lock. Deferred closure prevents a bare refusal.
 RETURN NEW;
END
$phone_retirement$;
CREATE TRIGGER phone_historical_preparation_retirement_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION identity.guard_phone_historical_preparation_retirement();
CREATE TRIGGER phone_historical_preparation_retirement_no_truncate BEFORE TRUNCATE
 ON identity.identity_command_id_claims FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_phone_historical_preparation_retirement();

CREATE FUNCTION identity.phone_historical_preparation_admitted(original bytea,marker bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $phone_admitted$
 SELECT EXISTS (SELECT 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id AND k.retired
  AND k.phone_reset_request_preparation_retired_by=marker
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=r.tenant_id AND a.operation='identity.user.anonymize' AND a.command_key=marker
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE r.command_id=original AND r.actor_kind='service-account' AND r.method='POST'
 AND r.route_id='` + phoneResetRequestOutputPurpose + `' AND r.phone_reset_request_preparation_subject_id IS NULL
 AND r.request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned') AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 -- This is anonymizedExportHoldMatches for a currently clear hold. A native
 -- placement advances privacy once; release advances only the hold version.
 AND u.privacy_epoch>=a.privacy_epoch AND u.legal_hold_version>=a.legal_hold_version
 AND mod(u.legal_hold_version-a.legal_hold_version,2)=CASE WHEN a.legal_hold THEN 1 ELSE 0 END
 AND u.privacy_epoch-a.privacy_epoch=trunc((u.legal_hold_version-a.legal_hold_version)/2)
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(r.tenant_id,r.route_id,r.command_id)))
$phone_admitted$;

CREATE FUNCTION identity.require_phone_historical_input_disposition(prior_mapping identity.request_key_mappings,next_mapping identity.request_key_mappings) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_disposition$
DECLARE
 original_key bytea := prior_mapping.command_id;
 marker bytea := next_mapping.request_preparation_erased_by;
BEGIN
 IF (prior_mapping.actor_kind='service-account' AND prior_mapping.method='POST'
  AND prior_mapping.route_id='` + phoneResetRequestOutputPurpose + `' AND prior_mapping.phone_reset_request_preparation_subject_id IS NULL
  AND prior_mapping.request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
  AND prior_mapping.request_preparation_ciphertext IS NOT NULL
  AND octet_length(prior_mapping.request_preparation_ciphertext) BETWEEN 1 AND 1048576
  AND prior_mapping.request_preparation_erased_by IS NULL AND marker IS NOT NULL
  AND next_mapping.request_preparation_ciphertext IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION 'invalid historical phone input disposition' USING ERRCODE='23514';
 END IF;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping OR NOT identity.phone_historical_preparation_admitted(original_key,marker) THEN
  RAISE EXCEPTION 'historical phone input requires exact admitted retirement custody' USING ERRCODE='23514';
 END IF;
END
$phone_disposition$;

CREATE FUNCTION identity.require_phone_historical_preparation_erased() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_erased$
BEGIN
 IF NOT identity.phone_historical_preparation_admitted(NEW.command_id,NEW.phone_reset_request_preparation_retired_by)
 OR NOT EXISTS (SELECT 1 FROM identity.request_key_mappings r WHERE r.command_id=NEW.command_id
  AND r.request_preparation_erased_by=NEW.phone_reset_request_preparation_retired_by AND r.request_preparation_ciphertext IS NULL) THEN
  RAISE EXCEPTION 'phone preparation retirement requires exact same-transaction erasure' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$phone_erased$;
CREATE CONSTRAINT TRIGGER phone_historical_preparation_retirement_requires_erasure AFTER INSERT
 ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.phone_reset_request_preparation_retired_by IS NOT NULL)
 EXECUTE FUNCTION identity.require_phone_historical_preparation_erased();

CREATE OR REPLACE FUNCTION identity.guard_phone_reset_request_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_existing_guard$` + newBody + `$phone_existing_guard$;`
}

const historicalPhoneRetirementValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.identity_command_id_claims VALIDATE CONSTRAINT identity_phone_historical_preparation_retirement_shape;`
