package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource adds one
// optional exact-original attribution transition after the published output
// attribution expansion and live index. Base must retain their exact history;
// Version is a new permanent allocation after every selected phase. No released
// SQL changes. Install through the existing migration runner before selecting
// StageUserAnonymizePasswordChangeOutputLegacyAttribution.
//
// The metadata-only transaction takes the command table ACCESS EXCLUSIVE NOWAIT,
// verifies the actual predecessor guard, then adds a narrow branch to that same
// function. Its ordinary new-output path remains byte-for-byte unchanged. No
// row is read or attributed by installation. The existing independent output
// retention and disposition guards, input custody, receipts and scheduling are
// untouched. Retain the additive transition after code rollback; no destructive
// down, default activation, discovery worker or complete-inventory validation is
// supplied. The caller owns the finite installation window; uncoordinated DDL
// is outside this migration's concurrency guarantee.
type UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one forward-only phase without I/O or changing prior bytes.
func (s UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output_legacy_attribution_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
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
	if len(history) >= migrations.MaxMigrationFiles {
		return nil, invalid
	}
	found := false
	var previous migrations.Version
	for i, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == "identity_password_change_output_legacy_attribution" {
			return nil, invalid
		}
		previous = step.Version()
		if step.Name() != "identity_password_change_output_attribution" {
			continue
		}
		if found || i+1 >= len(history) || history[i+1].Name() != "identity_password_change_live_output_subject_index" {
			return nil, invalid
		}
		qualified, err := (UserAnonymizePasswordChangeOutputAttributionMigrationSource{
			Base: passwordChangeOutputAttributionHistorySource(history[:i]), Version: step.Version(), IndexVersion: history[i+1].Version(),
		}).Load(ctx)
		if err != nil || !slices.Equal(qualified, history[:i+2]) {
			return nil, invalid
		}
		found = true
	}
	if !found {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_change_output_legacy_attribution", migrations.TransactionModeDefault,
		passwordChangeOutputLegacyAttributionMigrationSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), step), nil
}

func passwordChangeOutputAttributionOriginalGuardBody() string {
	_, body, _ := strings.Cut(passwordChangeOutputAttributionSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func passwordChangeOutputLegacyAttributionGuardBody() string {
	branch := `
 IF TG_OP='UPDATE' AND OLD.password_change_output_subject_id IS NULL AND NEW.password_change_output_subject_id IS NOT NULL THEN
  PERFORM identity.require_password_change_output_legacy_attribution(OLD,NEW);
  RETURN NEW;
 END IF;
`
	return strings.Replace(passwordChangeOutputAttributionOriginalGuardBody(), "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
}

// The original native keyed mapping authenticates actor==subject before
// encryption. Input disposal preserves that identity and binding; it is not an
// attribution failure. Root admission is the existing current pending owner,
// never a caller-selected subject or a replacement/terminal-only inventory.
var passwordChangeOutputLegacyAttributionDispositionBodySQL = `
BEGIN
 IF (prior_command.password_change_output_subject_id IS NULL AND next_command.password_change_output_subject_id IS NOT NULL
  AND prior_command.purpose='` + passwordChangeOutputPurpose + `'
  AND prior_command.preparation_profile IN (2,4) AND prior_command.preparation_started_generation IS NOT NULL
  AND prior_command.preparation_ciphertext IS NOT NULL
  AND prior_command.preparation_ciphertext_generation=prior_command.preparation_started_generation) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_legacy_attribution_guard',MESSAGE='legacy attribution requires original retained output';
 END IF;
 prior_command.password_change_output_subject_id := next_command.password_change_output_subject_id;
 IF prior_command IS DISTINCT FROM next_command THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_legacy_attribution_guard',MESSAGE='legacy attribution must preserve original custody';
 END IF;
 PERFORM 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id
  AND (k.tenant_id,k.purpose)=(r.tenant_id,r.route_id) AND NOT k.retired
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(r.tenant_id,r.actor_id)
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(u.tenant_id,u.user_id)
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 -- commands' native (tenant_id,purpose,command_id) primary key permits at
 -- most one owner. LIMIT preserves that correlated point probe instead of
 -- allowing a tenant/operation history scan before the cascade-key join.
 JOIN LATERAL (SELECT 1 FROM identity.commands o
  WHERE (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
  AND o.state='committed' AND o.terminal_class='committed' LIMIT 1) o ON true
 WHERE r.command_id=prior_command.command_id AND r.tenant_id=prior_command.tenant_id
 AND r.actor_kind='user' AND r.method='POST' AND r.route_id='` + passwordChangeOutputPurpose + `'
 AND r.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex')
 AND r.actor_id=next_command.password_change_output_subject_id
 AND a.operation='identity.user.anonymize' AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + passwordOutputConsumer + `'
 AND u.status IN ('suspended','banned') AND u.privacy_disposition='anonymization-pending' AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 AND u.privacy_epoch>=a.privacy_epoch AND u.legal_hold_version>=a.legal_hold_version
 AND mod(u.legal_hold_version-a.legal_hold_version,2)=CASE WHEN a.legal_hold THEN 1 ELSE 0 END
 AND u.privacy_epoch-a.privacy_epoch=trunc((u.legal_hold_version-a.legal_hold_version)/2)
 FOR SHARE OF r,k,u,a,m NOWAIT;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_legacy_attribution_guard',MESSAGE='legacy attribution requires current native admission';
 END IF;
END
`

func passwordChangeOutputLegacyAttributionMigrationSQL() string {
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
	return `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
LOCK TABLE identity.commands IN ACCESS EXCLUSIVE MODE NOWAIT;
DO $legacy_attribution_predecessor$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_password_change_output_attribution()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql'
  AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=` + quote(passwordChangeOutputAttributionOriginalGuardBody()) + `)
 OR EXISTS (SELECT 1 FROM (VALUES ('identity_password_change_output_attribution_insert',7),('identity_password_change_output_attribution_update',19)) required(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname=required.name
   AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_password_change_output_attribution()')
   AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind
   AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgparentid=0 AND t.tgconstraint=0
   AND NOT t.tgdeferrable AND NOT t.tginitdeferred)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact output attribution predecessor must be installed';
 END IF;
END
$legacy_attribution_predecessor$;
CREATE FUNCTION identity.require_password_change_output_legacy_attribution(prior_command identity.commands,next_command identity.commands) RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $legacy_attribution_disposition$` + passwordChangeOutputLegacyAttributionDispositionBodySQL + `$legacy_attribution_disposition$;
CREATE OR REPLACE FUNCTION identity.guard_password_change_output_attribution() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $legacy_attribution_guard$` + passwordChangeOutputLegacyAttributionGuardBody() + `$legacy_attribution_guard$;`
}
