package postgres

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// OAuthReauthenticationPreparationErasureMigrationSource appends the two
// selected prepared OAuth reauthentication operations to the installed
// erasure guard. Apply it after the optional root guard replacements in Base.
// Unknown guard definitions fail closed; installed histories are not rewritten.
type OAuthReauthenticationPreparationErasureMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns an independently owned forward history. It performs no I/O.
func (s OAuthReauthenticationPreparationErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return appendPreparationMigration(ctx, s.Base, s.Version, "identity_oauth_reauthentication_preparation_erasure", oauthReauthenticationPreparationErasureSQL)
}

// The installed function can already include account, SSO, and refresh
// exceptions. Extend only its RP classifier, including the same terminal
// anti-resurrection check, after verifying the installed function/trigger.
const oauthReauthenticationPreparationErasureSQL = `SET LOCAL lock_timeout='5s';
DO $oauth_reauthentication_erasure$
DECLARE
 definition text;
 old_classifier constant text := $classifier$rp_start boolean := OLD.purpose IN('identity.account.link-start','identity.oauth.signin-start');$classifier$;
 new_classifier constant text := $classifier$rp_start boolean := OLD.purpose IN('identity.account.link-start','identity.oauth.signin-start')
  OR (OLD.purpose IN('identity.oauth.reauthentication-start','identity.oauth.reauthenticate') AND coalesce(OLD.preparation_profile IN(3,4),false));$classifier$;
BEGIN
 SELECT pg_catalog.pg_get_functiondef(p.oid) INTO definition FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable'
 AND t.tgfoid='identity.guard_command_preparation()'::pg_catalog.regprocedure
 AND t.tgenabled IN('O','A') AND NOT t.tgisinternal AND t.tgtype=19 AND t.tgnargs=0
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype;
 IF definition IS NULL OR length(definition)-length(replace(definition,old_classifier,''))<>length(old_classifier) THEN
  RAISE EXCEPTION 'unsupported installed command preparation guard' USING ERRCODE='55000';
 END IF;
 EXECUTE replace(definition,old_classifier,new_classifier);
END
$oauth_reauthentication_erasure$;
`
