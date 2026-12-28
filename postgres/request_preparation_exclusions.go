package postgres

import (
	"context"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// requestPreparationExclusions maps each dedicated request input guard on
// identity.request_key_mappings to the routes the shared
// request_key_mapping_preparation_guard must exclude once that guard is
// installed. Each disposition appends its exclusion when it installs; the
// original signup input step instead replaced the whole predicate and so
// dropped the exclusions of any disposition installed before it.
func requestPreparationExclusions() (triggers, routes []string) {
	add := func(trigger string, rs ...string) {
		for _, r := range rs {
			triggers, routes = append(triggers, trigger), append(routes, r)
		}
	}
	add("request_key_mapping_password_change_guard", passwordChangeOutputPurpose)
	add("request_key_mapping_signup_guard", signupOutputPurpose)
	add("request_key_mapping_mfa_request_input_guard", strings.Split(strings.Trim(userAnonymizeMFARequestInputRoutesSQL, "'"), "','")...)
	add("request_key_mapping_expiry_input_guard", requestKeyExpiryInputRoutes()...)
	add("request_key_mapping_password_first_set_guard", passwordFirstSetPurpose)
	add("request_key_mapping_phone_reset_request_guard", phoneResetRequestOutputPurpose)
	return triggers, routes
}

// RequestPreparationExclusionError reports the routes whose dedicated input
// guard is installed but which the shared request preparation guard does not
// exclude. Their input erasures cannot commit until the exclusions are
// restored.
//
// Remediation: run the script RequestPreparationExclusionRepairSQL returns
// for Missing, once, as the owner of identity.request_key_mappings, on its own
// connection (it opens and commits its own transaction, so psql -f or an
// autocommit session both work; do not run it inside an open transaction). It
// appends exactly those route exclusions to request_key_mapping_preparation_guard
// the way each input disposition does when it installs, preserves every
// other installed exclusion, and records nothing in any migration ledger.
// Then restart the service so readiness checks the guard again.
type RequestPreparationExclusionError struct {
	Missing []string
}

func (e RequestPreparationExclusionError) Error() string {
	return "request preparation guard lacks exclusions: " + strings.Join(e.Missing, ", ") +
		"; run postgres.RequestPreparationExclusionRepairSQL for these routes as one script, then restart"
}

// RequestPreparationExclusionRepairSQL returns the self-contained script
// (BEGIN through COMMIT) that appends the given route exclusions to the shared
// request preparation guard. It refuses a guard of any other shape than the
// input dispositions install: a row-level BEFORE UPDATE trigger with no
// column list, enabled, calling identity.scim_standalone_preparation_guard()
// owned by the table owner. Every
// route must be one a dedicated input guard owns; it refuses any other, and
// an empty or repeated list. Run it only for the routes a
// RequestPreparationExclusionError named.
func RequestPreparationExclusionRepairSQL(routes []string) (string, error) {
	_, known := requestPreparationExclusions()
	if len(routes) == 0 {
		return "", identity.InvalidInputError{Field: "request_preparation_exclusion_routes"}
	}
	seen := map[string]bool{}
	quoted := make([]string, 0, len(routes))
	for _, route := range routes {
		if seen[route] || !slices.Contains(known, route) {
			return "", identity.InvalidInputError{Field: "request_preparation_exclusion_routes"}
		}
		seen[route] = true
		// Doubled for a literal inside the dynamic EXECUTE string.
		quoted = append(quoted, "''"+route+"''")
	}
	return `BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='2s';
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_request_preparation_repair$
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
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
   WHERE t.tgrelid='identity.request_key_mappings'::pg_catalog.regclass AND t.tgname='request_key_mapping_preparation_guard'
   AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=19 AND t.tgattr::text=''
   AND t.tgfoid='identity.scim_standalone_preparation_guard()'::pg_catalog.regprocedure AND p.proowner=c.relowner) THEN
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
 EXECUTE header || ' WHEN ((' || predicate || ') AND OLD.route_id NOT IN (` + strings.Join(quoted, ",") + `))' || execution_clause;
END
$identity_request_preparation_repair$;
COMMIT;`, nil
}

// RequireRequestPreparationExclusions verifies that the shared request
// preparation guard excludes every route whose dedicated input guard is
// installed. A database that applied the original signup input step after
// another input disposition fails this check; it is refused, never repaired.
func RequireRequestPreparationExclusions(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil {
		return identity.InvalidInputError{Field: "request_preparation_exclusions"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	triggers, routes := requestPreparationExclusions()
	var missing []string
	if err := pool.Raw().QueryRow(call, requestPreparationExclusionsSQL, triggers, routes).Scan(&missing); err != nil || call.Err() != nil {
		return readFailure(call, err)
	}
	if len(missing) != 0 {
		return RequestPreparationExclusionError{Missing: missing}
	}
	return nil
}

const requestPreparationExclusionsSQL = `WITH want(trigger,route) AS (SELECT * FROM ROWS FROM (pg_catalog.unnest($1::text[]),pg_catalog.unnest($2::text[]))),
guard AS (SELECT pg_catalog.pg_get_triggerdef(t.oid) d FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND t.tgname='request_key_mapping_preparation_guard' AND NOT t.tgisinternal)
SELECT COALESCE(pg_catalog.array_agg(w.route ORDER BY w.route),'{}'::text[]) FROM want w
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND t.tgname=w.trigger AND NOT t.tgisinternal)
 AND NOT EXISTS (SELECT 1 FROM guard g WHERE pg_catalog.strpos(g.d,pg_catalog.quote_literal(w.route))>0)`
