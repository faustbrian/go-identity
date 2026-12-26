package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// RequireRequestKeyExpiryInputErasure reports ForbiddenError unless the
// installed expiry input guard has exactly this release's source and guards
// request_key_mappings. Call it at composition before setting
// CoordinatorConfig.EraseExpiredRequestInputs.
func RequireRequestKeyExpiryInputErasure(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil {
		return identity.InvalidInputError{Field: "request_key_expiry_input_erasure"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var source, called bool
	if err := pool.Raw().QueryRow(call, requestKeyExpiryInputLiveSQL(), requestKeyExpiryInputGuardSource()).Scan(&source, &called); err != nil || call.Err() != nil {
		return readFailure(call, err)
	}
	if !source || !called {
		return identity.ForbiddenError{}
	}
	return nil
}

// requestKeyExpiryInputLiveSQL also requires the shared preparation guard to
// still exclude every listed route, so a later step that reinstalled it
// without the exclusion reads as not live.
func requestKeyExpiryInputLiveSQL() string {
	excluded := ""
	for _, route := range requestKeyExpiryInputRoutes() {
		excluded += " AND position('''" + route + "''' IN pg_catalog.pg_get_triggerdef(g.oid))>0"
	}
	return `WITH f AS (SELECT p.oid,p.prosrc FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_request_key_expiry_input_disposition()'))
SELECT COALESCE((SELECT prosrc=$1 FROM f),false),
 EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_depend d
  ON d.classid='pg_catalog.pg_trigger'::pg_catalog.regclass AND d.objid=t.oid
  AND d.refclassid='pg_catalog.pg_proc'::pg_catalog.regclass AND d.refobjid=(SELECT oid FROM f)
  WHERE t.tgrelid='identity.request_key_mappings'::pg_catalog.regclass AND t.tgname='request_key_mapping_expiry_input_guard' AND NOT t.tgisinternal)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger g WHERE g.tgrelid='identity.request_key_mappings'::pg_catalog.regclass
  AND g.tgname='request_key_mapping_preparation_guard' AND NOT g.tgisinternal` + excluded + `)`
}

// RetireExpiredRequestInputs erases the sealed input of at most limit
// (1..1000) admin password set mappings in tenant whose ID an expiry fence
// retired before this erasure existed. It changes nothing else and returns
// how many rows it erased; repeat until it returns fewer than limit. It
// refuses while RequireRequestKeyExpiryInputErasure does.
func RetireExpiredRequestInputs(ctx context.Context, pool *database.Pool, tenant identity.TenantID, limit int) (int, error) {
	if ctx == nil || pool == nil || tenant == "" || limit < 1 || limit > 1000 {
		return 0, identity.InvalidInputError{Field: "request_key_expiry_input_retirement"}
	}
	if err := RequireRequestKeyExpiryInputErasure(ctx, pool); err != nil {
		return 0, err
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tag, err := pool.Raw().Exec(call, retireExpiredRequestInputsSQL, string(tenant), requestKeyExpiryInputRoutes(), limit)
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	return int(tag.RowsAffected()), nil
}

// The retained-input partial index bounds the tenant's range; each row is
// locked and rechecked by the guard.
const retireExpiredRequestInputsSQL = `UPDATE identity.request_key_mappings m
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=substring(k.request_key_expiry_fingerprint FROM 1 FOR 16)
 FROM identity.identity_command_id_claims k
 WHERE k.command_id=m.command_id AND k.retired AND k.request_key_expiry_fingerprint IS NOT NULL
 AND m.command_id IN (SELECT r.command_id FROM identity.request_key_mappings r
  WHERE r.tenant_id=$1 AND r.route_id=ANY($2::text[]) AND r.actor_kind='user' AND r.method='POST'
  AND r.request_preparation_ciphertext IS NOT NULL AND r.request_preparation_erased_by IS NULL
  AND EXISTS (SELECT 1 FROM identity.identity_command_id_claims c WHERE c.command_id=r.command_id AND c.retired AND c.request_key_expiry_fingerprint IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(r.tenant_id,r.route_id,r.command_id))
  ORDER BY r.command_id LIMIT $3 FOR UPDATE OF r SKIP LOCKED)`
