package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ReadSCIMStandalonePatchLegacyPreparationPresence reports whether the exact
// tenant has retained, unannotated native managed standalone User PATCH
// preparation in the caller's transaction snapshot. True is positive legacy
// custody; false with no error means absence only in that snapshot. Neither
// result attributes legacy custody to an organization, provider or connection,
// authorizes access, or establishes current or future retirement readiness.
// In particular, a concurrent legacy writer can invalidate absence immediately.
//
// Install SCIMStandalonePreparationLegacyPresenceMigrationSource before use.
// Missing or unusable access paths and storage failures return Unavailable,
// never a successful absence. Invalid tenant, nil context/transaction or a
// context without a deadline returns InvalidInput. Cancellation is preserved.
// The caller owns the bounded context, transaction, authorization and any
// retirement fencing; this function never begins, commits or changes a
// transaction, returns ciphertext/record identifiers, or erases custody.
func ReadSCIMStandalonePatchLegacyPreparationPresence(ctx context.Context, tx pgx.Tx, tenant identity.TenantID) (bool, error) {
	if ctx == nil || tx == nil || !queryScopeText(string(tenant)) {
		return false, identity.InvalidInputError{Field: "scim_legacy_preparation_presence"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return false, identity.InvalidInputError{Field: "scim_legacy_preparation_presence"}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var present *bool
	err := tx.QueryRow(ctx, readSCIMStandalonePatchLegacyPreparationPresenceSQL,
		string(tenant), scimStandalonePreparationLegacyPredicateSQL).Scan(&present)
	if err != nil {
		return false, readFailure(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if present == nil {
		return false, identity.UnavailableError{}
	}
	return *present, nil
}

// The catalog check gates the read in the same statement snapshot. Ordering
// by native immutable created_at selects first-retained custody through the
// scoped partial index rather than the unrelated global command-ID index.
// A scalar constant preserves the order where EXISTS would discard it;
// neither a timestamp nor a record identifier leaves the query.
const readSCIMStandalonePatchLegacyPreparationPresenceSQL = `SELECT CASE WHEN EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
 JOIN pg_catalog.pg_am m ON m.oid=k.relam AND m.amname='btree'
 JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attname='tenant_id'
 JOIN pg_catalog.pg_opclass o ON o.oid=i.indclass[0]
 JOIN pg_catalog.pg_opclass c ON c.oid=i.indclass[1]
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_scim_preparation_legacy_presence')
 AND i.indrelid='identity.request_key_mappings'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique
 AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indexprs IS NULL AND i.indoption[0]=0 AND i.indoption[1]=0
 AND i.indcollation[0]=a.attcollation AND o.opcname='text_ops' AND o.opcnamespace='pg_catalog'::regnamespace
 AND i.indcollation[1]=0 AND c.opcname='timestamptz_ops' AND c.opcnamespace='pg_catalog'::regnamespace
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='created_at'
 AND pg_catalog.regexp_replace(pg_catalog.pg_get_expr(i.indpred,i.indrelid),'[[:space:]()]|::text','','g')
     =pg_catalog.regexp_replace($2::text,'[[:space:]()]|::text','','g')
) THEN COALESCE((
 SELECT true FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND ` + scimStandalonePreparationLegacyPredicateSQL + `
 ORDER BY created_at LIMIT 1
),false) ELSE NULL END`
