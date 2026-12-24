package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// A suppressed phone reset request (an absent, unverified or ineligible
// account) keeps the registered request's exact key mapping and preparation
// identity, but carries no recipient subject. The additive marker column
// phone_reset_request_preparation_suppressed records that decision; the
// provenance cutoff admits a NULL subject only with the marker set. These
// readers accept the catalog before and after that expansion, so binaries
// that understand it can ship before the schema and keep working after it.
// Until the column exists, every reader behaves exactly as before.

const phoneResetRequestSuppressedColumn = "phone_reset_request_preparation_suppressed"

// phoneResetRequestSuppressedCutoffBody is the provenance cutoff function body
// after the suppression expansion: marked suppressed rows pass, every other
// new NULL-subject phone preparation is still refused.
const phoneResetRequestSuppressedCutoffBody = `
BEGIN
 IF NEW.phone_reset_request_preparation_suppressed IS TRUE THEN
  RETURN NULL;
 END IF;
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_provenance_cutoff',
  MESSAGE='new phone request preparation requires subject provenance';
END;
`

// historicalPhoneCutoffBodies lists every installed cutoff body the
// historical-input readers accept: the original and the suppression-aware one.
func historicalPhoneCutoffBodies() []string {
	return []string{historicalPhoneCutoffBody(), phoneResetRequestSuppressedCutoffBody}
}

// The suppression-aware historical range index excludes suppressed rows, which
// are never legacy unattributed input.
const historicalPhoneResetInputSuppressedIndexName = "request_key_mappings_phone_reset_historical_input_v2"

var historicalPhoneResetInputSuppressedSelectionPredicate = historicalPhoneResetInputSelectionPredicate + `
 AND ` + phoneResetRequestSuppressedColumn + ` IS NOT TRUE`

var historicalPhoneResetInputSuppressedIndexPredicate = historicalPhoneResetInputIndexPredicate[:len(historicalPhoneResetInputIndexPredicate)-1] +
	` AND (` + phoneResetRequestSuppressedColumn + ` IS NOT TRUE))`

// historicalPhoneInputStorage is the suppression shape the installed catalog
// supports: whether the marker column exists and whether the suppression-aware
// range index is valid and usable.
type historicalPhoneInputStorage struct {
	marker, index bool
}

const historicalPhoneInputStorageLockSQL = `LOCK TABLE identity.request_key_mappings IN ACCESS SHARE MODE`

const historicalPhoneInputStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_attribute a
 WHERE a.attrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND a.attname='` + phoneResetRequestSuppressedColumn + `' AND NOT a.attisdropped
 AND a.atttypid='pg_catalog.bool'::pg_catalog.regtype
), EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.` + historicalPhoneResetInputSuppressedIndexName + `')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

// readHistoricalPhoneInputStorage first takes ACCESS SHARE on the mappings, so
// the expansion's ACCESS EXCLUSIVE ALTER cannot commit between this catalog
// read and the queries chosen from it in the same transaction.
func readHistoricalPhoneInputStorage(ctx context.Context, tx pgx.Tx) (historicalPhoneInputStorage, error) {
	var s historicalPhoneInputStorage
	if _, err := tx.Exec(ctx, historicalPhoneInputStorageLockSQL); err != nil || ctx.Err() != nil {
		return historicalPhoneInputStorage{}, readFailure(ctx, err)
	}
	if err := tx.QueryRow(ctx, historicalPhoneInputStorageSQL).Scan(&s.marker, &s.index); err != nil || ctx.Err() != nil {
		return historicalPhoneInputStorage{}, readFailure(ctx, err)
	}
	if s.index && !s.marker {
		// The index predicate names the marker; it cannot exist without it.
		return historicalPhoneInputStorage{}, identity.UnavailableError{}
	}
	return s, nil
}

// The suppression-aware index readiness is the original range check against
// the v2 index name; the caller binds the v2 predicate.
const historicalPhoneResetInputSuppressedRangeReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.` + historicalPhoneResetInputSuppressedIndexName + `')
 AND i.indrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='namespace'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)=$1
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.conname='identity_request_preparation_disposition_shape' AND c.contype='c' AND c.convalidated
) AND NOT EXISTS (SELECT 1 FROM identity.request_key_namespaces WHERE namespace=$2 AND key_identity<>$3)`

var historicalPhoneResetInputSuppressedPageSQL = `SELECT command_id FROM identity.request_key_mappings
 WHERE namespace=$1 AND tenant_id=$2 AND command_id>$3 AND ` + historicalPhoneResetInputSuppressedSelectionPredicate + `
 ORDER BY command_id LIMIT $4`

// Before the v2 index is valid, the original index still bounds the range and
// a residual filter drops suppressed rows.
var historicalPhoneResetInputMarkedPageSQL = `SELECT command_id FROM identity.request_key_mappings
 WHERE namespace=$1 AND tenant_id=$2 AND command_id>$3 AND ` + historicalPhoneResetInputSelectionPredicate + `
 AND ` + phoneResetRequestSuppressedColumn + ` IS NOT TRUE
 ORDER BY command_id LIMIT $4`

// The marked observation is the original observation plus the marker filter.
const userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END
 FROM identity.request_key_mappings m
 JOIN identity.request_key_namespaces n USING(namespace)
 LEFT JOIN identity.identity_command_id_claims c ON c.command_id=m.command_id
 LEFT JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='service-account' AND m.method='POST' AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND m.phone_reset_request_preparation_subject_id IS NULL AND m.request_preparation_erased_by IS NULL
 AND m.` + phoneResetRequestSuppressedColumn + ` IS NOT TRUE
 AND c.command_id IS NULL AND j.command_id IS NULL
 FOR SHARE OF m,n`

func (s historicalPhoneInputStorage) pageSQL() string {
	switch {
	case s.index:
		return historicalPhoneResetInputSuppressedPageSQL
	case s.marker:
		return historicalPhoneResetInputMarkedPageSQL
	default:
		return historicalPhoneResetInputPageSQL
	}
}

func (s historicalPhoneInputStorage) observationSQL() string {
	if s.marker {
		return userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL
	}
	return userAnonymizePhoneResetRequestHistoricalInputObservationSQL
}
