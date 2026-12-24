package postgres

import (
	"context"
	"encoding/hex"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CheckPhonePasswordResetRequestSuppressionStorage verifies, read-only, that
// the installed schema supports PhonePasswordResetRequestSuppression: the
// marker column, its validated shape constraint with the exact definition, the
// provenance cutoff trigger with the suppression-aware body, and the marker
// immutability guard and trigger with their exact definitions. Call it at
// startup when the opt-in is selected, so a binary deployed before the
// migration refuses to start instead of failing phone reset requests. It
// reports invalid input when the opt-in is not selected. Writers still fail
// closed per request if the schema later disagrees.
func (c *Coordinator) CheckPhonePasswordResetRequestSuppressionStorage(ctx context.Context) error {
	if ctx == nil || c == nil || c.pool == nil || c.pool.Raw() == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !c.requestKeys.PhonePasswordResetRequestSuppression || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return invalidRequestKey()
	}
	w, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	var ready bool
	if err := c.pool.Raw().QueryRow(w, phoneResetRequestSuppressionStorageSQL, phoneResetRequestSuppressedCutoffBody,
		phoneResetRequestSuppressionShapeDefinition, phoneResetRequestSuppressionGuardBody, phoneResetRequestSuppressionTriggerDefinition,
		historicalPhoneCutoffDefinition()).Scan(&ready); err != nil || w.Err() != nil {
		return readFailure(w, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// The deparsed definitions the expansion installs. Comparing them exactly
// pins the shape (including its NULL-identity clause), the immutability guard
// and its trigger, not merely their names.
var phoneResetRequestSuppressionShapeDefinition = `CHECK (((` + phoneResetRequestSuppressedColumn + ` IS NULL) OR (` + phoneResetRequestSuppressedColumn + ` AND (phone_reset_request_preparation_subject_id IS NULL) AND (method = 'POST'::text) AND ((route_id)::text = '` + phoneResetRequestOutputPurpose + `'::text) AND (request_preparation_identity IS NOT NULL) AND (request_preparation_identity = decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `'::text, 'hex'::text)))))`

const phoneResetRequestSuppressionGuardBody = `
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_suppressed_immutable',
  MESSAGE='immutable phone request preparation suppression';
END;
`

const phoneResetRequestSuppressionTriggerDefinition = `CREATE TRIGGER request_key_mapping_phone_reset_preparation_suppressed BEFORE UPDATE ON identity.request_key_mappings FOR EACH ROW WHEN ((new.` + phoneResetRequestSuppressedColumn + ` IS DISTINCT FROM old.` + phoneResetRequestSuppressedColumn + `)) EXECUTE FUNCTION identity.guard_phone_reset_request_preparation_suppressed()`

const phoneResetRequestSuppressionStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_attribute a
 WHERE a.attrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND a.attname='` + phoneResetRequestSuppressedColumn + `' AND NOT a.attisdropped
 AND a.atttypid='pg_catalog.bool'::pg_catalog.regtype
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint k
 WHERE k.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND k.conname='identity_phone_reset_request_preparation_suppressed_shape' AND k.contype='c' AND k.convalidated
 AND pg_catalog.pg_get_constraintdef(k.oid)=$2
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_provenance_cutoff()')
 AND p.prosrc=$1 AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND t.tgname='request_key_mapping_phone_reset_preparation_cutoff' AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_provenance_cutoff()')
 AND pg_catalog.pg_get_triggerdef(t.oid)=$5
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_suppressed()')
 AND p.prosrc=$3 AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND t.tgname='request_key_mapping_phone_reset_preparation_suppressed' AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_suppressed()')
 AND pg_catalog.pg_get_triggerdef(t.oid)=$4
)`
