package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource installs the optional
// schema-local SSO recipient lookup function after PreAuthMigrationSource in the
// same Schema. Allocate Version permanently after installed history, then load
// the recipient index source with a later version through the native migrations
// Runner. This transactional step reads and rewrites no stored rows and persists
// no duplicate recipient. Unmanaged existing functions fail rather than being
// silently replaced. There is no destructive downgrade.
//
// The function selects only the private codec's canonical schema-3 opening
// bytes. Other profiles return SQL NULL without text or JSON parsing. Recognized
// records with invalid UTF-8, JSON or recipient projection fail with a fixed
// redacted error. This is only an index projection: its result proves neither
// canonical full-record bytes nor custody, and every reader must independently
// validate both. It supplies no disposal, backfill, credential or authority.
type UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{}

// Load returns one immutable, forward-only transactional function migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_sso_preauth_recipient_projection_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeSSOPreAuthRecipientProjectionSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_sso_preauth_recipient_projection", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// UserAnonymizeSSOPreAuthRecipientIndexMigrationSource installs the optional
// retained-record recipient-order index after the projection source in the same
// Schema. Allocate Version permanently after the projection version and compose
// both sources with the native migrations Runner. It changes no original record,
// issuance bookkeeping, unique claim, state or one-use evidence. There is no
// destructive downgrade; reverting dependent code retains the index.
//
// Apply outside any enclosing transaction with an operator-owned context bounded
// to the installation window. Concurrent creation permits reads and writes but
// scans retained pre-auth transactions, consumes build I/O and storage, and can
// wait for older transactions. Check long transactions and disk headroom before
// installation. Failure or cancellation can leave an invalid index: inspect
// pg_index.indisvalid and indisready plus the exact keys and predicate, not just
// its name. Recovery requires explicitly dropping an invalid index concurrently
// before retrying; an existing valid index requires explicit operator adoption.
// This source never silently adopts either state.
type UserAnonymizeSSOPreAuthRecipientIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{}

// Load returns one immutable, forward-only nontransactional index migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeSSOPreAuthRecipientIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_sso_preauth_recipient_index_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeSSOPreAuthRecipientIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_sso_preauth_transactions_recipient_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// preauth_record.go owns the 8192-byte bound, schema-3 prefix, numeric purpose
// and private recipient path. SSORecoveryPreAuthScope.Validate owns the 1..128
// visible-ASCII domain. JSON extraction is deliberately only a lookup: the
// canonical Go decoder remains the authority for complete record validity.
const userAnonymizeSSOPreAuthRecipientProjectionSQL = `CREATE FUNCTION @schema@.sso_preauth_recipient_id(payload bytea)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
DECLARE
 document jsonb;
 recipient text;
BEGIN
 IF pg_catalog.substring(payload, 1, 12) <> pg_catalog.decode('7b22536368656d61223a332c', 'hex') THEN
  RETURN NULL;
 END IF;

 IF pg_catalog.octet_length(payload) > 8192 THEN
  RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session: invalid SSO pre-auth recipient record';
 END IF;
 document := pg_catalog.convert_from(payload, 'UTF8')::jsonb;
 IF pg_catalog.jsonb_typeof(document) IS DISTINCT FROM 'object'
    OR pg_catalog.jsonb_typeof(document -> 'Schema') IS DISTINCT FROM 'number'
    OR (document ->> 'Schema') IS DISTINCT FROM '3'
    OR pg_catalog.jsonb_typeof(document -> 'Purpose') IS DISTINCT FROM 'number'
    OR (document ->> 'Purpose') IS DISTINCT FROM '2'
    OR pg_catalog.jsonb_typeof(document -> 'Action') IS DISTINCT FROM 'string'
    OR (document ->> 'Action') IS DISTINCT FROM 'identity.sso.break-glass.consume'
    OR pg_catalog.jsonb_typeof(document -> 'SSORecovery') IS DISTINCT FROM 'object'
    OR pg_catalog.jsonb_typeof(document #> '{SSORecovery,RecipientID}') IS DISTINCT FROM 'string' THEN
  RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session: invalid SSO pre-auth recipient record';
 END IF;

 recipient := document #>> '{SSORecovery,RecipientID}';
 IF NOT (recipient COLLATE "C" ~ '^[!-~]{1,128}$') THEN
  RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session: invalid SSO pre-auth recipient record';
 END IF;
 RETURN recipient;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session: invalid SSO pre-auth recipient record';
END;
$function$;`

// PreAuthMigrationSource guarantees one record per tenant/flow. The expression
// index retains that stable tie-breaker while omitting other private profiles
// and disposed records, without releasing any original unique claim.
const userAnonymizeSSOPreAuthRecipientIndexSQL = `CREATE INDEX CONCURRENTLY preauth_transactions_sso_recipient_order ON @schema@.preauth_transactions(tenant_id,(@schema@.sso_preauth_recipient_id(record)) COLLATE "C",flow_id) WHERE record IS NOT NULL AND @schema@.sso_preauth_recipient_id(record) IS NOT NULL;`
