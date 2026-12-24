package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// SessionCacheTargetPage contains only original native session IDs for later
// exact-session cache invalidation. SessionIDs is independently owned. NextAfter
// is present only when HasMore, and is a trusted internal continuation, not an
// authorization token or an acknowledgement. Do not log or publish its IDs.
type SessionCacheTargetPage struct {
	SessionIDs []string
	NextAfter  string
	HasMore    bool
}

// Format keeps pseudonymous session identifiers out of default diagnostics.
func (SessionCacheTargetPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SessionCacheTargetPage(redacted)"))
}

// AnonymizedSessionCacheTargetReader borrows a primary pool, owns no background
// work, and is safe for concurrent calls. It observes native issuance history;
// it neither invalidates a cache nor persists progress or an acknowledgement.
type AnonymizedSessionCacheTargetReader struct {
	repository *Repository
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionCacheTargetReader pins trusted worker configuration to
// the frozen identity/session/valkey contract and retention revision. Install
// IssueMigrationSource and UserAnonymizeCacheTargetMigrationSource first. This
// does not cover external session imports lacking native issuance evidence.
// Configuration validation performs no I/O; the caller retains pool ownership.
func NewAnonymizedSessionCacheTargetReader(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSessionCacheTargetReader, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_cache_target_selection"}
	}
	repository, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionCacheTargetReader{repository: repository, schema: config.Schema, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session/valkey", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies the exact physical full subject-order index without
// reading session IDs or installing migrations. Missing, invalid, unready or
// differently shaped storage returns a redacted unavailable error.
func (s *AnonymizedSessionCacheTargetReader) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_cache_target_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireSessionCacheTargetStorage(call, s.repository.pool.Raw(), s.schema)
}

// ReadPage observes at most limit (1–32) targets and one validated lookahead in
// one bounded transaction under LockUserAnonymizeConsumerAdmission. Scope and
// cursor must come from trusted worker dispatch, never a public request; pass
// an empty cursor for the first page. Every call rechecks the exact generation,
// selected consumer, frozen contract and live hold. A hold permits this limited
// projection for authority invalidation, not payload erasure.
//
// IDs remain observable after native payload cleanup: writeIssuedSession retains
// session_issuances in the issuance transaction and native cleaners never delete
// that history. No credential, digest, family, current session state or other
// subject is projected. An empty successful page is distinct from unavailable
// history; any failure or cancellation returns a zero page. A successful read
// neither advances a durable cursor nor authorizes a later cache acknowledgement.
func (s *AnonymizedSessionCacheTargetReader) ReadPage(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, afterSessionID string, limit int) (SessionCacheTargetPage, error) {
	var zero SessionCacheTargetPage
	if s == nil || s.repository == nil || !validSessionCacheTargetRead(ctx, scope, afterSessionID, limit) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_target_read"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return zero, sessionCacheTargetReadError(call, err)
	}
	tx, err := s.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, sessionCacheTargetReadError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	if _, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection); err != nil {
		return zero, err
	}
	// LIFECYCLE_CASCADES requires holds to permit authority revocation. This
	// read-only ID projection deliberately does not inherit erasure's hold gate.
	page, err := readSessionCacheTargetPage(call, tx, s.schema, scope, afterSessionID, limit)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, sessionCacheTargetReadError(call, err)
	}
	return page, nil
}

type sessionCacheTargetStorageReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func validSessionCacheTargetRead(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after string, limit int) bool {
	return validSessionCompletionScope(ctx, scope) && (after == "" || scopeID(after)) && limit >= 1 && limit <= 32
}

func readSessionCacheTargetPage(ctx context.Context, reader sessionCacheTargetStorageReader, schema string, scope kernel.UserAnonymizeCascadeScope, after string, limit int) (SessionCacheTargetPage, error) {
	var zero SessionCacheTargetPage
	if nilIssueDependency(reader) || !validSchema(schema) || !validSessionCacheTargetRead(ctx, scope, after, limit) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_target_read"}
	}
	if err := requireSessionCacheTargetStorage(ctx, reader, schema); err != nil {
		return zero, err
	}
	rows, err := reader.Query(ctx, sessionCacheTargetPageSQL(schema), string(scope.TenantID), string(scope.UserID), after, int32(limit+1)) // #nosec G115 -- callers check the limit to 1..32.
	if err != nil {
		return zero, sessionCacheTargetReadError(ctx, err)
	}
	defer rows.Close()
	var ids []string
	previous := after
	for rows.Next() {
		if len(ids) == limit+1 {
			return zero, identity.UnavailableError{}
		}
		var id string
		if err := rows.Scan(&id); err != nil || ctx.Err() != nil {
			return zero, sessionCacheTargetReadError(ctx, err)
		}
		if !scopeID(id) || id <= previous {
			return zero, identity.UnavailableError{}
		}
		ids = append(ids, strings.Clone(id))
		previous = id
	}
	if err := rows.Err(); err != nil || ctx.Err() != nil {
		return zero, sessionCacheTargetReadError(ctx, err)
	}
	page := SessionCacheTargetPage{SessionIDs: ids}
	if len(ids) > limit {
		page.HasMore, page.NextAfter = true, ids[limit-1]
		page.SessionIDs = append([]string(nil), ids[:limit]...)
	}
	return page, nil
}

func requireSessionCacheTargetStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	if err := ctx.Err(); err != nil {
		return sessionCacheTargetReadError(ctx, err)
	}
	var ready bool
	if err := reader.QueryRow(ctx, sessionCacheTargetIndexReadySQL, pgx.Identifier{schema, "session_issuances_subject_order"}.Sanitize(),
		pgx.Identifier{schema, "session_issuances"}.Sanitize()).Scan(&ready); err != nil || ctx.Err() != nil {
		return sessionCacheTargetReadError(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func sessionCacheTargetReadError(ctx context.Context, err error) error {
	// Missing required history must not be mistaken for an absent target.
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return readError(ctx, err)
}

const sessionCacheTargetIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass($1) AND i.indrelid=pg_catalog.to_regclass($2)
 AND i.indisvalid AND i.indisready AND i.indislive AND a.amname='btree'
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND i.indkey[0]=1 AND i.indkey[1]=4 AND i.indkey[2]=5
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]='pg_catalog."C"'::pg_catalog.regcollation
)`

func sessionCacheTargetPageSQL(schema string) string {
	// Preserve subject order for dense histories rather than scanning another
	// user's tenant/session unique index before finding this bounded page.
	return `SELECT session_id FROM ` + pgx.Identifier{schema, "session_issuances"}.Sanitize() + `
 WHERE tenant_id=$1 AND user_id BETWEEN $2 AND $2 AND session_id>$3
 ORDER BY user_id,session_id LIMIT $4::integer`
}
