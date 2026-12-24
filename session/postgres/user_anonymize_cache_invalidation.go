package postgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSessionCacheInvalidationOutcomeUnknown means the primary did not confirm
// the progress commit. No progress is returned with this error. Use Status or
// retry the same admitted scope; repeated invalidation only discards evidence.
var ErrSessionCacheInvalidationOutcomeUnknown = errors.New("session/postgres: anonymization cache progress outcome unknown")

// SessionCacheInvalidator is the trusted selected positive-cache projection.
// Invalidate returns nil only after exact-session invalidation is confirmed;
// repeating an unknown result must safely discard stale evidence again.
// LifecycleProjectionDigest returns the immutable local identity of that actual
// configured projection without I/O, not a credential. Both methods must be concurrency-safe;
// Invalidate must respect its bounded context. No raw cache keys are accepted.
type SessionCacheInvalidator interface {
	Invalidate(context.Context, identity.TenantID, string) error
	LifecycleProjectionDigest() ([32]byte, error)
}

// SessionCacheInvalidationProgress reports only a durable confirmed prefix for
// one admitted generation and configured projection. The zero value means no
// checkpoint exists. Exhausted does not acknowledge the cache consumer, any
// other consumer, or terminal anonymization. Session IDs remain private.
type SessionCacheInvalidationProgress struct {
	Revision  uint64
	Confirmed uint64
	Exhausted bool
}

// AnonymizedSessionCacheInvalidator borrows a primary pool and selected cache,
// owns no background work, and is safe for concurrent calls. Owner locks and
// exact compare-and-set protect progress; concurrent calls may conservatively
// repeat cache invalidation but cannot skip an unconfirmed target.
type AnonymizedSessionCacheInvalidator struct {
	targets    *AnonymizedSessionCacheTargetReader
	cache      SessionCacheInvalidator
	projection [32]byte
}

// NewAnonymizedSessionCacheInvalidator pins identity/session/valkey's frozen
// contract, retention revision and actual configured cache projection. Install
// IssueMigrationSource, UserAnonymizeCacheTargetMigrationSource and
// UserAnonymizeCacheInvalidationMigrationSource in config.Schema before use.
// It covers retained native issuance targets, not external session imports.
// Construction performs no database or cache I/O beyond the local digest call.
func NewAnonymizedSessionCacheInvalidator(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64, cache SessionCacheInvalidator) (*AnonymizedSessionCacheInvalidator, error) {
	if nilIssueDependency(cache) {
		return nil, identity.InvalidInputError{Field: "session_anonymization_cache_invalidator"}
	}
	targets, err := NewAnonymizedSessionCacheTargetReader(pool, config, contract, retentionVersion)
	if err != nil {
		return nil, err
	}
	projection, err := cache.LifecycleProjectionDigest()
	if err != nil || projection == ([32]byte{}) {
		return nil, identity.UnavailableError{}
	}
	return &AnonymizedSessionCacheInvalidator{targets: targets, cache: cache, projection: projection}, nil
}

// Invalidate observes at most limit (1–32) exact next targets with their durable
// cursor in one short admitted transaction, releases PostgreSQL before cache
// I/O, and stops at the first failed or unknown reply. Only the confirmed prefix
// may commit, under fresh admission and an exact original-progress compare-and-
// set. A legal hold permits this authority invalidation, not payload erasure.
//
// Scope must come from trusted worker dispatch, never a public request. A cache
// failure after a prefix commit returns that durable progress and a redacted
// error. Failure before the first confirmed target writes nothing; a validated
// empty final page may persist exhausted progress. Concurrent CAS loss, changed
// admission/projection and uncertain commits return zero progress, not the
// tentative prefix. Recover with Status or a same-scope retry. No acknowledgement,
// session payload mutation or cascade terminalization is performed.
func (s *AnonymizedSessionCacheInvalidator) Invalidate(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SessionCacheInvalidationProgress, error) {
	var zero SessionCacheInvalidationProgress
	if !s.valid(ctx, scope) || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_invalidation"}
	}
	call, cancel := context.WithTimeout(ctx, s.targets.repository.maximumDuration)
	defer cancel()
	before, page, err := s.readBatch(call, scope, limit)
	if err != nil {
		return zero, err
	}
	if before.Exhausted {
		return before.SessionCacheInvalidationProgress, nil
	}
	if before.Revision == math.MaxInt64 || before.Confirmed > math.MaxInt64-uint64(limit) {
		return zero, identity.ConflictError{}
	}
	confirmed, unfinished := invalidateSessionCachePrefix(call, s.cache, s.projection, scope.TenantID, page)
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	after := before
	after.Exhausted = confirmed == len(page.SessionIDs) && !page.HasMore && unfinished == nil
	if confirmed == 0 && !after.Exhausted {
		return zero, unfinished
	}
	if confirmed > 0 {
		after.after = page.SessionIDs[confirmed-1]
	}
	after.Confirmed += uint64(confirmed) // #nosec G115 -- confirmed is a non-negative count of at most 32 sessions.
	after.Revision++
	if err := s.commitPrefix(call, scope, before, after); err != nil {
		return zero, err
	}
	return after.SessionCacheInvalidationProgress, unfinished
}

// Status rereads only durable progress under current exact pending admission
// and the bound projection. It performs no cache invalidation. An absent row is
// ordinary zero progress, not unavailable storage or a completed consumer.
// A stale scope or changed projection returns zero progress and a conflict.
func (s *AnonymizedSessionCacheInvalidator) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (SessionCacheInvalidationProgress, error) {
	var zero SessionCacheInvalidationProgress
	if !s.valid(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_status"}
	}
	call, cancel := context.WithTimeout(ctx, s.targets.repository.maximumDuration)
	defer cancel()
	tx, before, err := s.openProgress(call, scope)
	if err != nil {
		return zero, err
	}
	defer rollbackSessionCacheInvalidation(call, tx)
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, sessionCacheTargetReadError(call, err)
	}
	return before.SessionCacheInvalidationProgress, nil
}

func (s *AnonymizedSessionCacheInvalidator) valid(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	return s != nil && s.targets != nil && s.targets.repository != nil && !nilIssueDependency(s.cache) && s.projection != ([32]byte{}) && validSessionCompletionScope(ctx, scope)
}

func (s *AnonymizedSessionCacheInvalidator) readBatch(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionCacheInvalidationCheckpoint, SessionCacheTargetPage, error) {
	var zero sessionCacheInvalidationCheckpoint
	var empty SessionCacheTargetPage
	tx, before, err := s.openProgress(ctx, scope)
	if err != nil {
		return zero, empty, err
	}
	defer rollbackSessionCacheInvalidation(ctx, tx)
	page := empty
	if !before.Exhausted {
		page, err = readSessionCacheTargetPage(ctx, tx, s.targets.schema, scope, before.after, limit)
		if err != nil {
			return zero, empty, err
		}
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return zero, empty, sessionCacheTargetReadError(ctx, err)
	}
	return before, page, nil
}

func (s *AnonymizedSessionCacheInvalidator) openProgress(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (pgx.Tx, sessionCacheInvalidationCheckpoint, error) {
	var zero sessionCacheInvalidationCheckpoint
	if err := checkSessionCacheProjection(ctx, s.cache, s.projection); err != nil {
		return nil, zero, err
	}
	tx, err := s.targets.repository.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, zero, readError(ctx, err)
	}
	if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.targets.selection); err != nil {
		rollbackSessionCacheInvalidation(ctx, tx)
		return nil, zero, err
	}
	before, err := readSessionCacheInvalidationProgress(ctx, tx, s.targets.schema, scope, s.projection)
	if err != nil {
		rollbackSessionCacheInvalidation(ctx, tx)
		return nil, zero, err
	}
	return tx, before, nil
}

func (s *AnonymizedSessionCacheInvalidator) commitPrefix(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, before, after sessionCacheInvalidationCheckpoint) error {
	tx, current, err := s.openProgress(ctx, scope)
	if err != nil {
		return err
	}
	defer rollbackSessionCacheInvalidation(ctx, tx)
	if current != before {
		return identity.ConflictError{}
	}
	args := []any{string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), s.projection[:],
		int64(after.Revision), after.after, int64(after.Confirmed), after.Exhausted} // #nosec G115 -- Invalidate keeps revision and confirmed at most MaxInt64 before advancing.
	query := insertSessionCacheInvalidationProgressSQL(s.targets.schema)
	if before.Revision != 0 {
		query = advanceSessionCacheInvalidationProgressSQL(s.targets.schema)
		args = append(args, int64(before.Revision), before.after, int64(before.Confirmed)) // #nosec G115 -- the stored checkpoint values come from positive bigints.
	}
	changed, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return readError(ctx, err)
	}
	if changed.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	if err := ctx.Err(); err != nil {
		return readError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return ErrSessionCacheInvalidationOutcomeUnknown
	}
	return nil
}

func checkSessionCacheProjection(ctx context.Context, cache SessionCacheInvalidator, expected [32]byte) error {
	if err := ctx.Err(); err != nil {
		return readError(ctx, err)
	}
	actual, err := cache.LifecycleProjectionDigest()
	if err != nil {
		return identity.UnavailableError{}
	}
	if actual != expected {
		return identity.ConflictError{}
	}
	return nil
}

func invalidateSessionCachePrefix(ctx context.Context, cache SessionCacheInvalidator, projection [32]byte, tenant identity.TenantID, page SessionCacheTargetPage) (int, error) {
	confirmed := 0
	for _, id := range page.SessionIDs {
		if err := checkSessionCacheProjection(ctx, cache, projection); err != nil {
			return confirmed, err
		}
		if err := cache.Invalidate(ctx, tenant, id); err != nil || ctx.Err() != nil {
			return confirmed, readError(ctx, err)
		}
		confirmed++
	}
	return confirmed, nil
}

func rollbackSessionCacheInvalidation(ctx context.Context, tx pgx.Tx) {
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	_ = tx.Rollback(release)
}

type sessionCacheInvalidationCheckpoint struct {
	SessionCacheInvalidationProgress
	after string
}

type storedSessionCacheInvalidationProgress struct {
	projection      []byte
	after           string
	revision, count int64
	exhausted       bool
}

func (p storedSessionCacheInvalidationProgress) checkpoint(projection [32]byte) (sessionCacheInvalidationCheckpoint, error) {
	var zero sessionCacheInvalidationCheckpoint
	if len(p.projection) != 32 || [32]byte(p.projection) != projection {
		return zero, identity.ConflictError{}
	}
	if p.revision <= 0 || p.count < 0 || (p.revision-1 == p.count && !p.exhausted) ||
		(p.count == 0 && (p.after != "" || !p.exhausted || p.revision != 1)) ||
		(p.count > 0 && (!scopeID(p.after) || (p.count-1)/32 >= p.revision || p.revision-1 > p.count)) {
		return zero, identity.UnavailableError{}
	}
	return sessionCacheInvalidationCheckpoint{SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{
		Revision: uint64(p.revision), Confirmed: uint64(p.count), Exhausted: p.exhausted,
	}, after: p.after}, nil
}

func readSessionCacheInvalidationProgress(ctx context.Context, tx pgx.Tx, schema string, scope kernel.UserAnonymizeCascadeScope, projection [32]byte) (sessionCacheInvalidationCheckpoint, error) {
	var zero sessionCacheInvalidationCheckpoint
	var stored storedSessionCacheInvalidationProgress
	err := tx.QueryRow(ctx, sessionCacheInvalidationProgressSQL(schema), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&stored.projection, &stored.revision, &stored.after, &stored.count, &stored.exhausted)
	if err := ctx.Err(); err != nil {
		return zero, readError(ctx, err)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, nil
	}
	if err != nil {
		return zero, readError(ctx, err)
	}
	return stored.checkpoint(projection)
}

func sessionCacheInvalidationProgressSQL(schema string) string {
	return `SELECT projection_digest,revision,after_session_id,confirmed_count,exhausted FROM ` + pgx.Identifier{schema, "user_anonymize_cache_progress"}.Sanitize() + `
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/session/valkey'`
}

func insertSessionCacheInvalidationProgressSQL(schema string) string {
	return `INSERT INTO ` + pgx.Identifier{schema, "user_anonymize_cache_progress"}.Sanitize() + `
 (tenant_id,cascade_id,generation,projection_digest,revision,after_session_id,confirmed_count,exhausted)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,cascade_id,generation) DO NOTHING`
}

func advanceSessionCacheInvalidationProgressSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "user_anonymize_cache_progress"}.Sanitize() + `
 SET revision=$5,after_session_id=$6,confirmed_count=$7,exhausted=$8
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric
 AND consumer_id='identity/session/valkey' AND projection_digest=$4
 AND revision=$9 AND after_session_id=$10 AND confirmed_count=$11 AND NOT exhausted`
}
