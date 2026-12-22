package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// SessionFamilyCacheInvalidator is the existing positive-cache family discard
// boundary. Nil means known successful invalidation; an uncertain result must
// remain retryable. The projection digest is immutable local configuration,
// not a credential. Both methods must be concurrency-safe; invalidation must
// respect its bounded context and must never establish session authority.
type SessionFamilyCacheInvalidator interface {
	InvalidateFamily(context.Context, identity.TenantID, string) error
	LifecycleProjectionDigest() ([32]byte, error)
}

// CanonicalFamilyCacheInvalidator borrows the primary and selected positive
// cache. The original family_revocations row owns its durable confirmation;
// it creates no inbox, session validity, transaction worker or replay engine.
// Concurrent exact deliveries may repeat safe discard, never replace event or
// projection identity. Close dependencies after all calls finish. Zero is invalid.
type CanonicalFamilyCacheInvalidator struct {
	repository *Repository
	cache      SessionFamilyCacheInvalidator
	projection [32]byte
}

// NewCanonicalFamilyCacheInvalidator selects only exact family events captured
// by the original FamilyReplayGuard with CanonicalCacheCheckpoint. Install both
// CanonicalFamilyCacheMigrationSource phases first. MaximumDuration is 1 ms to
// 5 seconds; an earlier caller deadline wins. Construction performs no I/O
// beyond the trusted cache's local immutable projection digest.
func NewCanonicalFamilyCacheInvalidator(pool *database.Pool, config Config, cache SessionFamilyCacheInvalidator) (*CanonicalFamilyCacheInvalidator, error) {
	if nilIssueDependency(cache) || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second {
		return nil, identity.InvalidInputError{Field: "session_canonical_family_cache_configuration"}
	}
	repository, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	projection, err := cache.LifecycleProjectionDigest()
	if err != nil || projection == ([32]byte{}) {
		return nil, identity.UnavailableError{}
	}
	return &CanonicalFamilyCacheInvalidator{repository: repository, cache: cache, projection: projection}, nil
}

// Invalidate matches the captured original event, tenant, command, family and
// authoritative successor before any cache effect. It binds the projection,
// releases SQL, calls existing InvalidateFamily, then confirms only a known
// success under that unchanged binding. Unknown leaves zero/pending for exact
// retry. Confirmed retries remain historical even after cache loss; they never
// recreate positive evidence, extend TTL or authenticate a principal.
// Confirmation covers only the projection bound when it was confirmed, not
// the caller's current one: a deployment on a different projection, such as a
// rolling deploy with a new epoch or namespace, keeps its pre-revocation cached
// positives until their cache age (at most 20s in Reference) runs out.
func (s *CanonicalFamilyCacheInvalidator) Invalidate(ctx context.Context, envelope identity.LifecycleEnvelopeV1) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	if !s.valid(ctx, envelope) {
		return zero, identity.InvalidInputError{Field: "session_canonical_family_cache_invalidation"}
	}
	call, stop := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer stop()
	progress, err := s.checkpoint(call, envelope, canonicalCacheBind)
	if err != nil || progress.CheckpointVersion == 1 {
		return progress, err
	}
	if err := s.checkProjection(call); err != nil {
		return zero, err
	}
	event := envelope.Record()
	if err := s.cache.InvalidateFamily(call, event.TenantID, string(event.AggregateID)); err != nil {
		return zero, readError(call, err)
	}
	if err := s.checkProjection(call); err != nil {
		return zero, err
	}
	return s.checkpoint(call, envelope, canonicalCacheConfirm)
}

// Status observes only exact retained history, with no cache effect or new
// projection binding. Missing/unselected native evidence is a conflict, not
// proof of an absent family or current authentication eligibility.
// Confirmation covers only the projection bound when it was confirmed, not
// the caller's current one: a deployment on a different projection, such as a
// rolling deploy with a new epoch or namespace, keeps its pre-revocation cached
// positives until their cache age (at most 20s in Reference) runs out.
func (s *CanonicalFamilyCacheInvalidator) Status(ctx context.Context, envelope identity.LifecycleEnvelopeV1) (CanonicalSessionCacheProgress, error) {
	if !s.valid(ctx, envelope) {
		return CanonicalSessionCacheProgress{}, identity.InvalidInputError{Field: "session_canonical_family_cache_status"}
	}
	call, stop := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer stop()
	return s.checkpoint(call, envelope, canonicalCacheObserve)
}

func (s *CanonicalFamilyCacheInvalidator) valid(ctx context.Context, envelope identity.LifecycleEnvelopeV1) bool {
	return ctx != nil && s != nil && s.repository != nil && s.repository.pool != nil && !nilIssueDependency(s.cache) &&
		s.projection != ([32]byte{}) && envelope.Valid() && envelope.Record().Schema == identity.LifecycleSessionFamilyRevokedV1
}

func (s *CanonicalFamilyCacheInvalidator) checkProjection(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return readError(ctx, err)
	}
	actual, err := s.cache.LifecycleProjectionDigest()
	if err != nil {
		return identity.UnavailableError{}
	}
	if actual != s.projection {
		return identity.ConflictError{}
	}
	return nil
}

func (s *CanonicalFamilyCacheInvalidator) checkpoint(ctx context.Context, envelope identity.LifecycleEnvelopeV1, mode canonicalCacheCheckpointMode) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	if err := ctx.Err(); err != nil {
		return zero, readError(ctx, err)
	}
	tx, err := s.repository.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(ctx, err)
	}
	defer rollbackSessionCacheInvalidation(ctx, tx)
	event := envelope.Record()
	command, _ := base64.RawURLEncoding.DecodeString(string(event.CommandID))
	var stored storedCanonicalFamilyCache
	var confirmedAt *time.Time
	err = tx.QueryRow(ctx, canonicalFamilyCacheReadSQL(s.repository.schema), string(event.TenantID), command).Scan(
		&stored.purpose, &stored.familyID, &stored.before, &stored.after, &stored.eventID, &stored.eventDigest, &stored.projection, &confirmedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil {
		return zero, readError(ctx, err)
	}
	if confirmedAt != nil {
		stored.confirmedAt = *confirmedAt
	}
	progress, err := stored.progress(envelope, s.projection)
	if err != nil {
		return zero, err
	}
	// A confirmed checkpoint is history: it performs no cache effect, so it
	// needs no projection fence and stays readable after a projection change.
	if progress.CheckpointVersion == 1 {
		return progress, nil
	}
	// Pending work must still bind, invalidate and confirm one unchanged
	// projection: refuse it when the live cache projection differs.
	if err := s.checkProjection(ctx); err != nil {
		return zero, err
	}
	if mode == canonicalCacheObserve || mode == canonicalCacheBind && len(stored.projection) == 32 {
		return progress, nil
	}
	query := canonicalFamilyCacheBindSQL(s.repository.schema)
	if mode == canonicalCacheConfirm {
		query = canonicalFamilyCacheConfirmSQL(s.repository.schema)
	}
	changed, err := tx.Exec(ctx, query, string(event.TenantID), command, stored.eventID, stored.eventDigest, s.projection[:])
	if err != nil {
		return zero, readError(ctx, err)
	}
	if changed.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return zero, ErrCanonicalSessionCacheOutcomeUnknown
	}
	if mode == canonicalCacheConfirm {
		progress.CheckpointVersion = 1
	}
	return progress, nil
}

type storedCanonicalFamilyCache struct {
	purpose, familyID, before, after string
	eventID, eventDigest             []byte
	projection                       []byte
	confirmedAt                      time.Time
}

func (s storedCanonicalFamilyCache) progress(envelope identity.LifecycleEnvelopeV1, projection [32]byte) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	event := envelope.Record()
	wire, err := envelope.MarshalBinary()
	if err != nil || event.Schema != identity.LifecycleSessionFamilyRevokedV1 || projection == ([32]byte{}) {
		return zero, identity.InvalidInputError{Field: "session_canonical_family_cache_event"}
	}
	digest := sha256.Sum256(wire)
	id, err := base64.RawURLEncoding.DecodeString(string(event.EventID))
	sameIdentity := err == nil && s.purpose == session.CanonicalRevokeFamilyOperation().OperationID && s.familyID == string(event.AggregateID) &&
		subtle.ConstantTimeCompare(s.eventID, id) == 1 && subtle.ConstantTimeCompare(s.eventDigest, digest[:]) == 1
	sameTransition := s.before == strconv.FormatUint(event.SessionFamilyRevoked.BeforeVersion, 10) && s.after == strconv.FormatUint(event.AggregateVersion, 10)
	sameProjection := len(s.projection) == 0 || subtle.ConstantTimeCompare(s.projection, projection[:]) == 1
	validConfirmation := s.confirmedAt.IsZero() || len(s.projection) == 32
	if !sameIdentity || !sameTransition || !validConfirmation {
		return zero, identity.ConflictError{}
	}
	progress := CanonicalSessionCacheProgress{MutationVersion: event.AggregateVersion}
	if !s.confirmedAt.IsZero() {
		// Confirmed history is independent of the current projection.
		progress.CheckpointVersion = 1
		return progress, nil
	}
	if !sameProjection {
		return zero, identity.ConflictError{}
	}
	return progress, nil
}

func canonicalFamilyCacheReadSQL(schema string) string {
	return `SELECT purpose,family_id,before_version::text,after_version::text,canonical_event_id,canonical_event_digest,cache_projection_digest,cache_confirmed_at
 FROM ` + schema + `.family_revocations WHERE tenant_id=$1 AND command_id=$2 FOR UPDATE`
}
func canonicalFamilyCacheBindSQL(schema string) string {
	return `UPDATE ` + schema + `.family_revocations SET cache_projection_digest=$5
 WHERE tenant_id=$1 AND command_id=$2 AND canonical_event_id=$3 AND canonical_event_digest=$4
 AND (cache_projection_digest IS NULL OR cache_projection_digest=$5) AND cache_confirmed_at IS NULL`
}
func canonicalFamilyCacheConfirmSQL(schema string) string {
	return `UPDATE ` + schema + `.family_revocations SET cache_confirmed_at=clock_timestamp()
 WHERE tenant_id=$1 AND command_id=$2 AND canonical_event_id=$3 AND canonical_event_digest=$4
 AND cache_projection_digest=$5 AND cache_confirmed_at IS NULL`
}

// Format prevents diagnostics from traversing borrowed runtime custody.
func (*CanonicalFamilyCacheInvalidator) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.CanonicalFamilyCacheInvalidator(redacted)"))
}

// MarshalJSON rejects implicit export of runtime dependencies or projection.
func (*CanonicalFamilyCacheInvalidator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit export of runtime dependencies or projection.
func (*CanonicalFamilyCacheInvalidator) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
