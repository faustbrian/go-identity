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

// ErrCanonicalSessionCacheOutcomeUnknown means a primary checkpoint transaction
// was not confirmed. Retry or Status must use the exact original event and cache
// projection; no tentative progress accompanies this error.
var ErrCanonicalSessionCacheOutcomeUnknown = errors.New("session/postgres: canonical cache checkpoint outcome unknown")

// CanonicalSessionCacheProgress describes one retained terminal native session
// or family transition. MutationVersion is its authoritative successor, never a cache
// lease. CheckpointVersion is zero while invalidation is pending and one after
// confirmation; it never advances the session or acknowledges a cascade.
type CanonicalSessionCacheProgress struct {
	CheckpointVersion uint64
	MutationVersion   uint64
}

// CanonicalSessionCacheInvalidator borrows the primary pool and configured
// positive cache. It owns no worker, transport inbox, session or validity state.
// Concurrent exact deliveries may repeat invalidation but cannot confirm an
// unknown result or replace the selected projection. Close dependencies after
// calls finish. The zero value is invalid.
type CanonicalSessionCacheInvalidator struct {
	repository *Repository
	cache      SessionCacheInvalidator
	projection [32]byte
}

// NewCanonicalSessionCacheInvalidator selects only session.revoked.v1 whose
// actual canonical bytes were captured by CanonicalCacheCheckpoint in the
// original revocation transaction. Install CanonicalSessionCacheMigrationSource
// first. Config.MaximumDuration must be between 1 ms and 5 seconds. Construction
// performs no I/O beyond the cache's local immutable projection digest.
func NewCanonicalSessionCacheInvalidator(pool *database.Pool, config Config, cache SessionCacheInvalidator) (*CanonicalSessionCacheInvalidator, error) {
	if nilIssueDependency(cache) || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second {
		return nil, identity.InvalidInputError{Field: "session_canonical_cache_configuration"}
	}
	repository, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	projection, err := cache.LifecycleProjectionDigest()
	if err != nil || projection == ([32]byte{}) {
		return nil, identity.UnavailableError{}
	}
	return &CanonicalSessionCacheInvalidator{repository: repository, cache: cache, projection: projection}, nil
}

// Invalidate authenticates exact original event bytes, tenant, command, session
// and terminal successor against the native row before any cache effect. It
// durably binds the projection, releases SQL before cache I/O, then confirms only
// a known successful invalidation under that unchanged binding. An unknown cache
// reply leaves pending and repeats safely. Confirmed retries return the retained
// checkpoint even after cache loss: loss cannot reconstruct positive evidence.
// This never mutates session state, extends freshness or grants authentication.
func (s *CanonicalSessionCacheInvalidator) Invalidate(ctx context.Context, envelope identity.LifecycleEnvelopeV1) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	if !s.valid(ctx, envelope) {
		return zero, identity.InvalidInputError{Field: "session_canonical_cache_invalidation"}
	}
	call, stop := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer stop()
	progress, err := s.checkpoint(call, envelope, canonicalCacheBind)
	if err != nil || progress.CheckpointVersion == 1 {
		return progress, err
	}
	if err := checkSessionCacheProjection(call, s.cache, s.projection); err != nil {
		return zero, err
	}
	event := envelope.Record()
	if err := s.cache.Invalidate(call, event.TenantID, string(event.AggregateID)); err != nil {
		return zero, readError(call, err)
	}
	if err := checkSessionCacheProjection(call, s.cache, s.projection); err != nil {
		return zero, err
	}
	return s.checkpoint(call, envelope, canonicalCacheConfirm)
}

// Status reads the exact durable checkpoint without cache invalidation or new
// projection binding. Missing/unselected native evidence is a conflict, not a
// proved absent session. Changed event bytes/projection return zero progress.
func (s *CanonicalSessionCacheInvalidator) Status(ctx context.Context, envelope identity.LifecycleEnvelopeV1) (CanonicalSessionCacheProgress, error) {
	if !s.valid(ctx, envelope) {
		return CanonicalSessionCacheProgress{}, identity.InvalidInputError{Field: "session_canonical_cache_status"}
	}
	call, stop := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer stop()
	return s.checkpoint(call, envelope, canonicalCacheObserve)
}

func (s *CanonicalSessionCacheInvalidator) valid(ctx context.Context, envelope identity.LifecycleEnvelopeV1) bool {
	return ctx != nil && s != nil && s.repository != nil && s.repository.pool != nil &&
		!nilIssueDependency(s.cache) && s.projection != ([32]byte{}) && envelope.Valid() &&
		envelope.Record().Schema == identity.LifecycleSessionRevokedV1
}

type canonicalCacheCheckpointMode uint8

const (
	canonicalCacheObserve canonicalCacheCheckpointMode = iota
	canonicalCacheBind
	canonicalCacheConfirm
)

func (s *CanonicalSessionCacheInvalidator) checkpoint(ctx context.Context, envelope identity.LifecycleEnvelopeV1, mode canonicalCacheCheckpointMode) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	if err := checkSessionCacheProjection(ctx, s.cache, s.projection); err != nil {
		return zero, err
	}
	tx, err := s.repository.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(ctx, err)
	}
	defer rollbackSessionCacheInvalidation(ctx, tx)
	event := envelope.Record()
	command, _ := base64.RawURLEncoding.DecodeString(string(event.CommandID))
	var stored storedCanonicalSessionCache
	var confirmedAt *time.Time
	err = tx.QueryRow(ctx, canonicalSessionCacheReadSQL(s.repository.schema), string(event.TenantID), command).Scan(
		&stored.purpose, &stored.sessionID, &stored.before, &stored.after, &stored.eventID, &stored.eventDigest, &stored.projection, &confirmedAt)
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
	if progress.CheckpointVersion == 1 || mode == canonicalCacheObserve || mode == canonicalCacheBind && len(stored.projection) == 32 {
		return progress, nil
	}
	query := canonicalSessionCacheBindSQL(s.repository.schema)
	if mode == canonicalCacheConfirm {
		query = canonicalSessionCacheConfirmSQL(s.repository.schema)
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

type storedCanonicalSessionCache struct {
	purpose, sessionID, before, after string
	eventID, eventDigest              []byte
	projection                        []byte
	confirmedAt                       time.Time
}

func (s storedCanonicalSessionCache) progress(envelope identity.LifecycleEnvelopeV1, projection [32]byte) (CanonicalSessionCacheProgress, error) {
	var zero CanonicalSessionCacheProgress
	event := envelope.Record()
	wire, err := envelope.MarshalBinary()
	if err != nil || event.Schema != identity.LifecycleSessionRevokedV1 || projection == ([32]byte{}) {
		return zero, identity.InvalidInputError{Field: "session_canonical_cache_event"}
	}
	digest := sha256.Sum256(wire)
	id, err := base64.RawURLEncoding.DecodeString(string(event.EventID))
	sameIdentity := err == nil && s.purpose == session.CanonicalRevokeOneOperation().OperationID && s.sessionID == string(event.AggregateID) &&
		subtle.ConstantTimeCompare(s.eventID, id) == 1 && subtle.ConstantTimeCompare(s.eventDigest, digest[:]) == 1
	sameTransition := s.before == strconv.FormatUint(event.SessionRevoked.BeforeVersion, 10) && s.after == strconv.FormatUint(event.AggregateVersion, 10)
	sameProjection := len(s.projection) == 0 || subtle.ConstantTimeCompare(s.projection, projection[:]) == 1
	validConfirmation := s.confirmedAt.IsZero() || len(s.projection) == 32
	if !sameIdentity || !sameTransition || !sameProjection || !validConfirmation {
		return zero, identity.ConflictError{}
	}
	progress := CanonicalSessionCacheProgress{MutationVersion: event.AggregateVersion}
	if !s.confirmedAt.IsZero() {
		progress.CheckpointVersion = 1
	}
	return progress, nil
}

func canonicalSessionCacheReadSQL(schema string) string {
	return `SELECT purpose,session_id,before_version::text,after_version::text,canonical_event_id,canonical_event_digest,cache_projection_digest,cache_confirmed_at
 FROM ` + schema + `.session_revocations WHERE tenant_id=$1 AND command_id=$2 FOR UPDATE`
}

func canonicalSessionCacheBindSQL(schema string) string {
	return `UPDATE ` + schema + `.session_revocations SET cache_projection_digest=$5
 WHERE tenant_id=$1 AND command_id=$2 AND canonical_event_id=$3 AND canonical_event_digest=$4
 AND (cache_projection_digest IS NULL OR cache_projection_digest=$5) AND cache_confirmed_at IS NULL`
}

func canonicalSessionCacheConfirmSQL(schema string) string {
	return `UPDATE ` + schema + `.session_revocations SET cache_confirmed_at=clock_timestamp()
 WHERE tenant_id=$1 AND command_id=$2 AND canonical_event_id=$3 AND canonical_event_digest=$4
 AND cache_projection_digest=$5 AND cache_confirmed_at IS NULL`
}

// Format prevents diagnostics from traversing projection and runtime custody.
func (*CanonicalSessionCacheInvalidator) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.CanonicalSessionCacheInvalidator(redacted)"))
}

// MarshalJSON rejects implicit export of runtime dependencies and projection custody.
func (*CanonicalSessionCacheInvalidator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit export of runtime dependencies and projection custody.
func (*CanonicalSessionCacheInvalidator) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
