package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSessionCacheAnonymizationCompletionOutcomeUnknown means the primary did
// not confirm the acknowledgement commit. No applied state or evidence is
// returned. Recover through Status or retry the exact admitted scope.
var ErrSessionCacheAnonymizationCompletionOutcomeUnknown = errors.New("session/postgres: anonymization cache acknowledgement outcome unknown")

// SessionCacheAnonymizationCompletionState describes only the selected native
// identity/session/valkey consumer, never the session owner or account outcome.
type SessionCacheAnonymizationCompletionState string

const (
	// SessionCacheAnonymizationApplied carries the original durable evidence.
	SessionCacheAnonymizationApplied SessionCacheAnonymizationCompletionState = "applied"
	// SessionCacheAnonymizationRemaining means no exhausted progress was proved.
	SessionCacheAnonymizationRemaining SessionCacheAnonymizationCompletionState = "remaining"
)

// SessionCacheAnonymizationCompletionResult contains evidence only for an
// applied cache consumer. Remaining has no acknowledgement or closure authority.
type SessionCacheAnonymizationCompletionResult struct {
	State           SessionCacheAnonymizationCompletionState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// SessionCacheAnonymizationCompletionConfiguration is trusted composition input.
// Keys belong independently to identity/session/valkey. Keep earlier versions
// for as long as their original acknowledgements can be read; they are never
// re-signed on retry. The constructor copies the caller's map.
type SessionCacheAnonymizationCompletionConfiguration struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// AnonymizedSessionCacheCompletion borrows a constructed invalidator's primary,
// exact admitted consumer and selected projection. It performs no cache I/O,
// starts no background work and is safe for concurrent calls. Native owner
// locks serialize its immutable acknowledgement with progress and admission.
type AnonymizedSessionCacheCompletion struct {
	invalidator       *AnonymizedSessionCacheInvalidator
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// NewAnonymizedSessionCacheCompletion binds the already selected trusted
// invalidator without introducing another consumer, projection or cursor.
// Install UserAnonymizeCacheAcknowledgementMigrationSource after the native
// progress history, before enabling this completion worker. Construction does
// no database or cache I/O, including no invalidation or target enumeration.
func NewAnonymizedSessionCacheCompletion(invalidator *AnonymizedSessionCacheInvalidator, config SessionCacheAnonymizationCompletionConfiguration) (*AnonymizedSessionCacheCompletion, error) {
	invalid := identity.InvalidInputError{Field: "session_anonymization_cache_completion"}
	if !constructedSessionCacheInvalidator(invalidator) || config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return &AnonymizedSessionCacheCompletion{invalidator: invalidator, currentKeyVersion: config.CurrentKeyVersion, keys: keys}, nil
}

func constructedSessionCacheInvalidator(s *AnonymizedSessionCacheInvalidator) bool {
	if s == nil || s.targets == nil || s.targets.repository == nil || s.targets.repository.pool == nil ||
		s.targets.repository.pool.Raw() == nil || nilIssueDependency(s.cache) || s.projection == ([32]byte{}) {
		return false
	}
	selection := s.targets.selection
	return selection.ID == "identity/session/valkey" && selection.Contract.Version != 0 && selection.Contract.Fingerprint != ([32]byte{}) &&
		selection.RetentionPolicyVersion != 0 && validSchema(s.targets.schema) && s.targets.repository.maximumDuration > 0 && s.targets.repository.maximumDuration <= time.Minute
}

// Complete acknowledges only already-durable exhausted progress, including a
// proved empty generation. It rechecks exact pending admission, original event,
// contract, projection and progress under the same native transaction locks.
// Absence or a pending prefix returns Remaining, never newly signed evidence.
// A legal hold permits this authority-invalidation acknowledgement, not erasure.
//
// Scope comes from trusted worker dispatch, not a public request. Exact retries
// authenticate and return the original retained evidence, including its earlier
// key version and timestamp. Drift, corruption, failure or unknown commit returns
// no applied outcome. No cache invalidation, other consumer mutation, waiver or
// account terminalization is performed.
func (s *AnonymizedSessionCacheCompletion) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (SessionCacheAnonymizationCompletionResult, error) {
	var zero SessionCacheAnonymizationCompletionResult
	if s == nil || !constructedSessionCacheInvalidator(s.invalidator) || !validSessionCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.invalidator.targets.repository.maximumDuration)
	defer cancel()
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	tx, err := s.invalidator.targets.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer rollbackSessionCacheInvalidation(call, tx)
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.invalidator.targets.selection)
	if err != nil {
		return zero, err
	}
	prior, err := s.read(call, tx, scope)
	if err == nil {
		if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
			return zero, err
		}
		return SessionCacheAnonymizationCompletionResult{State: SessionCacheAnonymizationApplied, Acknowledgement: prior}, nil
	}
	if !errors.Is(err, ErrRecordAbsent) {
		return zero, err
	}
	progress, err := readSessionCacheInvalidationProgress(call, tx, s.invalidator.targets.schema, scope, s.invalidator.projection)
	if err != nil {
		return zero, err
	}
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	if progress.Revision == 0 || !progress.Exhausted {
		return SessionCacheAnonymizationCompletionResult{State: SessionCacheAnonymizationRemaining}, nil
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readError(call, err)
	}
	ack, err := s.seal(scope, admission, progress, now.UTC())
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	tag, err := tx.Exec(call, insertSessionCacheAcknowledgementSQL(s.invalidator.targets.schema),
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), s.invalidator.projection[:],
		int64(progress.Revision), now.UTC(), int64(s.currentKeyVersion), wire) // #nosec G115 -- the stored revision comes from a positive bigint and is at most MaxInt64.
	if err != nil || call.Err() != nil {
		return zero, readError(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSessionCacheAnonymizationCompletionOutcomeUnknown
	}
	return SessionCacheAnonymizationCompletionResult{State: SessionCacheAnonymizationApplied, Acknowledgement: ack}, nil
}

// Status authenticates historical evidence for the original scope and bound
// projection, even after owner closure. It performs only a local projection
// digest check and a primary read; it neither renews admission nor reads the
// cache. ErrRecordAbsent means no acknowledgement, not exhausted progress or
// consumer completion. The caller must be authorized for that exact scope.
func (s *AnonymizedSessionCacheCompletion) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if s == nil || !constructedSessionCacheInvalidator(s.invalidator) || !validSessionCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.invalidator.targets.repository.maximumDuration)
	defer cancel()
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	ack, err := s.read(call, s.invalidator.targets.repository.pool.Raw(), scope)
	if err != nil {
		return zero, err
	}
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	return ack, nil
}

func validSessionCacheAcknowledgedProgress(progress sessionCacheInvalidationCheckpoint, projection [32]byte) bool {
	if !progress.Exhausted || progress.Revision == 0 || progress.Revision > math.MaxInt64 || progress.Confirmed > math.MaxInt64 || projection == ([32]byte{}) {
		return false
	}
	stored := storedSessionCacheInvalidationProgress{projection: projection[:], after: progress.after,
		revision: int64(progress.Revision), count: int64(progress.Confirmed), exhausted: true}
	_, err := stored.checkpoint(projection)
	return err == nil
}

func (s *AnonymizedSessionCacheCompletion) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress sessionCacheInvalidationCheckpoint, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if !validSessionCacheAcknowledgedProgress(progress, s.invalidator.projection) || admission.EventSchemaVersion != 1 || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	// LIFECYCLE_CASCADES binds checkpoint and authoritative mutation to the
	// actual completed consumer work. This consumer's mutation is its durable
	// confirmed-prefix revision, not a newly invented acknowledgement counter.
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: s.invalidator.targets.selection.ID,
		ContractVersion: s.invalidator.targets.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: progress.Revision, MutationVersion: progress.Revision,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

type storedSessionCacheAcknowledgement struct {
	wire, contractFingerprint, projection []byte
	occurred                              time.Time
	event                                 string
	eventSchema                           int32
	contractVersion, keyVersion, revision int64
	progress                              sessionCacheInvalidationCheckpoint
}

func (s *AnonymizedSessionCacheCompletion) read(ctx context.Context, reader snapshotSweepStorageReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var row storedSessionCacheAcknowledgement
	var progress storedSessionCacheInvalidationProgress
	err := reader.QueryRow(ctx, sessionCacheAcknowledgementSQL(s.invalidator.targets.schema),
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID),
		strconv.FormatUint(s.invalidator.targets.selection.RetentionPolicyVersion, 10)).Scan(
		&row.wire, &row.occurred, &row.keyVersion, &row.projection, &row.revision,
		&row.event, &row.eventSchema, &row.contractVersion, &row.contractFingerprint,
		&progress.projection, &progress.revision, &progress.after, &progress.count, &progress.exhausted)
	if err != nil || ctx.Err() != nil {
		return identity.LifecycleAcknowledgementV1{}, readError(ctx, err)
	}
	row.progress, err = progress.checkpoint(s.invalidator.projection)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	return s.verify(scope, row)
}

func (s *AnonymizedSessionCacheCompletion) verify(scope kernel.UserAnonymizeCascadeScope, row storedSessionCacheAcknowledgement) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	selection := s.invalidator.targets.selection
	if row.keyVersion <= 0 || row.keyVersion > math.MaxUint32 || row.eventSchema != 1 || row.contractVersion != int64(selection.Contract.Version) ||
		subtle.ConstantTimeCompare(row.contractFingerprint, selection.Contract.Fingerprint[:]) != 1 ||
		subtle.ConstantTimeCompare(row.projection, s.invalidator.projection[:]) != 1 ||
		!validSessionCacheAcknowledgedProgress(row.progress, s.invalidator.projection) || row.revision <= 0 || uint64(row.revision) != row.progress.Revision ||
		row.occurred.IsZero() || row.occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(row.wire, s.keys[uint32(row.keyVersion)])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != selection.ID ||
		r.ContractVersion != uint32(row.contractVersion) || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || // #nosec G115 -- contractVersion equals the selected uint32 contract version, checked above.
		r.EventID != row.event || r.EventSchemaMajor != uint16(row.eventSchema) || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != row.progress.Revision || r.MutationVersion != row.progress.Revision ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(row.keyVersion) || r.OccurredAtMicroseconds != row.occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func sessionCacheAcknowledgementSQL(schema string) string {
	return `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.projection_digest,a.progress_revision,
 c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint,
 p.projection_digest,p.revision,p.after_session_id,p.confirmed_count,p.exhausted
 FROM ` + pgx.Identifier{schema, "user_anonymize_cache_acknowledgements"}.Sanitize() + ` a
 JOIN ` + pgx.Identifier{schema, "user_anonymize_cache_progress"}.Sanitize() + ` p USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/session/valkey'`
}

func insertSessionCacheAcknowledgementSQL(schema string) string {
	return `INSERT INTO ` + pgx.Identifier{schema, "user_anonymize_cache_acknowledgements"}.Sanitize() + `
 (tenant_id,cascade_id,generation,projection_digest,progress_revision,occurred_at,key_version,acknowledgement)
 SELECT tenant_id,cascade_id,generation,projection_digest,revision,$6,$7,$8
 FROM ` + pgx.Identifier{schema, "user_anonymize_cache_progress"}.Sanitize() + `
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/session/valkey'
 AND projection_digest=$4 AND revision=$5 AND exhausted`
}
