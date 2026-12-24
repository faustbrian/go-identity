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
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const sessionAnonymizationConsumerID = "identity/session"

// ErrSessionAnonymizationCompletionOutcomeUnknown means the primary did not
// acknowledge the checkpoint commit. Query Status or retry the exact scope.
var ErrSessionAnonymizationCompletionOutcomeUnknown = errors.New("session/postgres: anonymization completion outcome unknown")

// SessionAnonymizationCompletionState describes this consumer only.
type SessionAnonymizationCompletionState string

const (
	// SessionAnonymizationApplied carries the committed sealed checkpoint.
	SessionAnonymizationApplied SessionAnonymizationCompletionState = "applied"
	// SessionAnonymizationRemaining leaves the admitted generation pending.
	SessionAnonymizationRemaining SessionAnonymizationCompletionState = "remaining"
	// SessionAnonymizationHeld leaves the generation pending and reads no payload.
	SessionAnonymizationHeld SessionAnonymizationCompletionState = "retained-under-hold"
)

// SessionAnonymizationCompletionResult is not authority to terminalize a user.
type SessionAnonymizationCompletionResult struct {
	State           SessionAnonymizationCompletionState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// SessionAnonymizationCompletionConfiguration is trusted composition input.
// RetainedKeys contains only this semantic consumer's independent evidence
// keys. Keep earlier versions while their acknowledgements are readable.
type SessionAnonymizationCompletionConfiguration struct {
	Repository             Config
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// AnonymizedSessionCompletion borrows one configured primary, starts no
// background work, and serializes completion on the original user lock.
type AnonymizedSessionCompletion struct {
	repository        *Repository
	config            Config
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// NewAnonymizedSessionCompletion copies the trusted consumer contract and
// evidence keys. Before use, install the checkpoint migration and all eight
// owned cleanup histories on the selected session schema.
func NewAnonymizedSessionCompletion(pool *database.Pool, config SessionAnonymizationCompletionConfiguration) (*AnonymizedSessionCompletion, error) {
	invalid := identity.InvalidInputError{Field: "session_anonymization_completion"}
	if config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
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
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionCompletion{repository: repository, config: config.Repository, currentKeyVersion: config.CurrentKeyVersion, keys: keys,
		selection: kernel.UserAnonymizeConsumerSelection{ID: sessionAnonymizationConsumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion}}, nil
}

// Complete records the first and only session checkpoint for an exact admitted
// generation after all current session-owned payloads are gone. It never trusts
// a previous worker's drained count. A recorded acknowledgement is returned
// even under a later hold; otherwise a hold or remaining data leaves the scope
// pending. Cache acknowledgement and terminal account state remain separate.
func (s *AnonymizedSessionCompletion) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (SessionAnonymizationCompletionResult, error) {
	var zero SessionAnonymizationCompletionResult
	if s == nil || s.repository == nil || !validSessionCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	tx, err := s.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	// A hold blocks a first erasure but never hides a committed one.
	prior, err := s.read(call, tx, scope)
	if err == nil {
		return SessionAnonymizationCompletionResult{State: SessionAnonymizationApplied, Acknowledgement: prior}, nil
	}
	if !errors.Is(err, ErrRecordAbsent) {
		return zero, err
	}
	if admission.Held {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SessionAnonymizationCompletionResult{State: SessionAnonymizationHeld}, nil
	}
	remaining, err := hasAnonymizedSessionResidue(call, tx, s.config, scope)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if remaining {
		return SessionAnonymizationCompletionResult{State: SessionAnonymizationRemaining}, nil
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readError(call, err)
	}
	ack, err := s.seal(scope, admission, now.UTC())
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, `INSERT INTO `+s.repository.schema+`.user_anonymize_acknowledgements
 (tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || call.Err() != nil {
		return zero, readError(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.UnavailableError{}
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSessionAnonymizationCompletionOutcomeUnknown
	}
	return SessionAnonymizationCompletionResult{State: SessionAnonymizationApplied, Acknowledgement: ack}, nil
}

// Status returns authenticated historical evidence for the original scope;
// ErrRecordAbsent does not imply the consumer is drained. The caller must be
// the trusted consumer/settlement owner authorized to read that exact scope.
// No current lifecycle authority is inferred from this observation.
func (s *AnonymizedSessionCompletion) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.repository == nil || !validSessionCompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "session_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return s.read(call, s.repository.pool.Raw(), scope)
}

func validSessionCompletionScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *AnonymizedSessionCompletion) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: sessionAnonymizationConsumerID,
		ContractVersion: s.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

type storedSessionAnonymizationCheckpoint struct {
	wire, contractFingerprint []byte
	occurred                  time.Time
	event                     string
	eventSchema               int32
	contractVersion           int64
	keyVersion                int64
}

func (s *AnonymizedSessionCompletion) read(ctx context.Context, reader snapshotSweepStorageReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var row storedSessionAnonymizationCheckpoint
	err := reader.QueryRow(ctx, sessionAnonymizationCheckpointSQL(s.repository.schema),
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&row.wire, &row.occurred, &row.keyVersion, &row.event, &row.eventSchema, &row.contractVersion, &row.contractFingerprint)
	if err != nil || ctx.Err() != nil {
		return identity.LifecycleAcknowledgementV1{}, readError(ctx, err)
	}
	return s.verify(scope, row)
}

func sessionAnonymizationCheckpointSQL(quotedSchema string) string {
	return `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM ` + quotedSchema + `.user_anonymize_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/session'`
}

func (s *AnonymizedSessionCompletion) verify(scope kernel.UserAnonymizeCascadeScope, row storedSessionAnonymizationCheckpoint) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if row.keyVersion <= 0 || row.keyVersion > math.MaxUint32 || row.eventSchema != 1 || row.contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(row.contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || row.occurred.IsZero() || row.occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(row.wire, s.keys[uint32(row.keyVersion)])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != sessionAnonymizationConsumerID ||
		r.ContractVersion != uint32(row.contractVersion) || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || // #nosec G115 -- contractVersion equals the selected uint32 contract version, checked above.
		r.EventID != row.event || r.EventSchemaMajor != uint16(row.eventSchema) || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(row.keyVersion) || r.OccurredAtMicroseconds != row.occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
