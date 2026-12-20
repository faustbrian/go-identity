package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrPreferenceDeletionCheckpointAbsent means no completed checkpoint is
// retained for this exact scope; it proves neither absence nor drained data.
var ErrPreferenceDeletionCheckpointAbsent = errors.New("i18n/postgres: preference deletion checkpoint absent")

// ErrPreferenceDeletionOutcomeUnknown requires Status or an exact retry
// before treating the attempted batch as committed or rolled back.
var ErrPreferenceDeletionOutcomeUnknown = errors.New("i18n/postgres: preference deletion outcome unknown")

// PreferenceDeletionState is this consumer's result, not account closure.
type PreferenceDeletionState string

const (
	// PreferenceDeletionApplied carries the original durable checkpoint.
	PreferenceDeletionApplied PreferenceDeletionState = "applied"
	// PreferenceDeletionNotApplicable proves exact admitted absence.
	PreferenceDeletionNotApplicable PreferenceDeletionState = "not-applicable"
	// PreferenceDeletionPending retains a hold or unfinished payload batch.
	PreferenceDeletionPending PreferenceDeletionState = "pending"
	// PreferenceDeletionOutcomeUnknown never carries an acknowledgement.
	PreferenceDeletionOutcomeUnknown PreferenceDeletionState = "outcome-unknown"
)

// PreferenceDeletionResult exposes evidence only after a known commit.
// Held is meaningful only for pending results. No result grants authority over
// cookies, caches, exports, another consumer or the account's terminal state.
type PreferenceDeletionResult struct {
	State           PreferenceDeletionState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func (PreferenceDeletionResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PreferenceDeletionResult(redacted)"))
}

// DeletionPreferenceConfig is trusted composition input, never event
// payload. The frozen manifest must select this exact contract and retention
// revision. Keep original evidence keys while their checkpoints remain readable.
// MaximumDuration is 1ms..5s; the earlier caller deadline always wins.
type DeletionPreferenceConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (DeletionPreferenceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionPreferenceConfig(redacted)"))
}

// DeletionPreferenceContributor borrows the same primary used by the
// preference store. It owns no background work or resources and is safe for
// overlapping calls: the native identity admission lock serializes each subject.
type DeletionPreferenceContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.DeletionConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// NewDeletionPreferenceContributor copies immutable contract/key selection
// without I/O. Install the existing UserAnonymizePreferenceMigrationSource erasure storage
// expansion and DeletionPreferenceMigrationSource after the native M37 deletion
// schema before enabling it. This selects no anonymization worker.
func NewDeletionPreferenceContributor(pool *database.Pool, config DeletionPreferenceConfig) (*DeletionPreferenceContributor, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample verifies that the map key is the key's actual
		// version without exposing key material or inventing a version accessor.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: preferenceExportOwner, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return &DeletionPreferenceContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.DeletionConsumerSelection{ID: preferenceExportOwner, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys}, nil
}

// Contribute closes the admitted target's current preference and erases at most
// limit retained locale payloads (1..1024). Every call locks the actual pending
// native admission and current lawful hold. Partial work commits only progress;
// the final payload mutation and sole identity/i18n acknowledgement commit in
// the same transaction. Exact retries return original authenticated evidence.
// Unknown commit results disclose no acknowledgement and require reconciliation.
func (s *DeletionPreferenceContributor) Contribute(ctx context.Context, scope kernel.DeletionCascadeScope, limit int) (PreferenceDeletionResult, error) {
	return s.contributeLifecycle(ctx, scope, limit, nil)
}

func (s *DeletionPreferenceContributor) contributeLifecycle(ctx context.Context, scope kernel.DeletionCascadeScope, limit int, binding *i18n.PreferenceLifecycleCommand) (PreferenceDeletionResult, error) {
	var zero PreferenceDeletionResult
	if s == nil || s.pool == nil || !validPreferenceDeletionScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, i18n.PreferenceInputError{}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, preferenceDeletionFailure(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stageLifecycle(call, tx, scope, limit, binding)
	if err != nil {
		return zero, err
	}
	if result.Held {
		return result, nil
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return PreferenceDeletionResult{State: PreferenceDeletionOutcomeUnknown}, ErrPreferenceDeletionOutcomeUnknown
	}
	return result, nil
}

func validPreferenceDeletionScope(ctx context.Context, scope kernel.DeletionCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation == 1 && err == nil && user.Validate(scope.TenantID) == nil
}

// stage is deliberately private: its acknowledgement is provisional and must
// never escape an uncommitted caller transaction as completed evidence.
func (s *DeletionPreferenceContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope, limit int) (PreferenceDeletionResult, error) {
	return s.stageLifecycle(ctx, tx, scope, limit, nil)
}

func (s *DeletionPreferenceContributor) stageLifecycle(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope, limit int, binding *i18n.PreferenceLifecycleCommand) (PreferenceDeletionResult, error) {
	var zero PreferenceDeletionResult
	admission, err := kernel.LockDeletionConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if err := validatePreferenceLifecycleAdmission(binding, admission.CommandID, "identity-lifecycle-consumers-v1", admission.PrivacyEpoch); err != nil {
		return zero, err
	}
	if admission.Held {
		return PreferenceDeletionResult{State: PreferenceDeletionPending, Held: true}, nil
	}
	prior, err := s.readLifecycle(ctx, tx, scope, binding)
	if err == nil {
		return preferenceDeletionCompletedResult(prior), nil
	}
	if !errors.Is(err, ErrPreferenceDeletionCheckpointAbsent) {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, err
	}
	if err := validatePreferenceLifecycleCut(binding, progress.priorVersion); err != nil {
		return zero, err
	}
	progress, err = s.eraseBatch(ctx, tx, scope, progress, limit)
	if err != nil {
		return zero, err
	}
	var remaining bool
	if err := tx.QueryRow(ctx, deletionPreferenceRemainingSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.erasedThrough, 10)).Scan(&remaining); err != nil {
		return zero, preferenceDeletionFailure(ctx, err)
	}
	if remaining {
		return PreferenceDeletionResult{State: PreferenceDeletionPending}, nil
	}
	// An empty seek result does not prove that the original upper cut was
	// actually erased. Missing retained tail data must not fabricate progress.
	if progress.erasedThrough != progress.priorCheckpoint {
		return zero, i18n.PreferenceUnavailableError{}
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

type preferenceDeletionProgress struct {
	priorVersion, priorCheckpoint, checkpoint uint64
	erasedThrough                             uint64
	present                                   bool
}

func (s *DeletionPreferenceContributor) eraseBatch(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope, progress preferenceDeletionProgress, limit int) (preferenceDeletionProgress, error) {
	var maximum string
	var changed int64
	err := tx.QueryRow(ctx, eraseDeletionPreferenceBatchSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.erasedThrough, 10), limit).Scan(&maximum, &changed)
	if err != nil {
		return preferenceDeletionProgress{}, preferenceDeletionFailure(ctx, err)
	}
	next, err := strconv.ParseUint(maximum, 10, 64)
	if err != nil || changed < 0 || changed > int64(limit) || next < progress.erasedThrough || next > progress.priorCheckpoint ||
		(changed == 0 && next != progress.erasedThrough) || (changed != 0 && next == progress.erasedThrough) {
		return preferenceDeletionProgress{}, i18n.PreferenceUnavailableError{}
	}
	if changed == 0 {
		return progress, nil
	}
	tag, err := tx.Exec(ctx, advanceDeletionPreferenceCursorSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		strconv.FormatUint(progress.erasedThrough, 10), maximum)
	if err != nil || tag.RowsAffected() != 1 {
		return preferenceDeletionProgress{}, preferenceDeletionFailure(ctx, err)
	}
	progress.erasedThrough = next
	return progress, nil
}

func (s *DeletionPreferenceContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope, admission kernel.DeletionConsumerAdmission) (preferenceDeletionProgress, error) {
	var progress preferenceDeletionProgress
	var prior, checkpoint, next, erased string
	err := tx.QueryRow(ctx, lockDeletionPreferenceProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), identity.DeletionManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&prior, &checkpoint, &next, &progress.present, &erased)
	if err == nil {
		progress.priorVersion, err = strconv.ParseUint(prior, 10, 64)
		if err == nil {
			progress.priorCheckpoint, err = strconv.ParseUint(checkpoint, 10, 64)
		}
		if err == nil {
			progress.checkpoint, err = strconv.ParseUint(next, 10, 64)
		}
		if err == nil {
			progress.erasedThrough, err = strconv.ParseUint(erased, 10, 64)
		}
		if err != nil || progress.priorCheckpoint == math.MaxUint64 || progress.checkpoint != progress.priorCheckpoint+1 || progress.priorVersion > progress.priorCheckpoint || progress.erasedThrough > progress.priorCheckpoint {
			return preferenceDeletionProgress{}, i18n.PreferenceUnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, preferenceDeletionFailure(ctx, err)
	}
	key := i18n.PreferenceKey{TenantID: scope.TenantID, SubjectID: scope.UserID}
	current, err := scanPreference(tx.QueryRow(ctx, preferenceLockSQL, string(scope.TenantID), string(scope.UserID)), key)
	if err == nil {
		if current.closed || current.checkpoint == math.MaxUint64 {
			return progress, i18n.PreferenceUnavailableError{}
		}
		progress = preferenceDeletionProgress{priorVersion: current.value.Version, priorCheckpoint: current.checkpoint, checkpoint: current.checkpoint + 1, present: true}
		tag, err := tx.Exec(ctx, closeDeletionPreferenceSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.checkpoint, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return preferenceDeletionProgress{}, preferenceDeletionFailure(ctx, err)
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		var remaining bool
		if err := tx.QueryRow(ctx, deletionPreferenceAnyHistorySQL, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil || remaining {
			return progress, preferenceDeletionFailure(ctx, err)
		}
		progress.checkpoint = 1
	} else {
		return progress, preferenceDeletionFailure(ctx, err)
	}
	_, err = tx.Exec(ctx, insertDeletionPreferenceProgressSQL,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		identity.DeletionManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10),
		strconv.FormatUint(progress.priorVersion, 10), strconv.FormatUint(progress.priorCheckpoint, 10), strconv.FormatUint(progress.checkpoint, 10), progress.present)
	if err != nil {
		return preferenceDeletionProgress{}, preferenceDeletionFailure(ctx, err)
	}
	return progress, nil
}

func preferenceDeletionFailure(ctx context.Context, _ error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return i18n.PreferenceUnavailableError{}
}

const lockDeletionPreferenceProgressSQL = `SELECT prior_preference_version::text,prior_checkpoint::text,checkpoint::text,preference_present,erased_through_checkpoint::text
 FROM identity_i18n.deletion_preferences WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric
 AND subject_id=$4 AND command_id=$5 AND manifest_version=$6 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertDeletionPreferenceProgressSQL = `INSERT INTO identity_i18n.deletion_preferences
 (tenant_id,subject_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,prior_preference_version,prior_checkpoint,checkpoint,preference_present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,$8::text::numeric,$9::text::numeric,$10::text::numeric,$11,'pending')`

// Reuse the existing preference payload erasure primitives, not anonymization
// admission or checkpoints. M37 remains this consumer's sole lifecycle owner.
const closeDeletionPreferenceSQL = closeUserAnonymizePreferenceSQL
const eraseDeletionPreferenceBatchSQL = eraseUserAnonymizePreferenceBatchSQL

const advanceDeletionPreferenceCursorSQL = `UPDATE identity_i18n.deletion_preferences SET erased_through_checkpoint=$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL
 AND erased_through_checkpoint=$4::text::numeric AND $5::text::numeric>erased_through_checkpoint AND $5::text::numeric<=prior_checkpoint`

const deletionPreferenceRemainingSQL = userAnonymizePreferenceRemainingSQL
const deletionPreferenceAnyHistorySQL = userAnonymizePreferenceAnyHistorySQL
