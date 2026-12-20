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

// ErrPreferenceAnonymizationCheckpointAbsent means no completed checkpoint is
// retained for this exact scope; it proves neither absence nor drained data.
var ErrPreferenceAnonymizationCheckpointAbsent = errors.New("i18n/postgres: preference anonymization checkpoint absent")

// ErrPreferenceAnonymizationOutcomeUnknown requires Status or an exact retry
// before treating the attempted batch as committed or rolled back.
var ErrPreferenceAnonymizationOutcomeUnknown = errors.New("i18n/postgres: preference anonymization outcome unknown")

// PreferenceAnonymizationState is this consumer's result, not account closure.
type PreferenceAnonymizationState string

const (
	// PreferenceAnonymizationApplied carries the original durable checkpoint.
	PreferenceAnonymizationApplied PreferenceAnonymizationState = "applied"
	// PreferenceAnonymizationNotApplicable proves exact admitted absence.
	PreferenceAnonymizationNotApplicable PreferenceAnonymizationState = "not-applicable"
	// PreferenceAnonymizationPending retains a hold or unfinished payload batch.
	PreferenceAnonymizationPending PreferenceAnonymizationState = "pending"
	// PreferenceAnonymizationOutcomeUnknown never carries an acknowledgement.
	PreferenceAnonymizationOutcomeUnknown PreferenceAnonymizationState = "outcome-unknown"
)

// PreferenceAnonymizationResult exposes evidence only after a known commit.
// Held is meaningful only for pending results. No result grants authority over
// cookies, caches, exports, another consumer or the account's terminal state.
type PreferenceAnonymizationResult struct {
	State           PreferenceAnonymizationState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func (PreferenceAnonymizationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PreferenceAnonymizationResult(redacted)"))
}

// UserAnonymizePreferenceConfig is trusted composition input, never event
// payload. The frozen manifest must select this exact contract and retention
// revision. Keep original evidence keys while their checkpoints remain readable.
// MaximumDuration is 1ms..5s; the earlier caller deadline always wins.
type UserAnonymizePreferenceConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (UserAnonymizePreferenceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePreferenceConfig(redacted)"))
}

// UserAnonymizePreferenceContributor borrows the same primary used by the
// preference store. It owns no background work or resources and is safe for
// overlapping calls: the native identity admission lock serializes each subject.
type UserAnonymizePreferenceContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizePreferenceContributor copies immutable contract/key selection
// without I/O. Install all UserAnonymizePreferenceMigrationSource phases after
// the native preference and anonymization-cascade schemas before enabling it.
func NewUserAnonymizePreferenceContributor(pool *database.Pool, config UserAnonymizePreferenceConfig) (*UserAnonymizePreferenceContributor, error) {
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
	return &UserAnonymizePreferenceContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: preferenceExportOwner, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute closes the admitted target's current preference and erases at most
// limit retained locale payloads (1..1024). Every call locks the actual pending
// native admission and current lawful hold. Partial work commits only progress;
// the final payload mutation and sole identity/i18n acknowledgement commit in
// the same transaction. Exact retries return original authenticated evidence.
// Unknown commit results disclose no acknowledgement and require reconciliation.
func (s *UserAnonymizePreferenceContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (PreferenceAnonymizationResult, error) {
	return s.contributeLifecycle(ctx, scope, limit, nil)
}

func (s *UserAnonymizePreferenceContributor) contributeLifecycle(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int, binding *i18n.PreferenceLifecycleCommand) (PreferenceAnonymizationResult, error) {
	var zero PreferenceAnonymizationResult
	if s == nil || s.pool == nil || !validPreferenceAnonymizationScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, i18n.PreferenceInputError{}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, preferenceAnonymizationFailure(call, err)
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
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return PreferenceAnonymizationResult{State: PreferenceAnonymizationOutcomeUnknown}, ErrPreferenceAnonymizationOutcomeUnknown
	}
	return result, nil
}

func validPreferenceAnonymizationScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

// stage is deliberately private: its acknowledgement is provisional and must
// never escape an uncommitted caller transaction as completed evidence.
func (s *UserAnonymizePreferenceContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (PreferenceAnonymizationResult, error) {
	return s.stageLifecycle(ctx, tx, scope, limit, nil)
}

func (s *UserAnonymizePreferenceContributor) stageLifecycle(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int, binding *i18n.PreferenceLifecycleCommand) (PreferenceAnonymizationResult, error) {
	var zero PreferenceAnonymizationResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if err := validatePreferenceLifecycleAdmission(binding, admission.CommandID, "identity-lifecycle-consumers-v1", admission.PrivacyEpoch); err != nil {
		return zero, err
	}
	if admission.Held {
		return PreferenceAnonymizationResult{State: PreferenceAnonymizationPending, Held: true}, nil
	}
	prior, err := s.readLifecycle(ctx, tx, scope, binding)
	if err == nil {
		return preferenceAnonymizationCompletedResult(prior), nil
	}
	if !errors.Is(err, ErrPreferenceAnonymizationCheckpointAbsent) {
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
	if err := tx.QueryRow(ctx, userAnonymizePreferenceRemainingSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.erasedThrough, 10)).Scan(&remaining); err != nil {
		return zero, preferenceAnonymizationFailure(ctx, err)
	}
	if remaining {
		return PreferenceAnonymizationResult{State: PreferenceAnonymizationPending}, nil
	}
	// An empty seek result does not prove that the original upper cut was
	// actually erased. Missing retained tail data must not fabricate progress.
	if progress.erasedThrough != progress.priorCheckpoint {
		return zero, i18n.PreferenceUnavailableError{}
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

type preferenceAnonymizationProgress struct {
	priorVersion, priorCheckpoint, checkpoint uint64
	erasedThrough                             uint64
	present                                   bool
}

func (s *UserAnonymizePreferenceContributor) eraseBatch(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, progress preferenceAnonymizationProgress, limit int) (preferenceAnonymizationProgress, error) {
	var maximum string
	var changed int64
	err := tx.QueryRow(ctx, eraseUserAnonymizePreferenceBatchSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.erasedThrough, 10), limit).Scan(&maximum, &changed)
	if err != nil {
		return preferenceAnonymizationProgress{}, preferenceAnonymizationFailure(ctx, err)
	}
	next, err := strconv.ParseUint(maximum, 10, 64)
	if err != nil || changed < 0 || changed > int64(limit) || next < progress.erasedThrough || next > progress.priorCheckpoint ||
		(changed == 0 && next != progress.erasedThrough) || (changed != 0 && next == progress.erasedThrough) {
		return preferenceAnonymizationProgress{}, i18n.PreferenceUnavailableError{}
	}
	if changed == 0 {
		return progress, nil
	}
	tag, err := tx.Exec(ctx, advanceUserAnonymizePreferenceCursorSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		strconv.FormatUint(progress.erasedThrough, 10), maximum)
	if err != nil || tag.RowsAffected() != 1 {
		return preferenceAnonymizationProgress{}, preferenceAnonymizationFailure(ctx, err)
	}
	progress.erasedThrough = next
	return progress, nil
}

func (s *UserAnonymizePreferenceContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (preferenceAnonymizationProgress, error) {
	var progress preferenceAnonymizationProgress
	var prior, checkpoint, next, erased string
	err := tx.QueryRow(ctx, lockUserAnonymizePreferenceProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&prior, &checkpoint, &next, &progress.present, &erased)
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
			return preferenceAnonymizationProgress{}, i18n.PreferenceUnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, preferenceAnonymizationFailure(ctx, err)
	}
	key := i18n.PreferenceKey{TenantID: scope.TenantID, SubjectID: scope.UserID}
	current, err := scanPreference(tx.QueryRow(ctx, preferenceLockSQL, string(scope.TenantID), string(scope.UserID)), key)
	if err == nil {
		if current.closed || current.checkpoint == math.MaxUint64 {
			return progress, i18n.PreferenceUnavailableError{}
		}
		progress = preferenceAnonymizationProgress{priorVersion: current.value.Version, priorCheckpoint: current.checkpoint, checkpoint: current.checkpoint + 1, present: true}
		tag, err := tx.Exec(ctx, closeUserAnonymizePreferenceSQL, string(scope.TenantID), string(scope.UserID), strconv.FormatUint(progress.checkpoint, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return preferenceAnonymizationProgress{}, preferenceAnonymizationFailure(ctx, err)
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		var remaining bool
		if err := tx.QueryRow(ctx, userAnonymizePreferenceAnyHistorySQL, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil || remaining {
			return progress, preferenceAnonymizationFailure(ctx, err)
		}
		progress.checkpoint = 1
	} else {
		return progress, preferenceAnonymizationFailure(ctx, err)
	}
	_, err = tx.Exec(ctx, insertUserAnonymizePreferenceProgressSQL,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10),
		strconv.FormatUint(progress.priorVersion, 10), strconv.FormatUint(progress.priorCheckpoint, 10), strconv.FormatUint(progress.checkpoint, 10), progress.present)
	if err != nil {
		return preferenceAnonymizationProgress{}, preferenceAnonymizationFailure(ctx, err)
	}
	return progress, nil
}

func preferenceAnonymizationFailure(ctx context.Context, _ error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return i18n.PreferenceUnavailableError{}
}

const lockUserAnonymizePreferenceProgressSQL = `SELECT prior_preference_version::text,prior_checkpoint::text,checkpoint::text,preference_present,erased_through_checkpoint::text
 FROM identity_i18n.user_anonymize_preferences WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric
 AND subject_id=$4 AND command_id=$5 AND manifest_version=$6 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizePreferenceProgressSQL = `INSERT INTO identity_i18n.user_anonymize_preferences
 (tenant_id,subject_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,prior_preference_version,prior_checkpoint,checkpoint,preference_present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,$8::text::numeric,$9::text::numeric,$10::text::numeric,$11,'pending')`

const closeUserAnonymizePreferenceSQL = `UPDATE identity_i18n.preferences SET locale='',closed=true,checkpoint=$3::text::numeric
 WHERE tenant_id=$1 AND subject_id=$2 AND NOT closed`

// The durable checkpoint range avoids revisiting erased index entries before
// vacuum. Only the rows actually changed may advance the same-work cursor.
const eraseUserAnonymizePreferenceBatchSQL = `WITH selected AS (
 SELECT command_id FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND NOT erased AND checkpoint>$3::text::numeric
 ORDER BY checkpoint LIMIT $4 FOR UPDATE), changed AS (
 UPDATE identity_i18n.preference_updates p SET locale=NULL,erased=true FROM selected s WHERE p.command_id=s.command_id RETURNING p.checkpoint)
 SELECT COALESCE(max(checkpoint),$3::text::numeric)::text,count(*) FROM changed`

const advanceUserAnonymizePreferenceCursorSQL = `UPDATE identity_i18n.user_anonymize_preferences SET erased_through_checkpoint=$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL
 AND erased_through_checkpoint=$4::text::numeric AND $5::text::numeric>erased_through_checkpoint AND $5::text::numeric<=prior_checkpoint`

const userAnonymizePreferenceRemainingSQL = `SELECT EXISTS(SELECT 1 FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND NOT erased AND checkpoint>$3::text::numeric)`

const userAnonymizePreferenceAnyHistorySQL = `SELECT EXISTS(SELECT 1 FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2)`
