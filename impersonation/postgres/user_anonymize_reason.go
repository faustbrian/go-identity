package impersonationpostgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeImpersonationConsumer = "identity/impersonation"

// ErrReasonAnonymizationCheckpointAbsent means no completed checkpoint is
// retained for this exact scope; it proves neither absence nor erasure.
var ErrReasonAnonymizationCheckpointAbsent = errors.New("impersonation/postgres: reason anonymization checkpoint absent")

// ErrReasonAnonymizationOutcomeUnknown requires Status or an exact retry
// before treating the attempted batch as committed or rolled back.
var ErrReasonAnonymizationOutcomeUnknown = errors.New("impersonation/postgres: reason anonymization outcome unknown")

// ReasonAnonymizationParticipantMissingError reports that a grant naming
// the subject also names a participant whose identity row is missing, so its
// lawful hold cannot be checked. The grant is never skipped: the scope stays
// pending until that participant's row is restored or the case is resolved.
type ReasonAnonymizationParticipantMissingError struct {
	Grant       impersonation.GrantID
	Participant identity.UserID
}

func (e ReasonAnonymizationParticipantMissingError) Error() string {
	return "impersonation/postgres: reason anonymization participant missing"
}

// Unwrap keeps the fail-closed unavailable class for callers that only
// distinguish transient refusal.
func (ReasonAnonymizationParticipantMissingError) Unwrap() error { return identity.UnavailableError{} }

// ReasonAnonymizationState is this consumer's result, not account closure.
type ReasonAnonymizationState string

const (
	// ReasonAnonymizationApplied carries the original durable checkpoint.
	ReasonAnonymizationApplied ReasonAnonymizationState = "applied"
	// ReasonAnonymizationNotApplicable proves the subject named no grant.
	ReasonAnonymizationNotApplicable ReasonAnonymizationState = "not-applicable"
	// ReasonAnonymizationPending retains a hold, a live grant or an unfinished batch.
	ReasonAnonymizationPending ReasonAnonymizationState = "pending"
	// ReasonAnonymizationOutcomeUnknown never carries an acknowledgement.
	ReasonAnonymizationOutcomeUnknown ReasonAnonymizationState = "outcome-unknown"
)

// ReasonAnonymizationResult exposes evidence only after a known commit. Held
// is meaningful only for pending results. No result grants authority over a
// grant, session, another consumer or the account's terminal state.
type ReasonAnonymizationResult struct {
	State           ReasonAnonymizationState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func (ReasonAnonymizationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("impersonationpostgres.ReasonAnonymizationResult(redacted)"))
}

// UserAnonymizeReasonConfig is trusted composition input, never event
// payload. The frozen manifest must select this exact contract and retention
// revision. Keep original evidence keys while their checkpoints remain readable.
// MaximumDuration is 1ms..5s; the earlier caller deadline always wins.
type UserAnonymizeReasonConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (UserAnonymizeReasonConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("impersonationpostgres.UserAnonymizeReasonConfig(redacted)"))
}

// UserAnonymizeReasonContributor erases the encrypted reasons of every grant
// that names an anonymized user as a participant. It never denies, revokes or
// stops a grant: anonymization admission already denies the user's authority,
// and ValidateUse rechecks participant authority on every call. A grant that
// is still live keeps the consumer pending until it expires or reaches a
// terminal decision, so the caller must run Contribute again later. It borrows
// the impersonation primary and owns no background work.
type UserAnonymizeReasonContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizeReasonContributor copies immutable contract and key
// selection without I/O. Install ReasonRetentionMigrationSource and
// UserAnonymizeReasonMigrationSource before enabling it.
func NewUserAnonymizeReasonContributor(pool *database.Pool, config UserAnonymizeReasonConfig) (*UserAnonymizeReasonContributor, error) {
	if pool == nil || pool.Raw() == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, impersonation.ErrInvalidInput
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, impersonation.ErrInvalidInput
		}
		// A sealed inert sample proves the map key is the key's actual version.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeImpersonationConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, impersonation.ErrInvalidInput
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, impersonation.ErrInvalidInput
	}
	return &UserAnonymizeReasonContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeImpersonationConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute erases the reasons of at most limit (1..100) terminal grants that
// name the admitted subject and are not yet erased. It locks the pending native
// admission and current lawful hold; a held subject, or a grant whose other
// participant is held, stays pending and held. A live grant stays pending
// without a hold. Partial work commits only progress. The final erasure and
// the sole identity/impersonation acknowledgement commit together. Exact
// retries return the original authenticated evidence. Unknown commit results
// disclose no acknowledgement and require reconciliation.
func (s *UserAnonymizeReasonContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (ReasonAnonymizationResult, error) {
	var zero ReasonAnonymizationResult
	if s == nil || s.pool == nil || !validReasonAnonymizationScope(ctx, scope) || limit < 1 || limit > 100 {
		return zero, impersonation.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, storageReadError(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if result.State == ReasonAnonymizationApplied || result.State == ReasonAnonymizationNotApplicable || result.changed {
		if err := s.commit(call, tx); err != nil || call.Err() != nil {
			return ReasonAnonymizationResult{State: ReasonAnonymizationOutcomeUnknown}, ErrReasonAnonymizationOutcomeUnknown
		}
	}
	return result.ReasonAnonymizationResult, nil
}

type stagedReasonAnonymization struct {
	ReasonAnonymizationResult
	changed bool
}

func validReasonAnonymizationScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeReasonContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (stagedReasonAnonymization, error) {
	var zero stagedReasonAnonymization
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return stagedReasonAnonymization{ReasonAnonymizationResult: ReasonAnonymizationResult{State: ReasonAnonymizationPending, Held: true}}, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return stagedReasonAnonymization{ReasonAnonymizationResult: reasonAnonymizationCompletedResult(prior)}, nil
	}
	if !errors.Is(err, ErrReasonAnonymizationCheckpointAbsent) {
		return zero, err
	}
	created, err := s.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, err
	}
	var participant bool
	if err := tx.QueryRow(ctx, reasonAnonymizationParticipantSQL, string(scope.TenantID), string(scope.UserID)).Scan(&participant); err != nil {
		return zero, storageReadError(ctx)
	}
	staged := stagedReasonAnonymization{changed: created}
	if participant {
		tag, err := tx.Exec(ctx, markReasonAnonymizationParticipantSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
		if err != nil || tag.RowsAffected() > 1 {
			return zero, storageReadError(ctx)
		}
		staged.changed = staged.changed || tag.RowsAffected() == 1
	}
	batch, err := s.eraseBatch(ctx, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	staged.changed = staged.changed || batch.erased > 0
	if batch.held || batch.live || batch.more {
		staged.State, staged.Held = ReasonAnonymizationPending, batch.held
		return staged, nil
	}
	completed, err := s.complete(ctx, tx, scope, admission, participant)
	if err != nil {
		return zero, err
	}
	staged.ReasonAnonymizationResult = completed
	return staged, nil
}

func (s *UserAnonymizeReasonContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (bool, error) {
	var present bool
	err := tx.QueryRow(ctx, lockReasonAnonymizationProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&present)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, storageReadError(ctx)
	}
	tag, err := tx.Exec(ctx, insertReasonAnonymizationProgressSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10))
	if err != nil || tag.RowsAffected() != 1 {
		return false, storageReadError(ctx)
	}
	return true, nil
}

type reasonAnonymizationBatch struct {
	erased           int
	held, live, more bool
}

// eraseBatch examines at most limit unerased grants naming the subject, in
// grant order. A live grant or held participant is skipped, not erased, and
// keeps the consumer pending; every terminal grant is erased in this batch.
func (s *UserAnonymizeReasonContributor) eraseBatch(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (reasonAnonymizationBatch, error) {
	var batch reasonAnonymizationBatch
	rows, err := tx.Query(ctx, reasonAnonymizationCandidatesSQL, string(scope.TenantID), string(scope.UserID), limit+1)
	if err != nil {
		return batch, storageReadError(ctx)
	}
	type candidate struct {
		grant        string
		terminal     bool
		participants []string
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.grant, &c.terminal, &c.participants) != nil || !validStoredGrantKey(scope.TenantID, impersonation.GrantID(c.grant)) ||
			len(c.participants) == 0 || len(c.participants) > maximumReasonErasureParticipants {
			rows.Close()
			return batch, identity.UnavailableError{}
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	if rows.Err() != nil {
		return batch, storageReadError(ctx)
	}
	if len(candidates) > limit {
		candidates, batch.more = candidates[:limit], true
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return batch, storageReadError(ctx)
	}
	for _, c := range candidates {
		if !c.terminal {
			batch.live = true
			continue
		}
		held, err := reasonAnonymizationParticipantsHeld(ctx, tx, scope.TenantID, impersonation.GrantID(c.grant), c.participants)
		if err != nil {
			return batch, err
		}
		if held {
			batch.held = true
			continue
		}
		tag, err := tx.Exec(ctx, insertReasonAnonymizationSQL, string(scope.TenantID), c.grant, string(scope.UserID), string(scope.CascadeID),
			strconv.FormatUint(scope.Generation, 10), now.UTC())
		if err != nil || tag.RowsAffected() != 1 {
			return batch, storageReadError(ctx)
		}
		for _, statement := range eraseReasonAnonymizationPayloadSQL {
			if _, err := tx.Exec(ctx, statement, string(scope.TenantID), c.grant); err != nil {
				return batch, storageReadError(ctx)
			}
		}
		batch.erased++
	}
	return batch, nil
}

// reasonAnonymizationParticipantsHeld locks every participant's identity row,
// as reason retention does, and reports whether any is under a lawful hold. A
// missing row fails closed with ReasonAnonymizationParticipantMissingError
// naming it: the scope stays pending until the row is back or the case is
// resolved, and the grant is never erased without its holds checked.
func reasonAnonymizationParticipantsHeld(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, grant impersonation.GrantID, participants []string) (bool, error) {
	rows, err := tx.Query(ctx, reasonErasureHoldLockSQL, string(tenant), participants)
	if err != nil {
		return false, storageReadError(ctx)
	}
	defer rows.Close()
	held := false
	present := make(map[string]bool, len(participants))
	for rows.Next() {
		var user, version string
		var legal bool
		if rows.Scan(&user, &legal, &version) != nil {
			return false, identity.UnavailableError{}
		}
		held = held || legal
		present[user] = true
	}
	if rows.Err() != nil {
		return false, storageReadError(ctx)
	}
	for _, participant := range participants {
		if !present[participant] {
			return false, ReasonAnonymizationParticipantMissingError{Grant: grant, Participant: identity.UserID(participant)}
		}
	}
	return held, nil
}

func (s *UserAnonymizeReasonContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, participant bool) (ReasonAnonymizationResult, error) {
	var zero ReasonAnonymizationResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, storageReadError(ctx)
	}
	now = now.Truncate(time.Microsecond)
	status := identity.LifecycleAcknowledgementApplied
	if !participant {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeImpersonationConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: 1, MutationVersion: 1, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, completeReasonAnonymizationSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire, participant)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, storageReadError(ctx)
	}
	return reasonAnonymizationCompletedResult(ack), nil
}

func reasonAnonymizationCompletedResult(ack identity.LifecycleAcknowledgementV1) ReasonAnonymizationResult {
	return ReasonAnonymizationResult{State: ReasonAnonymizationState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current lifecycle authority; held or partial work has no checkpoint.
func (s *UserAnonymizeReasonContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validReasonAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, impersonation.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeReasonCompletion is the trusted same-primary completion
// source for the identity/postgres owner application. It authenticates the
// original checkpoint inside the supplied transaction and never mutates it.
// Before completion it wraps kernel.ErrUserAnonymizeCompletionPending.
func (s *UserAnonymizeReasonContributor) ReadUserAnonymizeReasonCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || tx == nil || !validReasonAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, impersonation.ErrInvalidInput
	}
	ack, err := s.read(ctx, tx, scope)
	if errors.Is(err, ErrReasonAnonymizationCheckpointAbsent) {
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type reasonAnonymizationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeReasonContributor) read(ctx context.Context, reader reasonAnonymizationReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, commandKey, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var state, commandID, manifest, event string
	var eventSchema uint16
	var participant bool
	err := reader.QueryRow(ctx, readReasonAnonymizationCheckpointSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &state, &participant, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &fingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrReasonAnonymizationCheckpointAbsent
	}
	if err != nil {
		return zero, storageReadError(ctx)
	}
	command, commandErr := identity.ParseCommandID(commandID)
	if commandErr != nil || string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(keyVersion)]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	status := identity.LifecycleAcknowledgementApplied
	if !participant {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeImpersonationConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != status || state != string(status) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// The subject is a participant in a grant when it requested, was targeted by,
// approved, activated, denied, revoked or stopped it.
const reasonAnonymizationParticipantGrantsSQL = `SELECT g.grant_id FROM identity_impersonation.grants g WHERE g.tenant_id=$1 AND (g.requester_id=$2 OR g.target_id=$2)
 UNION SELECT grant_id FROM identity_impersonation.approvals WHERE tenant_id=$1 AND approver_id=$2
 UNION SELECT grant_id FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND (actor_id=$2 OR target_id=$2 OR approver_id=$2)
 UNION SELECT grant_id FROM identity_impersonation.denials WHERE tenant_id=$1 AND denier_id=$2
 UNION SELECT grant_id FROM identity_impersonation.revocations WHERE tenant_id=$1 AND revoker_id=$2
 UNION SELECT grant_id FROM identity_impersonation.stops WHERE tenant_id=$1 AND (actor_id=$2 OR target_id=$2)`

const reasonAnonymizationParticipantSQL = `SELECT EXISTS(` + reasonAnonymizationParticipantGrantsSQL + `)`

// Candidates are participant grants whose reasons neither retention nor an
// earlier anonymization erased. A grant is terminal once it is denied,
// revoked or stopped, or every request and activation deadline has passed.
const reasonAnonymizationCandidatesSQL = `SELECT g.grant_id,
 (d.grant_id IS NOT NULL OR r.grant_id IS NOT NULL OR s.grant_id IS NOT NULL
  OR GREATEST(g.expires_at,a.expires_at)<=pg_catalog.clock_timestamp()),
 ARRAY(SELECT participant FROM unnest(ARRAY[g.requester_id::text,g.target_id::text,
 a.actor_id::text,a.target_id::text,a.approver_id::text,d.denier_id::text,r.revoker_id::text,
 s.actor_id::text,s.target_id::text]||p.reviewers) participant WHERE participant IS NOT NULL GROUP BY participant ORDER BY participant COLLATE "C")
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.active_grants a USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.denials d USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.revocations r USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.stops s USING(tenant_id,grant_id)
 LEFT JOIN LATERAL (SELECT coalesce(array_agg(approver_id::text),'{}'::text[]) reviewers
  FROM identity_impersonation.approvals WHERE tenant_id=g.tenant_id AND grant_id=g.grant_id) p ON true
 WHERE g.tenant_id=$1 AND g.grant_id IN (` + reasonAnonymizationParticipantGrantsSQL + `)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.reason_erasures e WHERE e.tenant_id=g.tenant_id AND e.grant_id=g.grant_id)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.reason_anonymizations n WHERE n.tenant_id=g.tenant_id AND n.grant_id=g.grant_id)
 ORDER BY g.grant_id COLLATE "C" LIMIT $3
 FOR UPDATE OF g NOWAIT`

const lockReasonAnonymizationProgressSQL = `SELECT participant FROM identity_impersonation.user_anonymize_reasons
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND subject_id=$4 AND command_id=$5
 AND manifest_version=$6 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertReasonAnonymizationProgressSQL = `INSERT INTO identity_impersonation.user_anonymize_reasons
 (tenant_id,subject_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,'pending')`

const markReasonAnonymizationParticipantSQL = `UPDATE identity_impersonation.user_anonymize_reasons SET participant=true
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND NOT participant`

const insertReasonAnonymizationSQL = `INSERT INTO identity_impersonation.reason_anonymizations
 (tenant_id,grant_id,subject_id,cascade_id,generation,erased_at) VALUES($1,$2,$3,$4,$5::text::numeric,$6)`

var eraseReasonAnonymizationPayloadSQL = []string{
	`UPDATE identity_impersonation.grants SET encrypted_payload='\x'::bytea WHERE tenant_id=$1 AND grant_id=$2 AND octet_length(encrypted_payload)>0`,
	`UPDATE identity_impersonation.approvals SET encrypted_payload='\x'::bytea WHERE tenant_id=$1 AND grant_id=$2 AND octet_length(encrypted_payload)>0`,
	`UPDATE identity_impersonation.denials SET encrypted_payload='\x'::bytea WHERE tenant_id=$1 AND grant_id=$2 AND octet_length(encrypted_payload)>0`,
	`UPDATE identity_impersonation.revocations SET encrypted_payload='\x'::bytea WHERE tenant_id=$1 AND grant_id=$2 AND octet_length(encrypted_payload)>0`,
}

const completeReasonAnonymizationSQL = `UPDATE identity_impersonation.user_anonymize_reasons
 SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL AND participant=$8`

const readReasonAnonymizationCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.participant,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_impersonation.user_anonymize_reasons a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.subject_id=$4 AND c.user_id=a.subject_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/impersonation' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`

// UserAnonymizeReasonPage is one bounded resume pass for one tenant. Next is
// the last examined scope; restart from the zero cursor on the next scheduled
// pass so a grant that became terminal since lets an earlier scope complete.
// Failed counts scopes whose contribution returned an error.
type UserAnonymizeReasonPage struct {
	Examined, Completed, Pending, Failed int
	Next                                 kernel.UserAnonymizeCascadeScope
}

// Resume runs Contribute for at most limit (1..100) pending anonymization
// cascades of one tenant that select identity/impersonation and have no
// acknowledgement yet, in cascade order after the cursor. It exists because a
// live grant keeps a scope pending until it is terminal: a deployment must run
// Resume for each tenant on a bounded schedule, at least as often as
// ApprovalLifetime, so those scopes converge. The cursor must be the zero
// scope or a scope of the same tenant. Each scope commits independently; a
// scope that fails does not stop the pass, and the returned error joins every
// failure while the page counts only acknowledged progress.
func (s *UserAnonymizeReasonContributor) Resume(ctx context.Context, tenant identity.TenantID, after kernel.UserAnonymizeCascadeScope, limit, batch int) (UserAnonymizeReasonPage, error) {
	var page UserAnonymizeReasonPage
	if s == nil || s.pool == nil || ctx == nil || !validStorageID(string(tenant)) || limit < 1 || limit > 100 || batch < 1 || batch > 100 ||
		after != (kernel.UserAnonymizeCascadeScope{}) && after.TenantID != tenant {
		return page, impersonation.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	rows, err := s.pool.Raw().Query(call, pendingReasonAnonymizationScopesSQL, string(tenant), string(after.CascadeID),
		strconv.FormatUint(after.Generation, 10), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10), limit)
	if err != nil {
		cancel()
		return page, storageReadError(call)
	}
	var scopes []kernel.UserAnonymizeCascadeScope
	for rows.Next() {
		var scope kernel.UserAnonymizeCascadeScope
		var generation string
		if rows.Scan(&scope.TenantID, &scope.UserID, &scope.CascadeID, &generation) != nil {
			rows.Close()
			cancel()
			return page, identity.UnavailableError{}
		}
		scope.Generation, err = strconv.ParseUint(generation, 10, 64)
		if err != nil || scope.TenantID != tenant || !validReasonAnonymizationScope(call, scope) {
			rows.Close()
			cancel()
			return page, identity.UnavailableError{}
		}
		scopes = append(scopes, scope)
	}
	rows.Close()
	scanErr := rows.Err()
	cancel()
	if scanErr != nil {
		return page, storageReadError(ctx)
	}
	var failures []error
	for _, scope := range scopes {
		page.Examined++
		page.Next = scope
		result, err := s.Contribute(ctx, scope, batch)
		if err != nil {
			if ctx.Err() != nil {
				failures = append(failures, ctx.Err())
				break
			}
			page.Failed++
			failures = append(failures, err)
			continue
		}
		if result.State == ReasonAnonymizationApplied || result.State == ReasonAnonymizationNotApplicable {
			page.Completed++
		} else {
			page.Pending++
		}
	}
	return page, errors.Join(failures...)
}

const pendingReasonAnonymizationScopesSQL = `SELECT c.tenant_id,c.user_id,c.cascade_id,c.generation::text
 FROM identity.user_anonymize_cascades c
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE c.tenant_id=$1 AND m.consumer_id='identity/impersonation' AND c.state='pending' AND c.retention_policy_version=$4::text::numeric
 AND (c.cascade_id,c.generation)>($2,$3::text::numeric)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.user_anonymize_reasons r
  WHERE r.tenant_id=c.tenant_id AND r.cascade_id=c.cascade_id AND r.generation=c.generation AND r.acknowledgement IS NOT NULL)
 ORDER BY c.cascade_id COLLATE "C",c.generation LIMIT $5`

// CheckSchema verifies that the erasure records exist and that both reason
// predicates still admit them. A later impersonation migration that replaced
// either function without carrying the anonymization branch would make every
// erasure fail; startup and readiness refuse it instead.
func (s *UserAnonymizeReasonContributor) CheckSchema(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return impersonation.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	var ready bool
	if err := s.pool.Raw().QueryRow(call, userAnonymizeReasonSchemaReadySQL).Scan(&ready); err != nil {
		return storageReadError(call)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

const userAnonymizeReasonSchemaReadySQL = `SELECT
 pg_catalog.to_regclass('identity_impersonation.user_anonymize_reasons') IS NOT NULL
 AND pg_catalog.to_regclass('identity_impersonation.reason_anonymizations') IS NOT NULL
 AND coalesce(pg_catalog.strpos(pg_catalog.pg_get_functiondef(pg_catalog.to_regprocedure('identity_impersonation.is_reason_erasure(text,text,jsonb,jsonb)')),'identity_impersonation.reason_anonymizations'),0)>0
 AND coalesce(pg_catalog.strpos(pg_catalog.pg_get_functiondef(pg_catalog.to_regprocedure('identity_impersonation.reject_empty_reason_insert()')),'identity_impersonation.reason_anonymizations'),0)>0`
