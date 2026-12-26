package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeConsumer is the frozen identity_anonymize consumer ID of the
// risk store (LIFECYCLE_CONSUMERS.md).
const userAnonymizeConsumer = "identity/risk"

// userAnonymizeVelocityRetryFloor is the shortest RetryAfter the velocity
// journal wait reports.
const userAnonymizeVelocityRetryFloor = 30 * time.Second

// MaximumUserAnonymizeVelocityWindow bounds the velocity window the risk
// consumer waits out: Valkey velocity state outlives no window longer than
// this, so the wait after admission stays provable.
const MaximumUserAnonymizeVelocityWindow = time.Hour

// ErrUserAnonymizeCheckpointAbsent means no completed checkpoint is retained
// for the exact scope; it proves neither absence nor erased data.
var ErrUserAnonymizeCheckpointAbsent = errors.New("risk/postgres: anonymization checkpoint absent")

// ErrUserAnonymizeOutcomeUnknown requires Status or an exact retry before the
// attempted batch is treated as committed or rolled back.
var ErrUserAnonymizeOutcomeUnknown = errors.New("risk/postgres: anonymization outcome unknown")

// userAnonymizeEnvelopeTombstone replaces an erased evidence response. It has
// the shortest length the issued evidence CHECK allows and never opens, so a
// replay that reaches it fails closed as unavailable evidence.
var userAnonymizeEnvelopeTombstone = make([]byte, 100)

// UserAnonymizeState is this consumer's result, not account closure.
type UserAnonymizeState string

const (
	// UserAnonymizeApplied carries the original durable checkpoint.
	UserAnonymizeApplied UserAnonymizeState = "applied"
	// UserAnonymizeNotApplicable proves the risk store held no evidence of
	// the target when erasure was admitted.
	UserAnonymizeNotApplicable UserAnonymizeState = "not-applicable"
	// UserAnonymizePending retains a hold, live evidence, unfinished batches
	// or the velocity wait; RetryAfter says when to call again.
	UserAnonymizePending UserAnonymizeState = "pending"
	// UserAnonymizeOutcomeUnknown never carries an acknowledgement.
	UserAnonymizeOutcomeUnknown UserAnonymizeState = "outcome-unknown"
)

// UserAnonymizeResult exposes evidence only after a known commit. Held is
// meaningful only for pending results. RetryAfter is set when a pending result
// waits for evidence to expire or for the velocity window to pass.
type UserAnonymizeResult struct {
	State           UserAnonymizeState
	Held            bool
	RetryAfter      time.Duration
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format withholds the acknowledgement.
func (UserAnonymizeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("riskpostgres.UserAnonymizeResult(redacted)"))
}

// UserAnonymizeConfig is trusted composition input. Schema is the risk schema.
// VelocityWindow is the longest configured velocity window, 1s..1h: Valkey
// velocity state is acknowledged only once that long has passed since
// admission. The frozen manifest must select this exact contract and
// retention revision. Keep original evidence keys while their checkpoints
// remain readable. MaximumDuration is 1ms..5s.
type UserAnonymizeConfig struct {
	Schema                 string
	VelocityWindow         time.Duration
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// Velocity is the composed velocity journal, or the zero value when the
	// graph journals no velocity. Its attempts carry keyed digests of the
	// user's identifiers, which cannot be selected per user, so the
	// acknowledgement also waits until Prune has removed every attempt
	// recorded at or before admission.
	Velocity VelocityJournal
	// Durable is the composed durable counter store, or the zero value. Its
	// windows and attempts carry the same keyed digests, so the
	// acknowledgement also waits until its Prune has removed every row dated
	// at or before admission.
	Durable DurableCounterStore
}

// Format withholds evidence keys.
func (UserAnonymizeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("riskpostgres.UserAnonymizeConfig(redacted)"))
}

// UserAnonymizeContributor erases one anonymization target's risk evidence on
// the same primary as the identity kernel. It owns no background work; the
// native identity admission lock serializes each subject.
//
// Erasure follows the W2 set recorded for identity/risk. Issued evidence and
// CAPTCHA evidence of the user keep their user, digests, versions, state and
// command as replay evidence; once a row's two-minute life has passed, its
// sealed response is replaced: with a tombstone that never opens in issued
// evidence and in still-issued CAPTCHA evidence, and removed in finished
// CAPTCHA evidence. Live evidence is never touched; it keeps the consumer
// pending until it expires. Valkey velocity state is acknowledged only once
// VelocityWindow has passed since admission, and the velocity journal only
// once Prune has removed every attempt recorded at or before admission. The issued evidence table must be installed, else the consumer is
// unavailable; the CAPTCHA table is erased when installed.
type UserAnonymizeContributor struct {
	pool              *database.Pool
	schema            string
	rawSchema         string
	velocity          time.Duration
	journal           VelocityJournal
	durable           DurableCounterStore
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizeContributor copies the immutable contract and key selection
// without I/O. Install UserAnonymizeMigrationSource after the risk and kernel
// anonymization-cascade schemas before enabling it.
func NewUserAnonymizeContributor(pool *database.Pool, config UserAnonymizeConfig) (*UserAnonymizeContributor, error) {
	invalid := identity.InvalidInputError{Field: "risk_user_anonymize"}
	if pool == nil || pool.Raw() == nil || !validSchema(config.Schema) ||
		config.VelocityWindow < time.Second || config.VelocityWindow > MaximumUserAnonymizeVelocityWindow ||
		config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample proves the map key is the key's real version
		// without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeConsumer, ContractVersion: 1,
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
	return &UserAnonymizeContributor{pool: pool, schema: pgx.Identifier{config.Schema}.Sanitize(), rawSchema: config.Schema,
		velocity: config.VelocityWindow, journal: config.Velocity, durable: config.Durable, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys,
		commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute erases at most limit (1..1024) of the admitted target's expired
// evidence. Every call locks the actual pending native admission and current
// lawful hold. Partial work commits only progress; the final batch and the
// sole acknowledgement commit in the same transaction. Exact retries return
// the original authenticated evidence. An unknown commit discloses no
// acknowledgement and requires reconciliation.
func (s *UserAnonymizeContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "risk_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeFailure(call)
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
	if result.Held {
		return result, nil
	}
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return UserAnonymizeResult{State: UserAnonymizeOutcomeUnknown}, ErrUserAnonymizeOutcomeUnknown
	}
	return result, nil
}

func validUserAnonymizeScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeResult{State: UserAnonymizePending, Held: true}, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return completedUserAnonymizeResult(prior), nil
	}
	if !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return zero, err
	}
	plan, err := s.plan(ctx, tx)
	if err != nil {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission, plan)
	if err != nil {
		return zero, err
	}
	changed, err := plan.erase(ctx, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if changed != 0 {
		tag, err := tx.Exec(ctx, s.sql(advanceUserAnonymizeSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
			strconv.FormatUint(progress.erased, 10), strconv.FormatInt(changed, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return zero, userAnonymizeFailure(ctx)
		}
		progress.erased += uint64(changed) // #nosec G115 -- erase bounds changed to 1..limit (at most 1024).
	}
	// Remaining evidence, the earliest a live row expires, and how long the
	// velocity window still runs past admission, all on the primary's clock.
	var remaining bool
	var live, velocity *time.Duration
	var liveMicros, velocityMicros *int64
	if err := tx.QueryRow(ctx, plan.remaining, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		strconv.FormatInt(s.velocity.Microseconds(), 10)).Scan(&remaining, &liveMicros, &velocityMicros); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	if liveMicros != nil {
		d := time.Duration(*liveMicros) * time.Microsecond
		live = &d
	}
	if velocityMicros != nil {
		d := time.Duration(*velocityMicros) * time.Microsecond
		velocity = &d
	}
	if remaining || velocity != nil {
		wait := time.Duration(0)
		for _, d := range []*time.Duration{live, velocity} {
			if d != nil && (wait == 0 || *d < wait) {
				wait = max(*d, time.Millisecond)
			}
		}
		return UserAnonymizeResult{State: UserAnonymizePending, RetryAfter: wait}, nil
	}
	if progress.erased != 0 && !progress.present {
		// Erasure of evidence that was absent at admission is not a proven
		// checkpoint.
		return zero, identity.UnavailableError{}
	}
	if wait, err := s.pruneVelocity(ctx, tx, scope, limit); err != nil || wait > 0 {
		if err != nil {
			return zero, err
		}
		return UserAnonymizeResult{State: UserAnonymizePending, RetryAfter: wait}, nil
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

// pruneVelocity runs one bounded journal prune for the target's tenant and
// reports how long until every attempt recorded at or before admission is
// prunable; zero once none remains or no journal is composed. The prune is
// tenant-wide retention, not erasure of the user's rows, so it never counts
// toward the checkpoint.
func (s *UserAnonymizeContributor) pruneVelocity(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (time.Duration, error) {
	if s.journal.state == nil && s.durable.state == nil {
		return 0, nil
	}
	var admitted, now time.Time
	if err := tx.QueryRow(ctx, `SELECT c.requested_at,pg_catalog.clock_timestamp() FROM identity.user_anonymize_cascades c WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=$3::text::numeric AND c.user_id=$4`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID)).Scan(&admitted, &now); err != nil {
		return 0, userAnonymizeFailure(ctx)
	}
	tenant := string(scope.TenantID)
	var wait time.Duration
	if s.journal.state != nil {
		if _, err := s.journal.Prune(ctx, tenant, limit); err != nil {
			return 0, err
		}
		oldest, retained, err := s.journal.RetainedThrough(ctx, tenant, admitted)
		if err != nil {
			return 0, err
		}
		if retained {
			// Unpositioned or locked attempts may outlive their prune age
			// briefly; never retry faster than every 30 seconds.
			wait = max(oldest.Add(VelocityPruneAge).Sub(now), userAnonymizeVelocityRetryFloor)
		}
	}
	if s.durable.state != nil {
		if _, err := s.durable.Prune(ctx, tenant, limit); err != nil {
			return 0, err
		}
		latest, retained, err := s.durable.RetainedThrough(ctx, tenant, admitted)
		if err != nil {
			return 0, err
		}
		if retained {
			wait = max(wait, latest.Sub(now), userAnonymizeVelocityRetryFloor)
		}
	}
	return wait, nil
}

func (s *UserAnonymizeContributor) sql(template string) string {
	return strings.ReplaceAll(template, "@schema@", s.schema)
}

// userAnonymizeStep is one bounded erasure statement of an installed table:
// $1 tenant, $2 user, $3 limit, $4 the tombstone.
type userAnonymizeStep struct {
	erase string
	owned string
	live  string
}

type userAnonymizePlan struct {
	steps     []userAnonymizeStep
	present   string
	remaining string
}

// plan reads which evidence storage is installed in this transaction.
func (s *UserAnonymizeContributor) plan(ctx context.Context, tx pgx.Tx) (userAnonymizePlan, error) {
	var issued, checkpoint, captcha bool
	if err := tx.QueryRow(ctx, userAnonymizeStorageSQL, s.rawSchema).Scan(&issued, &checkpoint, &captcha); err != nil {
		return userAnonymizePlan{}, userAnonymizeFailure(ctx)
	}
	if !issued || !checkpoint {
		return userAnonymizePlan{}, identity.UnavailableError{}
	}
	steps := []userAnonymizeStep{{erase: s.sql(eraseUserAnonymizeIssuedSQL), owned: s.sql(ownedUserAnonymizeIssuedSQL), live: s.sql(liveUserAnonymizeIssuedSQL)}}
	if captcha {
		steps = append(steps, userAnonymizeStep{erase: s.sql(eraseUserAnonymizeCaptchaSQL), owned: s.sql(ownedUserAnonymizeCaptchaSQL), live: s.sql(liveUserAnonymizeCaptchaSQL)})
	}
	present, remaining, expiry := make([]string, 0, len(steps)), make([]string, 0, len(steps)), make([]string, 0, len(steps))
	for _, step := range steps {
		present = append(present, "EXISTS("+step.owned+")")
		remaining = append(remaining, "EXISTS("+step.live+")")
		expiry = append(expiry, "(SELECT min(x.expires_at) FROM ("+step.live+") x WHERE x.expires_at>pg_catalog.clock_timestamp())")
	}
	// The velocity wait is measured from the cascade's admission time.
	velocity := `(SELECT CASE WHEN c.requested_at+($5::text::bigint*interval '1 microsecond')>pg_catalog.clock_timestamp()
 THEN (extract(epoch FROM c.requested_at+($5::text::bigint*interval '1 microsecond')-pg_catalog.clock_timestamp())*1000000)::bigint END
 FROM identity.user_anonymize_cascades c WHERE c.tenant_id=$1 AND c.cascade_id=$3 AND c.generation=$4::text::numeric AND c.user_id=$2)`
	return userAnonymizePlan{steps: steps,
		present: "SELECT " + strings.Join(present, " OR "),
		remaining: "SELECT " + strings.Join(remaining, " OR ") +
			",(extract(epoch FROM LEAST(" + strings.Join(expiry, ",") + ")-pg_catalog.clock_timestamp())*1000000)::bigint," + velocity}, nil
}

// erase runs the steps in order, each in canonical key order, never more than
// limit rows in total.
func (p userAnonymizePlan) erase(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (int64, error) {
	var total int64
	for _, step := range p.steps {
		remaining := int64(limit) - total
		if remaining == 0 {
			break
		}
		tag, err := tx.Exec(ctx, step.erase, string(scope.TenantID), string(scope.UserID), remaining, userAnonymizeEnvelopeTombstone)
		if err != nil || tag.RowsAffected() < 0 || tag.RowsAffected() > remaining {
			return 0, userAnonymizeFailure(ctx)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

type userAnonymizeProgress struct {
	erased  uint64
	present bool
}

func (s *UserAnonymizeContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, plan userAnonymizePlan) (userAnonymizeProgress, error) {
	var progress userAnonymizeProgress
	var erased string
	err := tx.QueryRow(ctx, s.sql(lockUserAnonymizeProgressSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&erased, &progress.present)
	if err == nil {
		progress.erased, err = strconv.ParseUint(erased, 10, 64)
		if err != nil || progress.erased == math.MaxUint64 || (!progress.present && progress.erased != 0) {
			return userAnonymizeProgress{}, identity.UnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, userAnonymizeFailure(ctx)
	}
	if err := tx.QueryRow(ctx, plan.present, string(scope.TenantID), string(scope.UserID)).Scan(&progress.present); err != nil {
		return progress, userAnonymizeFailure(ctx)
	}
	if _, err := tx.Exec(ctx, s.sql(insertUserAnonymizeProgressSQL), string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10), progress.present); err != nil {
		return userAnonymizeProgress{}, userAnonymizeFailure(ctx)
	}
	return progress, nil
}

func (s *UserAnonymizeContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress userAnonymizeProgress) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	now = now.Truncate(time.Microsecond)
	status := identity.LifecycleAcknowledgementApplied
	if !progress.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	checkpoint := progress.erased + 1
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, s.sql(completeUserAnonymizeSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	return completedUserAnonymizeResult(ack), nil
}

func completedUserAnonymizeResult(ack identity.LifecycleAcknowledgementV1) UserAnonymizeResult {
	return UserAnonymizeResult{State: UserAnonymizeState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current authority; held or partial work has no usable checkpoint.
func (s *UserAnonymizeContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "risk_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeRiskCompletion authenticates the retained checkpoint for
// the exact original scope inside the caller's transaction. The trusted
// identity owner must use the same primary, hold the original pending
// admission lock and own the transaction's complete lifetime; this method
// never begins, commits, rolls back or retains it. An absent checkpoint is
// wrapped in kernel.ErrUserAnonymizeCompletionPending so callers retry.
func (s *UserAnonymizeContributor) ReadUserAnonymizeRiskCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || tx == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "risk_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	if errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return ack, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type userAnonymizeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeContributor) read(ctx context.Context, reader userAnonymizeReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, contractFingerprint, commandKey []byte
	var commandID, manifest, status, erased, event string
	var keyVersion, contractVersion int64
	var eventSchema uint16
	var occurred time.Time
	var present bool
	err := reader.QueryRow(ctx, s.sql(readUserAnonymizeCheckpointSQL), string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &status, &erased, &present, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &contractFingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrUserAnonymizeCheckpointAbsent
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	count, countErr := strconv.ParseUint(erased, 10, 64)
	command, commandErr := identity.ParseCommandID(commandID)
	if countErr != nil || count == math.MaxUint64 || (!present && count != 0) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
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
	want := identity.LifecycleAcknowledgementApplied
	if !present {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != count+1 || r.MutationVersion != count+1 || r.Status != want || status != string(want) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func userAnonymizeFailure(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}

// userAnonymizeStorageSQL reports whether the issued evidence and checkpoint
// tables are installed, then whether the CAPTCHA evidence table is.
const userAnonymizeStorageSQL = `SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.issued_evidence') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.user_anonymizations') IS NOT NULL,
 pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.captcha_issued_evidence') IS NOT NULL`

const ownedUserAnonymizeIssuedSQL = `SELECT 1 FROM @schema@.issued_evidence e WHERE e.tenant_id=$1 AND e.user_id=$2`

// liveUserAnonymizeIssuedSQL selects the user's issued evidence that still
// holds its sealed response, live or expired.
const liveUserAnonymizeIssuedSQL = `SELECT e.record_id,e.expires_at FROM @schema@.issued_evidence e
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.response_envelope<>decode(repeat('00',100),'hex')`

const eraseUserAnonymizeIssuedSQL = `UPDATE @schema@.issued_evidence SET response_envelope=$4
 WHERE (tenant_id,record_id) IN (SELECT e.tenant_id,e.record_id FROM @schema@.issued_evidence e
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.response_envelope<>$4 AND e.expires_at<=pg_catalog.clock_timestamp()
 ORDER BY e.record_id LIMIT $3 FOR UPDATE)`

const ownedUserAnonymizeCaptchaSQL = `SELECT 1 FROM @schema@.captcha_issued_evidence e WHERE e.tenant_id=$1 AND e.user_id=$2`

const liveUserAnonymizeCaptchaSQL = `SELECT e.command_id,e.expires_at FROM @schema@.captcha_issued_evidence e
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.response_envelope IS NOT NULL AND e.response_envelope<>decode(repeat('00',100),'hex')`

// Finished CAPTCHA evidence may hold no response; still-issued evidence must
// keep one, so it gets the tombstone.
const eraseUserAnonymizeCaptchaSQL = `UPDATE @schema@.captcha_issued_evidence SET response_envelope=CASE WHEN state='issued' THEN $4::bytea END
 WHERE (tenant_id,command_id) IN (SELECT e.tenant_id,e.command_id FROM @schema@.captcha_issued_evidence e
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.response_envelope IS NOT NULL AND e.response_envelope<>$4::bytea AND e.expires_at<=pg_catalog.clock_timestamp()
 ORDER BY e.command_id LIMIT $3 FOR UPDATE)`

const lockUserAnonymizeProgressSQL = `SELECT erased::text,present FROM @schema@.user_anonymizations
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND user_id=$4 AND command_id=$5 AND manifest_version=$6
 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizeProgressSQL = `INSERT INTO @schema@.user_anonymizations(tenant_id,user_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,$8,'pending')`

const advanceUserAnonymizeSQL = `UPDATE @schema@.user_anonymizations SET erased=erased+$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND erased=$4::text::numeric AND state='pending'`

const completeUserAnonymizeSQL = `UPDATE @schema@.user_anonymizations SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizeCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.erased::text,a.present,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM @schema@.user_anonymizations a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/risk' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
