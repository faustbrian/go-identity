package mfapostgres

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
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrUserAnonymizeMFACompletionAbsent means no completion is retained for the
// exact scope. It proves neither erased nor remaining MFA material.
var ErrUserAnonymizeMFACompletionAbsent = errors.New("mfa/postgres: MFA anonymization completion absent")

// ErrUserAnonymizeMFACompletionOutcomeUnknown requires Status or an exact
// retry before treating the attempted completion as committed or rolled back.
var ErrUserAnonymizeMFACompletionOutcomeUnknown = errors.New("mfa/postgres: MFA anonymization completion outcome unknown")

// UserAnonymizeMFACompletionState is the identity/mfa consumer's result, not
// account closure.
type UserAnonymizeMFACompletionState string

const (
	// UserAnonymizeMFACompletionApplied carries the original durable evidence.
	UserAnonymizeMFACompletionApplied UserAnonymizeMFACompletionState = "applied"
	// UserAnonymizeMFACompletionPending retains a hold or remaining material.
	UserAnonymizeMFACompletionPending UserAnonymizeMFACompletionState = "pending"
	// UserAnonymizeMFACompletionOutcomeUnknown never carries evidence.
	UserAnonymizeMFACompletionOutcomeUnknown UserAnonymizeMFACompletionState = "outcome-unknown"
)

// UserAnonymizeMFACompletionResult exposes evidence only after a known commit.
// Held is meaningful only for pending results; a pending result without Held
// means the MFA erasers have not yet removed every material kind.
type UserAnonymizeMFACompletionResult struct {
	State           UserAnonymizeMFACompletionState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format keeps evidence out of diagnostics.
func (UserAnonymizeMFACompletionResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeMFACompletionResult(redacted)"))
}

// UserAnonymizeMFACompletionConfig is trusted composition input, never event
// payload. The frozen manifest must select this exact contract and retention
// revision. Keep original evidence keys while their completions stay readable.
// MaximumDuration is 1ms..5s; the earlier caller deadline always wins.
type UserAnonymizeMFACompletionConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format keeps evidence keys out of diagnostics.
func (UserAnonymizeMFACompletionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeMFACompletionConfig(redacted)"))
}

// UserAnonymizeMFACompletion records the sole identity/mfa anonymization
// acknowledgement once the MFA erasers have removed every material kind. It
// borrows the primary used by the MFA stores, owns no background work and is
// safe for overlapping calls: the native admission lock serializes a subject.
// It implements postgres.UserAnonymizeMFACompletionSource.
type UserAnonymizeMFACompletion struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

const userAnonymizeMFAConsumer = "identity/mfa"

// userAnonymizeMFACheckpoint is the single completion checkpoint of one
// cascade generation; the kernel application requires a positive checkpoint
// equal to the mutation version.
const userAnonymizeMFACheckpoint = 1

// NewUserAnonymizeMFACompletion copies immutable contract and key selection
// without I/O. Install UserAnonymizeMFACompletionMigrationSource after every
// installed MFA eraser's storage and the anonymization-cascade schema.
func NewUserAnonymizeMFACompletion(pool *database.Pool, config UserAnonymizeMFACompletionConfig) (*UserAnonymizeMFACompletion, error) {
	if pool == nil || pool.Raw() == nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_completion"}
	}
	keys, err := config.keys()
	if err != nil {
		return nil, err
	}
	return &UserAnonymizeMFACompletion{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeMFAConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// keys validates the configuration and copies its retained evidence keys.
func (c UserAnonymizeMFACompletionConfig) keys() (map[uint32]identity.LifecycleAcknowledgementEvidenceKey, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_completion"}
	if c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second ||
		c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 ||
		c.CurrentKeyVersion == 0 || len(c.RetainedKeys) == 0 || len(c.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedKeys))
	for version, key := range c.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample verifies that the map key is the key's actual
		// version without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeMFAConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[c.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return keys, nil
}

// Complete locks the actual pending native admission and current lawful hold,
// then checks every installed MFA material kind for a remaining row in the
// same transaction that records the acknowledgement. Any remaining row, or an
// installed kind whose erasure storage is missing, leaves the consumer pending
// without evidence. Exact retries return the original authenticated evidence;
// a later hold never hides it. Unknown commit results disclose no evidence.
func (s *UserAnonymizeMFACompletion) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizeMFACompletionResult, error) {
	var zero UserAnonymizeMFACompletionResult
	if s == nil || s.pool == nil || !validUserAnonymizeMFACompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "user_anonymize_mfa_completion"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeMFACompletionFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope)
	if err != nil || result.State == UserAnonymizeMFACompletionPending {
		return result, err
	}
	// A confirmed commit is final; only an unconfirmed one is unknown.
	if err := s.commit(call, tx); err != nil {
		return UserAnonymizeMFACompletionResult{State: UserAnonymizeMFACompletionOutcomeUnknown}, ErrUserAnonymizeMFACompletionOutcomeUnknown
	}
	return result, nil
}

func (s *UserAnonymizeMFACompletion) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizeMFACompletionResult, error) {
	var zero UserAnonymizeMFACompletionResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.ManifestVersion != "identity-lifecycle-consumers-v1" || admission.EventSchemaVersion != 1 {
		return zero, identity.UnavailableError{}
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return UserAnonymizeMFACompletionResult{State: UserAnonymizeMFACompletionApplied, Acknowledgement: prior}, nil
	}
	if !errors.Is(err, ErrUserAnonymizeMFACompletionAbsent) {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMFACompletionResult{State: UserAnonymizeMFACompletionPending, Held: true}, nil
	}
	remaining, err := userAnonymizeMFAMaterialRemains(ctx, tx, scope)
	if err != nil {
		return zero, err
	}
	if remaining {
		return UserAnonymizeMFACompletionResult{State: UserAnonymizeMFACompletionPending}, nil
	}
	return s.record(ctx, tx, scope, admission)
}

func (s *UserAnonymizeMFACompletion) record(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (UserAnonymizeMFACompletionResult, error) {
	var zero UserAnonymizeMFACompletionResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())`).Scan(&now); err != nil {
		return zero, userAnonymizeMFACompletionFailure(ctx)
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeMFAConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: userAnonymizeMFACheckpoint, MutationVersion: userAnonymizeMFACheckpoint, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, insertUserAnonymizeMFACompletionSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10),
		now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || identity.CallerCause(ctx) != nil {
		return zero, userAnonymizeMFACompletionFailure(ctx)
	}
	return UserAnonymizeMFACompletionResult{State: UserAnonymizeMFACompletionApplied, Acknowledgement: ack}, nil
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current lifecycle authority.
func (s *UserAnonymizeMFACompletion) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeMFACompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "user_anonymize_mfa_completion"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeMFACompletion authenticates the already-durable completion
// inside the borrowed transaction without closing it, erasing or signing. An
// absent completion wraps postgres.ErrUserAnonymizeCompletionPending.
func (s *UserAnonymizeMFACompletion) ReadUserAnonymizeMFACompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || tx == nil || !validUserAnonymizeMFACompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "user_anonymize_mfa_completion"}
	}
	ack, err := s.read(ctx, tx, scope)
	if errors.Is(err, ErrUserAnonymizeMFACompletionAbsent) {
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type userAnonymizeMFACompletionReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type storedUserAnonymizeMFACompletion struct {
	wire, contractFingerprint, commandKey []byte
	commandID, manifest, event            string
	checkpoint                            string
	keyVersion, contractVersion           int64
	eventSchema                           uint16
	occurred                              time.Time
}

func (s *UserAnonymizeMFACompletion) read(ctx context.Context, reader userAnonymizeMFACompletionReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var row storedUserAnonymizeMFACompletion
	err := reader.QueryRow(ctx, readUserAnonymizeMFACompletionSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&row.wire, &row.occurred, &row.keyVersion, &row.checkpoint, &row.commandID, &row.manifest,
		&row.commandKey, &row.event, &row.eventSchema, &row.contractVersion, &row.contractFingerprint)
	if cause := identity.CallerCause(ctx); cause != nil {
		return identity.LifecycleAcknowledgementV1{}, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, ErrUserAnonymizeMFACompletionAbsent
	}
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return s.verify(scope, row)
}

func (s *UserAnonymizeMFACompletion) verify(scope kernel.UserAnonymizeCascadeScope, row storedUserAnonymizeMFACompletion) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	command, commandErr := identity.ParseCommandID(row.commandID)
	if row.checkpoint != strconv.Itoa(userAnonymizeMFACheckpoint) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(row.commandKey) || row.manifest != "identity-lifecycle-consumers-v1" ||
		row.keyVersion <= 0 || row.keyVersion > math.MaxUint32 || row.contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(row.contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || row.eventSchema != 1 ||
		row.occurred.IsZero() || row.occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(row.keyVersion)]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(row.wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeMFAConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != row.event || r.EventSchemaMajor != row.eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != userAnonymizeMFACheckpoint || r.MutationVersion != userAnonymizeMFACheckpoint || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(row.keyVersion) || r.OccurredAtMicroseconds != row.occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func validUserAnonymizeMFACompletionScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func userAnonymizeMFACompletionFailure(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

const insertUserAnonymizeMFACompletionSQL = `INSERT INTO identity_mfa.user_anonymize_completions
 (tenant_id,user_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,checkpoint,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,1,$8,$9,$10)`

const readUserAnonymizeMFACompletionSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.checkpoint::text,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_mfa.user_anonymize_completions a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/mfa'
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
