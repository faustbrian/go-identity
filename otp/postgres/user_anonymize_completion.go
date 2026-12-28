package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const otpAnonymizationConsumerID = "identity/otp"

// ErrOTPAnonymizationCompletionOutcomeUnknown means the primary did not
// acknowledge the commit. Read the completion or retry the exact scope.
var ErrOTPAnonymizationCompletionOutcomeUnknown = errors.New("otp/postgres: anonymization completion outcome unknown")

// ErrOTPAnonymizationCompletionAbsent means no checkpoint exists for the exact
// scope. It proves neither absent OTP data nor completion.
var ErrOTPAnonymizationCompletionAbsent = errors.New("otp/postgres: anonymization completion absent")

// OTPAnonymizationCompletionState describes this consumer only.
type OTPAnonymizationCompletionState string

const (
	// OTPAnonymizationApplied carries the committed sealed checkpoint.
	OTPAnonymizationApplied OTPAnonymizationCompletionState = "applied"
	// OTPAnonymizationHeld leaves the generation pending and erases nothing.
	OTPAnonymizationHeld OTPAnonymizationCompletionState = "retained-under-hold"
	// OTPAnonymizationRemaining erases nothing while a consuming command is
	// still pending on one of the user's reserved challenges, so its recovery
	// keeps the custody it needs. The anonymization worker settles each one
	// with postgres.Coordinator.RecoverUserAnonymizeOTPConsumer once its lease
	// (at most one minute) has ended, then retries.
	OTPAnonymizationRemaining OTPAnonymizationCompletionState = "remaining"
)

// OTPAnonymizationCompletionResult is not authority to terminalize a user.
type OTPAnonymizationCompletionResult struct {
	State           OTPAnonymizationCompletionState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OTPAnonymizationCompletionConfiguration is trusted composition input.
// LockoutKey must be the deployment's ContributorConfig.LockoutKey, so the
// erased subject lockout is exactly the row issuance created. RetainedKeys
// holds this consumer's own evidence keys; keep earlier versions while their
// acknowledgements are readable.
type OTPAnonymizationCompletionConfiguration struct {
	Schema                 string
	MaximumDuration        time.Duration
	LockoutKey             [32]byte
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the lockout and evidence keys.
func (OTPAnonymizationCompletionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.OTPAnonymizationCompletionConfiguration(redacted)"))
}

// AnonymizedOTPCompletion erases one anonymized user's OTP custody and records
// the identity/otp acknowledgement. It borrows one configured primary, starts
// no background work and serializes on the kernel's original user lock.
type AnonymizedOTPCompletion struct {
	pool              *database.Pool
	schema            string
	maximumDuration   time.Duration
	lockout           lockoutProfile
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// operationOf reads a pending consumer's claimed operation; always the
	// kernel's ReadCommandFeatureOperation outside this package's tests.
	operationOf func(context.Context, pgx.Tx, identity.CommandID) (identity.FeatureOperation, error)
}

// NewAnonymizedOTPCompletion copies the trusted configuration without I/O.
// Install UserAnonymizeErasureMigrationSource before use.
func NewAnonymizedOTPCompletion(pool *database.Pool, config OTPAnonymizationCompletionConfiguration) (*AnonymizedOTPCompletion, error) {
	invalid := identity.InvalidInputError{Field: "otp_anonymization_completion"}
	if pool == nil || !validSchema(config.Schema) || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	lockout, err := newLockoutProfile(config.LockoutKey)
	if err != nil {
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
	return &AnonymizedOTPCompletion{pool: pool, schema: pgx.Identifier{config.Schema}.Sanitize(), maximumDuration: config.MaximumDuration, lockout: lockout, operationOf: kernel.ReadCommandFeatureOperation,
		currentKeyVersion: config.CurrentKeyVersion, keys: keys,
		selection: kernel.UserAnonymizeConsumerSelection{ID: otpAnonymizationConsumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion}}, nil
}

// Complete, for an exact admitted generation, revokes the user's live
// challenges, crypto-erases the code, scope and send-family digests and the
// sealed attempt custody, which holds the destination, of every one of the
// user's challenges, deletes the user's subject-scope lockout and
// records the identity/otp acknowledgement, all in one transaction under the
// kernel admission lock. A user with no OTP rows acknowledges not-applicable.
// A hold erases nothing. A repeat returns the original acknowledgement.
// Destination lockouts and send families are retained abuse state.
func (s *AnonymizedOTPCompletion) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (OTPAnonymizationCompletionResult, error) {
	var zero OTPAnonymizationCompletionResult
	if s == nil || s.pool == nil || !validOTPCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "otp_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, challengeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- release the completion read transaction even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	// A recorded acknowledgement outranks a later hold: the erasure committed.
	prior, err := s.read(call, tx, scope)
	if err == nil {
		return OTPAnonymizationCompletionResult{State: OTPAnonymizationApplied, Acknowledgement: prior}, nil
	}
	if !errors.Is(err, ErrOTPAnonymizationCompletionAbsent) {
		return zero, err
	}
	if admission.Held {
		if err := call.Err(); err != nil {
			return zero, err
		}
		return OTPAnonymizationCompletionResult{State: OTPAnonymizationHeld}, nil
	}
	tenant, user := string(scope.TenantID), string(scope.UserID)
	linked, origins, err := s.userChallenges(call, tx, "$1", "$2")
	if err != nil {
		return zero, err
	}
	// Never erase custody a pending consuming command needs for recovery; the
	// worker settles it through the kernel first. Lock the user's live
	// challenges first, so an in-flight reservation is waited for and its
	// committed pending journal is visible to the check below.
	if _, err := tx.Exec(call, `SELECT c.challenge_id FROM `+s.schema+`.challenges c WHERE c.tenant_id=$1 AND `+linked+` AND c.state IN('issued','reserved') ORDER BY c.challenge_id FOR UPDATE`, tenant, user); err != nil {
		return zero, challengeFailure(call)
	}
	var pending bool
	if err := tx.QueryRow(call, `SELECT EXISTS(SELECT 1 FROM `+s.schema+`.challenges c JOIN identity.commands j
  ON (j.tenant_id,j.command_id,j.purpose)=(c.tenant_id,c.consumer_command_id,c.consumer_purpose)
  WHERE c.tenant_id=$1 AND `+linked+` AND c.state='reserved' AND j.state='pending')`, tenant, user).Scan(&pending); err != nil {
		return zero, challengeFailure(call)
	}
	if pending {
		return OTPAnonymizationCompletionResult{State: OTPAnonymizationRemaining}, nil
	}
	subject := s.lockout.derive(tenant, "subject", "", user)
	if _, err := tx.Exec(call, `INSERT INTO `+s.schema+`.user_anonymize_erasures(tenant_id,cascade_id,generation,subject_id,subject_lockout_digest)
 VALUES($1,$2,$3::text::numeric,$4,$5)`, tenant, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), user, subject.digest[:]); err != nil {
		return zero, challengeFailure(call)
	}
	revoked, err := tx.Exec(call, `UPDATE `+s.schema+`.challenges c SET state='revoked',version=c.version+1,
 terminal_at=GREATEST(pg_catalog.clock_timestamp(),c.issued_at,COALESCE(c.reserved_at,c.issued_at))
 WHERE c.tenant_id=$1 AND `+linked+` AND c.state IN('issued','reserved')`, tenant, user)
	if err != nil {
		return zero, challengeFailure(call)
	}
	erased, err := tx.Exec(call, `UPDATE `+s.schema+`.challenges c SET version=c.version+1,send_family_digest=NULL,anonymized_at=pg_catalog.clock_timestamp(),
 consumer_envelope=NULL,consumer_owner=NULL,consumer_record_requirement=NULL,consumer_subject_requirement=NULL,
 code_digest=pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.gen_random_uuid()::text||'code','UTF8')),
 scope_digest=pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.gen_random_uuid()::text||'scope','UTF8'))
 WHERE c.tenant_id=$1 AND `+linked+` AND c.anonymized_at IS NULL`, tenant, user)
	if err != nil {
		return zero, challengeFailure(call)
	}
	lockouts, err := tx.Exec(call, `DELETE FROM `+s.schema+`.lockouts WHERE tenant_id=$1 AND kind='subject' AND scope_digest=$2`, tenant, subject.digest[:])
	if err != nil {
		return zero, challengeFailure(call)
	}
	var remaining bool
	if err := tx.QueryRow(call, `SELECT EXISTS(SELECT 1 FROM `+s.schema+`.challenges c WHERE c.tenant_id=$1 AND `+linked+` AND c.anonymized_at IS NULL)
 OR EXISTS(SELECT 1 FROM `+s.schema+`.lockouts WHERE tenant_id=$1 AND kind='subject' AND scope_digest=$3)`, tenant, user, subject.digest[:]).Scan(&remaining); err != nil || remaining {
		return zero, challengeFailure(call)
	}
	// Every linked challenge is anonymized; now no origin may name the user.
	var unlinked int64
	if origins {
		deleted, err := tx.Exec(call, `DELETE FROM `+s.schema+`.user_anonymize_delivery_origins WHERE tenant_id=$1 AND user_id=$2`, tenant, user)
		if err != nil {
			return zero, challengeFailure(call)
		}
		unlinked = deleted.RowsAffected()
		if err := tx.QueryRow(call, `SELECT EXISTS(SELECT 1 FROM `+s.schema+`.user_anonymize_delivery_origins WHERE tenant_id=$1 AND user_id=$2)`, tenant, user).Scan(&remaining); err != nil || remaining {
			return zero, challengeFailure(call)
		}
	}
	status := identity.LifecycleAcknowledgementApplied
	if revoked.RowsAffected() == 0 && erased.RowsAffected() == 0 && lockouts.RowsAffected() == 0 && unlinked == 0 {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, challengeFailure(call)
	}
	now = now.UTC().Truncate(time.Microsecond)
	ack, err := s.seal(scope, admission, status, now)
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, ErrUnavailable
	}
	tag, err := tx.Exec(call, `INSERT INTO `+s.schema+`.user_anonymize_acknowledgements(tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, tenant, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), now, int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || call.Err() != nil {
		return zero, challengeFailure(call)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrOTPAnonymizationCompletionOutcomeUnknown
	}
	return OTPAnonymizationCompletionResult{State: OTPAnonymizationApplied, Acknowledgement: ack}, nil
}

// ReadUserAnonymizeOTPCompletion authenticates the recorded identity/otp
// acknowledgement for the exact scope inside the caller's transaction. The
// trusted identity owner must use the same primary, hold the original pending
// admission lock and own the transaction; this method never begins, commits,
// rolls back or retains it, erases nothing and signs nothing.
// An absent checkpoint returns kernel.ErrUserAnonymizeCompletionPending
// wrapping ErrOTPAnonymizationCompletionAbsent; it proves neither absence nor
// completion.
func (s *AnonymizedOTPCompletion) ReadUserAnonymizeOTPCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || nilOTPCompletionTx(tx) || !validOTPCompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "otp_anonymization_completion"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	ack, err := s.read(call, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}

// userAnonymizeCompletionPending marks an absent OTP checkpoint as the
// kernel's retryable kernel.ErrUserAnonymizeCompletionPending class for the
// completion source, keeping ErrOTPAnonymizationCompletionAbsent in the chain.
// Other errors pass unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, ErrOTPAnonymizationCompletionAbsent) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return err
}

func nilOTPCompletionTx(tx pgx.Tx) bool {
	if tx == nil {
		return true
	}
	v := reflect.ValueOf(tx)
	nillable := []reflect.Kind{reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice}
	return slices.Contains(nillable, v.Kind()) && v.IsNil()
}

func validOTPCompletionScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *AnonymizedOTPCompletion) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, status identity.LifecycleAcknowledgementStatus, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() {
		return zero, ErrUnavailable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: otpAnonymizationConsumerID,
		ContractVersion: s.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, ErrUnavailable
	}
	return ack, nil
}

func (s *AnonymizedOTPCompletion) read(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := tx.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM `+s.schema+`.user_anonymize_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4 AND c.retention_policy_version=$5::text::numeric`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if cause := identity.CallerCause(ctx); cause != nil {
		return zero, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrOTPAnonymizationCompletionAbsent
	}
	if err != nil {
		return zero, ErrUnavailable
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, s.selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() {
		return zero, ErrUnavailable
	}
	key, ok := s.keys[uint32(keyVersion)] // #nosec G115 -- keyVersion is checked to lie in 1..MaxUint32 above.
	if !ok {
		return zero, ErrUnavailable
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, ErrUnavailable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != otpAnonymizationConsumerID ||
		r.ContractVersion != s.selection.Contract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		(r.Status != identity.LifecycleAcknowledgementApplied && r.Status != identity.LifecycleAcknowledgementNotApplicable) ||
		r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() { // #nosec G115 -- checked above.
		return zero, ErrUnavailable
	}
	return ack, nil
}

// UserAnonymizeOTPConsumerRoute is the consuming operation identity a
// pending consumer is routed by: the feature owner, the operation (the
// journal purpose) and the record and subject requirements its reserved
// challenge retains, and the schema its journal claim retains. Operations
// that differ only by schema, such as the MFA OTP enrollment confirmation,
// step-up and replacement, are distinct routes.
type UserAnonymizeOTPConsumerRoute struct {
	Owner       string
	OperationID string
	Schema      string
	// SchemaVersion keeps two versions of one schema on distinct routes, so a
	// recoverer for one never receives a command claimed under the other.
	SchemaVersion uint32
	Record        identity.FeatureRecordRequirement
	Subject       identity.FeatureSubjectRequirement
}

// UserAnonymizeOTPConsumerRouteOf projects a feature operation onto the
// identity its pending consumers are routed by.
func UserAnonymizeOTPConsumerRouteOf(op identity.FeatureOperation) UserAnonymizeOTPConsumerRoute {
	return UserAnonymizeOTPConsumerRoute{Owner: op.Owner, OperationID: string(op.OperationID), Schema: op.SchemaID, SchemaVersion: op.SchemaVersion, Record: op.RecordRequirement, Subject: op.SubjectRequirement}
}

// UserAnonymizeOTPConsumerClaimError names a pending consuming command whose
// journal claim is missing, retired, undecodable or disagrees with the
// reserved challenge, so it can't be routed to a recoverer. The user's OTP
// anonymization stays incomplete until that claim is repaired; a worker must
// report it, not retry it as a transient failure. It is a ForbiddenError.
type UserAnonymizeOTPConsumerClaimError struct{ CommandID identity.CommandID }

func (e UserAnonymizeOTPConsumerClaimError) Error() string {
	return "otp: pending consumer " + string(e.CommandID) + " has an unroutable journal claim"
}

// Unwrap keeps the definite refusal class.
func (UserAnonymizeOTPConsumerClaimError) Unwrap() error { return identity.ForbiddenError{} }

// UserAnonymizePendingConsumer names one pending consuming command and the
// route whose recoverer must settle it.
type UserAnonymizePendingConsumer struct {
	CommandID identity.CommandID
	Route     UserAnonymizeOTPConsumerRoute
}

// ReadUserAnonymizePendingConsumers lists, oldest first and at most limit
// (1..16), the consuming commands still pending on the anonymized user's
// reserved challenges, inside the caller's transaction. The worker settles
// each through the UserAnonymizeOTPConsumerRecoverer owning its route.
func (s *AnonymizedOTPCompletion) ReadUserAnonymizePendingConsumers(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) ([]UserAnonymizePendingConsumer, error) {
	if s == nil || s.pool == nil || s.operationOf == nil || nilOTPCompletionTx(tx) || !validOTPCompletionScope(ctx, scope) || limit < 1 || limit > 16 {
		return nil, identity.InvalidInputError{Field: "otp_anonymization_pending_consumers"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	linked, _, err := s.userChallenges(call, tx, "$1", "$2")
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(call, `SELECT c.consumer_command_id,c.consumer_purpose,c.consumer_owner,c.consumer_record_requirement,c.consumer_subject_requirement FROM `+s.schema+`.challenges c JOIN identity.commands j
  ON (j.tenant_id,j.command_id,j.purpose)=(c.tenant_id,c.consumer_command_id,c.consumer_purpose)
  WHERE c.tenant_id=$1 AND `+linked+` AND c.state='reserved' AND j.state='pending'
  ORDER BY c.reserved_at,c.challenge_id LIMIT $3`, string(scope.TenantID), string(scope.UserID), limit)
	if err != nil {
		return nil, challengeFailure(call)
	}
	defer rows.Close()
	var out []UserAnonymizePendingConsumer
	for rows.Next() {
		var key []byte
		var operation string
		var owner *string
		var record, subject *int16
		if err := rows.Scan(&key, &operation, &owner, &record, &subject); err != nil || len(key) != 16 || owner == nil || record == nil || subject == nil {
			rows.Close()
			return nil, ErrUnavailable
		}
		out = append(out, UserAnonymizePendingConsumer{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(key)), Route: UserAnonymizeOTPConsumerRoute{
			Owner: *owner, OperationID: operation, Record: identity.FeatureRecordRequirement(*record), Subject: identity.FeatureSubjectRequirement(*subject)}})
	}
	rows.Close()
	if rows.Err() != nil || call.Err() != nil {
		return nil, challengeFailure(call)
	}
	// The challenge retains no schema; the journal claim does. Take it from
	// there, and require the claim to agree with everything the row retains.
	for i := range out {
		op, err := s.operationOf(call, tx, out[i].CommandID)
		var forbidden identity.ForbiddenError
		if errors.As(err, &forbidden) {
			return nil, UserAnonymizeOTPConsumerClaimError{CommandID: out[i].CommandID}
		}
		if err != nil {
			return nil, err
		}
		claimed := UserAnonymizeOTPConsumerRoute{Owner: op.Owner, OperationID: string(op.OperationID), Record: op.RecordRequirement, Subject: op.SubjectRequirement}
		if claimed != out[i].Route {
			return nil, UserAnonymizeOTPConsumerClaimError{CommandID: out[i].CommandID}
		}
		out[i].Route.Schema, out[i].Route.SchemaVersion = op.SchemaID, op.SchemaVersion
	}
	return out, nil
}

// LockUserAnonymizeOTPConsumer implements postgres.UserAnonymizeOTPConsumerOwner:
// it locks the one challenge original reserved and confirms it is the scope
// user's, by its subject or by a delivery origin naming the user, so the
// binding holds until the caller's transaction ends.
// A challenge already settled by that command is accepted too, so a repeat
// recovery returns the stored terminal receipt.
func (s *AnonymizedOTPCompletion) LockUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (string, error) {
	if s == nil || s.pool == nil || nilOTPCompletionTx(tx) || !validOTPCompletionScope(ctx, scope) {
		return "", identity.InvalidInputError{Field: "otp_anonymization_consumer"}
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(key) != 16 {
		return "", identity.InvalidInputError{Field: "otp_anonymization_consumer"}
	}
	linked, _, err := s.userChallenges(ctx, tx, "$1", "$3")
	if err != nil {
		return "", err
	}
	var challenge string
	err = tx.QueryRow(ctx, `SELECT c.challenge_id FROM `+s.schema+`.challenges c
 WHERE c.tenant_id=$1 AND c.consumer_command_id=$2 AND `+linked+` AND c.state IN('reserved','released','revoked','finalized') FOR UPDATE`, string(scope.TenantID), key, string(scope.UserID)).Scan(&challenge)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return "", identity.ForbiddenError{}
	}
	if err != nil {
		return "", challengeFailure(ctx)
	}
	return challenge, nil
}

// userChallenges returns the predicate, over alias c, selecting the user's
// challenges: those of its subject and, where delivery origins are installed,
// those an origin links to the user while the challenge has no subject of its
// own (anonymous sign-in). tenant and user name the query's parameters.
func (s *AnonymizedOTPCompletion) userChallenges(ctx context.Context, tx pgx.Tx, tenant, user string) (string, bool, error) {
	var origins bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, s.schema+".user_anonymize_delivery_origins").Scan(&origins); err != nil {
		return "", false, challengeFailure(ctx)
	}
	if !origins {
		return "c.subject_id=" + user, false, nil
	}
	return "(c.subject_id=" + user + " OR (c.subject_id='' AND c.challenge_id IN(SELECT o.challenge_id FROM " + s.schema + ".user_anonymize_delivery_origins o WHERE o.tenant_id=" + tenant + " AND o.user_id=" + user + ")))", true, nil
}

// The completion is the owner the kernel recovery confirms challenges with.
var _ kernel.UserAnonymizeOTPConsumerOwner = (*AnonymizedOTPCompletion)(nil)
