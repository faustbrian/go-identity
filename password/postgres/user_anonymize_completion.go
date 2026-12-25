package passwordpostgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const passwordAnonymizationConsumerID = "identity/password"

// ErrPasswordAnonymizationCompletionOutcomeUnknown means the primary did not
// acknowledge the checkpoint commit. Query Status or retry the exact scope.
var ErrPasswordAnonymizationCompletionOutcomeUnknown = errors.New("password/postgres: anonymization completion outcome unknown")

// ErrPasswordAnonymizationCheckpointAbsent means no acknowledgement exists for
// the exact scope. It is not evidence that Password data is drained.
var ErrPasswordAnonymizationCheckpointAbsent = errors.New("password/postgres: anonymization checkpoint absent")

// PasswordAnonymizationCompletionState describes the Password consumer only.
type PasswordAnonymizationCompletionState string

const (
	// PasswordAnonymizationApplied carries the committed sealed checkpoint.
	PasswordAnonymizationApplied PasswordAnonymizationCompletionState = "applied"
	// PasswordAnonymizationRemaining leaves the admitted generation pending.
	PasswordAnonymizationRemaining PasswordAnonymizationCompletionState = "remaining"
	// PasswordAnonymizationHeld leaves the generation pending and reads no payload.
	PasswordAnonymizationHeld PasswordAnonymizationCompletionState = "retained-under-hold"
)

// PasswordAnonymizationRemainingReason explains a Remaining result that no
// eraser for this user can resolve. Empty means the user's own data remains.
type PasswordAnonymizationRemainingReason string

const (
	// PasswordAnonymizationHistoricalCodecMissing means the tenant retains
	// phone reset inputs sealed before recipient provenance and no
	// HistoricalPhoneResetInputs codec is configured to attribute them.
	PasswordAnonymizationHistoricalCodecMissing PasswordAnonymizationRemainingReason = "historical-codec-missing"
	// PasswordAnonymizationHistoricalBacklog means the tenant retains more
	// unattributed phone reset inputs than one bounded page; completion waits
	// for historical retirement to drain them.
	PasswordAnonymizationHistoricalBacklog PasswordAnonymizationRemainingReason = "historical-backlog"
	// PasswordAnonymizationUnattributedPreparation means the tenant retains
	// preparation of a reset, phone reset, email-OTP reset completion or
	// admin password set that did not commit. Nothing ties it to a
	// recipient yet, so no completion in the tenant may clear over it.
	PasswordAnonymizationUnattributedPreparation PasswordAnonymizationRemainingReason = "unattributed-preparation"
)

// PasswordAnonymizationCompletionResult is not authority to terminalize a user.
type PasswordAnonymizationCompletionResult struct {
	State           PasswordAnonymizationCompletionState
	Reason          PasswordAnonymizationRemainingReason
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// PasswordAnonymizationCompletionConfiguration is trusted composition input.
// RetainedKeys contains only this consumer's independent evidence keys; keep
// earlier versions while their acknowledgements are readable.
//
// HistoricalPhoneResetInputs authenticates phone reset inputs sealed before
// recipient provenance; it must use the issuing service's immutable request
// profile, namespace and retained envelope keys. Without it, any such input
// retained in the tenant leaves every completion Remaining with reason
// historical-codec-missing, since SQL cannot attribute it. With it,
// completion inspects one page of 64; more unattributed history leaves
// completion Remaining with reason historical-backlog until historical
// retirement drains it.
type PasswordAnonymizationCompletionConfiguration struct {
	Repository                 Config
	ConsumerContract           kernel.StatusConsumerContract
	RetentionPolicyVersion     uint64
	CurrentKeyVersion          uint32
	RetainedKeys               map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	HistoricalPhoneResetInputs *PhonePasswordResetRequestService
}

// AnonymizedPasswordCompletion borrows one configured primary, starts no
// background work, and serializes completion on the original admission locks.
type AnonymizedPasswordCompletion struct {
	repository        *Repository
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	historical        *PhonePasswordResetRequestService
}

// NewAnonymizedPasswordCompletion copies the trusted consumer contract and
// evidence keys without I/O. Before use, install the completion migration, the
// native Password material histories and their origin indexes, and the kernel
// password-change input observation histories.
func NewAnonymizedPasswordCompletion(pool *database.Pool, config PasswordAnonymizationCompletionConfiguration) (*AnonymizedPasswordCompletion, error) {
	invalid := identity.InvalidInputError{Field: "password_anonymization_completion"}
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
	return &AnonymizedPasswordCompletion{repository: repository, currentKeyVersion: config.CurrentKeyVersion, keys: keys, historical: config.HistoricalPhoneResetInputs,
		selection: kernel.UserAnonymizeConsumerSelection{ID: passwordAnonymizationConsumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion}}, nil
}

// Complete records the first and only Password checkpoint for an exact
// admitted generation once no native or kernel-owned Password payload for the
// user remains. It never trusts a previous worker's drained count. An existing
// checkpoint is returned first, even under a later hold; otherwise a hold or
// remaining data leaves the scope pending.
func (s *AnonymizedPasswordCompletion) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (PasswordAnonymizationCompletionResult, error) {
	var zero PasswordAnonymizationCompletionResult
	if s == nil || s.repository == nil || !validPasswordCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "password_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	tx, err := s.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readerFailure(call)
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
	// A committed checkpoint is the answer even under a hold placed after it:
	// reading it touches no Password payload, and the hold only defers work.
	prior, err := s.read(call, tx, scope)
	if err == nil {
		return PasswordAnonymizationCompletionResult{State: PasswordAnonymizationApplied, Acknowledgement: prior}, nil
	}
	if !errors.Is(err, ErrPasswordAnonymizationCheckpointAbsent) {
		return zero, err
	}
	if admission.Held {
		if err := call.Err(); err != nil {
			return zero, err
		}
		return PasswordAnonymizationCompletionResult{State: PasswordAnonymizationHeld}, nil
	}
	state, reason, err := s.residue(call, tx, scope)
	if err != nil {
		return zero, err
	}
	if state != PasswordAnonymizationApplied {
		return PasswordAnonymizationCompletionResult{State: state, Reason: reason}, nil
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readerFailure(call)
	}
	ack, err := s.seal(scope, admission, now.UTC())
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, `INSERT INTO identity_password.user_anonymize_acknowledgements
 (tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || call.Err() != nil {
		return zero, readerFailure(call)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.UnavailableError{}
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrPasswordAnonymizationCompletionOutcomeUnknown
	}
	return PasswordAnonymizationCompletionResult{State: PasswordAnonymizationApplied, Acknowledgement: ack}, nil
}

// residue returns Applied only when every native and kernel Password family
// for the user is clear; Held or Remaining otherwise.
func (s *AnonymizedPasswordCompletion) residue(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (PasswordAnonymizationCompletionState, PasswordAnonymizationRemainingReason, error) {
	native, err := s.repository.observeUserAnonymizeNativeMaterial(ctx, tx, scope, UserAnonymizeMaterialSelection{Contract: s.selection.Contract, RetentionPolicyVersion: s.selection.RetentionPolicyVersion})
	if err != nil {
		return "", "", err
	}
	switch native {
	case userAnonymizeNativeMaterialHeld:
		return PasswordAnonymizationHeld, "", nil
	case userAnonymizeNativeMaterialRemaining:
		return PasswordAnonymizationRemaining, "", nil
	case userAnonymizeNativeMaterialClear:
	default:
		return "", "", identity.UnavailableError{}
	}
	observed, err := kernel.ObserveUserAnonymizePasswordKernelResidue(ctx, tx, scope, s.selection)
	if err != nil {
		return "", "", err
	}
	switch observed.Observation {
	case kernel.UserAnonymizePasswordKernelHeld:
		return PasswordAnonymizationHeld, "", nil
	case kernel.UserAnonymizePasswordKernelRemaining:
		return PasswordAnonymizationRemaining, "", nil
	case kernel.UserAnonymizePasswordKernelClear:
	default:
		return "", "", identity.UnavailableError{}
	}
	if observed.Unattributed {
		return PasswordAnonymizationRemaining, PasswordAnonymizationUnattributedPreparation, nil
	}
	if !observed.Historical {
		return PasswordAnonymizationApplied, "", nil
	}
	if s.historical == nil {
		return PasswordAnonymizationRemaining, PasswordAnonymizationHistoricalCodecMissing, nil
	}
	selection := kernel.UserAnonymizePhoneResetRequestInputSelection{Contract: s.selection.Contract, RetentionPolicyVersion: s.selection.RetentionPolicyVersion}
	// One bounded page under the admission locks. A tenant with more
	// unattributed history stays Remaining until historical retirement
	// drains it, so a large tenant cannot hold every completion past its
	// deadline.
	page, err := s.historical.ObserveHistoricalResetRequestInputs(ctx, tx, scope, selection, kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor{}, passwordCompletionHistoricalPage)
	if err != nil {
		return "", "", err
	}
	switch {
	case page.Held:
		return PasswordAnonymizationHeld, "", nil
	case len(page.Originals) != 0:
		return PasswordAnonymizationRemaining, "", nil
	case page.More:
		return PasswordAnonymizationRemaining, PasswordAnonymizationHistoricalBacklog, nil
	default:
		return PasswordAnonymizationApplied, "", nil
	}
}

const passwordCompletionHistoricalPage = 64

// Status returns authenticated historical evidence for the original scope;
// ErrPasswordAnonymizationCheckpointAbsent does not imply the consumer is
// drained. No current lifecycle authority is inferred from this observation.
func (s *AnonymizedPasswordCompletion) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.repository == nil || !validPasswordCompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "password_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return s.read(call, s.repository.pool.Raw(), scope)
}

// ReadUserAnonymizePasswordCompletion is the kernel application's trusted
// same-primary completion source. It authenticates the already durable
// checkpoint inside the borrowed transaction and never signs, erases or closes.
func (s *AnonymizedPasswordCompletion) ReadUserAnonymizePasswordCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.repository == nil || nilPasswordCompletionTx(tx) || !validPasswordCompletionScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "password_anonymization_completion_scope"}
	}
	ack, err := s.read(ctx, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}

func validPasswordCompletionScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *AnonymizedPasswordCompletion) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: passwordAnonymizationConsumerID,
		ContractVersion: s.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

type passwordCompletionReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type storedPasswordAnonymizationCheckpoint struct {
	wire, contractFingerprint []byte
	occurred                  time.Time
	event                     string
	eventSchema               int32
	contractVersion           int64
	keyVersion                int64
}

func (s *AnonymizedPasswordCompletion) read(ctx context.Context, reader passwordCompletionReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var row storedPasswordAnonymizationCheckpoint
	err := reader.QueryRow(ctx, passwordAnonymizationCheckpointSQL,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&row.wire, &row.occurred, &row.keyVersion, &row.event, &row.eventSchema, &row.contractVersion, &row.contractFingerprint)
	if identity.CallerCause(ctx) != nil {
		return identity.LifecycleAcknowledgementV1{}, identity.CallerCause(ctx)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, ErrPasswordAnonymizationCheckpointAbsent
	}
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, password.ErrPasswordWork
	}
	return s.verify(scope, row)
}

const passwordAnonymizationCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_password.user_anonymize_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/password'`

func (s *AnonymizedPasswordCompletion) verify(scope kernel.UserAnonymizeCascadeScope, row storedPasswordAnonymizationCheckpoint) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if row.keyVersion <= 0 || row.keyVersion > math.MaxUint32 || row.eventSchema != 1 || row.contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(row.contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || row.occurred.IsZero() || row.occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(row.keyVersion)] // #nosec G115 -- keyVersion is checked to be within 1..MaxUint32 above.
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(row.wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != passwordAnonymizationConsumerID ||
		r.ContractVersion != s.selection.Contract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != row.event || r.EventSchemaMajor != uint16(row.eventSchema) || r.EventSchemaMinor != 0 || // #nosec G115 -- eventSchema is checked to equal 1 above.
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(row.keyVersion) || r.OccurredAtMicroseconds != row.occurred.UnixMicro() { // #nosec G115 -- checked above.
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
