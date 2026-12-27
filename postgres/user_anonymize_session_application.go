package postgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedSessionConsumer = "identity/session"

// ErrUserAnonymizeSessionApplicationAbsent is an exact historical absence of
// the owner's application. It says nothing about whether session cleanup ran.
var ErrUserAnonymizeSessionApplicationAbsent = errors.New("identity/postgres: session anonymization application absent")

// ErrUserAnonymizeSessionApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeSessionApplicationOutcomeUnknown = errors.New("identity/postgres: session anonymization application outcome unknown")

// UserAnonymizeSessionCompletionSource is a trusted same-primary native store.
// It must authenticate the original durable checkpoint inside the supplied
// transaction, which it does not own, and must not perform an external effect.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeSessionCompletionSource interface {
	ReadUserAnonymizeSessionCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeSessionApplicationConfig pins the original consumer and retention
// contracts to the selected native session checkpoint store.
type UserAnonymizeSessionApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeSessionCompletionSource
}

// AppliedUserAnonymizeSession describes the owner's recorded application of one
// original session consumer acknowledgement. It is not an account terminal receipt.
type AppliedUserAnonymizeSession struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeSessionApplication settles only the PostgreSQL session owner.
type UserAnonymizeSessionApplication struct {
	pool       *database.Pool
	selection  UserAnonymizeConsumerSelection
	maximum    time.Duration
	completion func(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// NewUserAnonymizeSessionApplication selects one explicit trusted completion
// source without I/O. Install the owner application migration before use.
func NewUserAnonymizeSessionApplication(pool *database.Pool, config UserAnonymizeSessionApplicationConfig) (*UserAnonymizeSessionApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_session_application"}
	}
	return newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedSessionConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeSessionCompletion)
}

func newUserAnonymizeSessionApplication(pool *database.Pool, selection UserAnonymizeConsumerSelection, maximum time.Duration,
	completion func(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error),
) (*UserAnonymizeSessionApplication, error) {
	if pool == nil || pool.Raw() == nil || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) ||
		selection.RetentionPolicyVersion == 0 || maximum <= 0 || maximum > time.Minute || completion == nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_session_application"}
	}
	return &UserAnonymizeSessionApplication{
		pool: pool, maximum: maximum, completion: completion, selection: selection,
	}, nil
}

// Apply records one authenticated, already-durable acknowledgement under the
// original identity admission locks. The caller must be trusted dispatch for
// that exact user and generation. A hold prevents erasure in the session
// source; applying its previously committed receipt is not an erasure. This
// does not update the account, apply a Valkey acknowledgement or waive work.
func (s *UserAnonymizeSessionApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, error) {
	return s.apply(ctx, scope, userAnonymizeAppliedSessionConsumer)
}

func (s *UserAnonymizeSessionApplication) apply(ctx context.Context, scope UserAnonymizeCascadeScope, consumer string) (AppliedUserAnonymizeSession, error) {
	var zero AppliedUserAnonymizeSession
	if s == nil || s.pool == nil || s.selection.ID != consumer || !validSessionApplicationScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "user_anonymize_session_application_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximum)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if errors.As(err, new(identity.ConflictError)) {
		// A settled generation admits no new application, but committed is
		// final: an exact retry replays the recorded application.
		if replay, ok, replayErr := s.settledReplay(call, tx, scope); replayErr != nil {
			return zero, replayErr
		} else if ok {
			return replay, nil
		}
	}
	if err != nil {
		return zero, err
	}
	ack, err := s.completion(call, tx, scope)
	if err != nil {
		return zero, err
	}
	insert := insertUserAnonymizeSessionApplicationSQL
	var accepted bool
	switch consumer {
	case userAnonymizeAppliedSessionConsumer:
		accepted = validSessionApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedSessionCacheConsumer:
		insert = insertUserAnonymizeSessionCacheApplicationSQL
		accepted = validSessionCacheApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedLocaleConsumer:
		insert = insertUserAnonymizeLocaleApplicationSQL
		accepted = validUserAnonymizeLocaleApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedMFAConsumer:
		insert = insertUserAnonymizeMFAApplicationSQL
		accepted = validUserAnonymizeMFAApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedEmailConsumer:
		insert = insertUserAnonymizeEmailApplicationSQL
		accepted = validUserAnonymizeEmailApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedPhoneConsumer:
		insert = insertUserAnonymizePhoneApplicationSQL
		accepted = validUserAnonymizePhoneApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedOTPConsumer:
		insert = insertUserAnonymizeOTPApplicationSQL
		accepted = validUserAnonymizeOTPApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedPasswordConsumer:
		insert = insertUserAnonymizePasswordApplicationSQL
		accepted = validUserAnonymizePasswordApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedOAuthConsumer:
		insert = insertUserAnonymizeOAuthApplicationSQL
		accepted = validUserAnonymizeOAuthApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedOneTapConsumer:
		insert = insertUserAnonymizeOneTapApplicationSQL
		accepted = validUserAnonymizeOneTapApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedOAuthProxyConsumer:
		insert = insertUserAnonymizeOAuthProxyApplicationSQL
		accepted = validUserAnonymizeOAuthProxyApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedCapabilityConsumer:
		insert = insertUserAnonymizeCapabilityApplicationSQL
		accepted = validUserAnonymizeCapabilityApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedSSOConsumer:
		insert = insertUserAnonymizeSSOApplicationSQL
		accepted = validUserAnonymizeSSOApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedWebAuthnConsumer:
		insert = insertUserAnonymizeWebAuthnApplicationSQL
		accepted = validUserAnonymizeWebAuthnApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedPasskeyConsumer:
		insert = insertUserAnonymizePasskeyApplicationSQL
		accepted = validUserAnonymizePasskeyApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedDeliveryConsumer:
		insert = insertUserAnonymizeDeliveryApplicationSQL
		accepted = validUserAnonymizeDeliveryApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedAPIKeyConsumer:
		insert = insertUserAnonymizeAPIKeyApplicationSQL
		accepted = validUserAnonymizeAPIKeyApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedAPIKeyCacheConsumer:
		insert = insertUserAnonymizeAPIKeyCacheApplicationSQL
		accepted = validUserAnonymizeAPIKeyCacheApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedImpersonationConsumer:
		insert = insertUserAnonymizeImpersonationApplicationSQL
		accepted = validUserAnonymizeImpersonationApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedOAuthServerConsumer:
		insert = insertUserAnonymizeOAuthServerApplicationSQL
		accepted = validUserAnonymizeOAuthServerApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version, consumer)
	case userAnonymizeAppliedOIDCConsumer:
		insert = insertUserAnonymizeOIDCApplicationSQL
		accepted = validUserAnonymizeOAuthServerApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version, consumer)
	case userAnonymizeAppliedRiskConsumer:
		insert = insertUserAnonymizeRiskApplicationSQL
		accepted = validUserAnonymizeRiskApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAuthorizationConsumer:
		insert = insertUserAnonymizeAuthorizationApplicationSQL
		accepted = validUserAnonymizeAuthorizationApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAuthorizationCacheConsumer:
		insert = insertUserAnonymizeAuthorizationCacheApplicationSQL
		accepted = validUserAnonymizeAuthorizationCacheApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	case userAnonymizeAppliedAuditConsumer:
		insert = insertUserAnonymizeAuditApplicationSQL
		accepted = validUserAnonymizeAuditApplicationAcknowledgement(ack, scope, admission, s.selection.Contract.Version)
	default:
		return zero, identity.InvalidInputError{Field: "user_anonymize_application_consumer"}
	}
	if !accepted {
		return zero, identity.ConflictError{}
	}
	proof := ack.Record()
	prior, err := s.read(call, tx, scope)
	if err == nil {
		if prior.AcknowledgementDigest != proof.Digest || prior.EvidenceKeyVersion != proof.EvidenceKeyVersion {
			return zero, identity.ConflictError{}
		}
		return prior, nil
	}
	if !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return zero, err
	}
	var appliedAt time.Time
	if err := tx.QueryRow(call, insert,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), proof.Digest[:], int64(proof.EvidenceKeyVersion)).Scan(&appliedAt); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !postgresExactTime(appliedAt) {
		return zero, identity.UnavailableError{}
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrUserAnonymizeSessionApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeSession{AcknowledgementDigest: proof.Digest, EvidenceKeyVersion: proof.EvidenceKeyVersion, AppliedAt: appliedAt.UTC()}, nil
}

// settledReplay answers an exact retry after settlement with the recorded
// application. It needs a settled generation of this user, a recorded
// application of this consumer, and the source's acknowledgement matching
// it exactly; a different acknowledgement is ConflictError. Anything else
// reports no replay, so the admission's own error stands.
func (s *UserAnonymizeSessionApplication) settledReplay(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, bool, error) {
	var settled bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND user_id=$4 AND state IN ('anonymized','anonymized-held'))`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID)).Scan(&settled)
	if err != nil {
		return AppliedUserAnonymizeSession{}, false, readFailure(ctx, err)
	}
	if !settled {
		return AppliedUserAnonymizeSession{}, false, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeSession{}, false, nil
	}
	if err != nil {
		return AppliedUserAnonymizeSession{}, false, err
	}
	ack, err := s.completion(ctx, tx, scope)
	if err != nil {
		return AppliedUserAnonymizeSession{}, false, err
	}
	proof := ack.Record()
	if prior.AcknowledgementDigest != proof.Digest || prior.EvidenceKeyVersion != proof.EvidenceKeyVersion {
		return AppliedUserAnonymizeSession{}, false, identity.ConflictError{}
	}
	return prior, true, nil
}

// Status returns the owner's exact retained application for trusted dispatch.
// It is historical and does not read current authority or invoke the source.
func (s *UserAnonymizeSessionApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, error) {
	return s.status(ctx, scope, userAnonymizeAppliedSessionConsumer)
}

func (s *UserAnonymizeSessionApplication) status(ctx context.Context, scope UserAnonymizeCascadeScope, consumer string) (AppliedUserAnonymizeSession, error) {
	if s == nil || s.pool == nil || s.selection.ID != consumer || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeSession{}, identity.InvalidInputError{Field: "user_anonymize_session_application_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximum)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

const insertUserAnonymizeSessionApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSessionConsumer + insertAnonymizeSessionApplicationSuffix

const insertAnonymizeSessionApplicationPrefix = `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 VALUES($1,$2,$3::text::numeric,'`
const insertAnonymizeSessionApplicationSuffix = `',$4,$5,pg_catalog.clock_timestamp()) RETURNING applied_at`

const readUserAnonymizeSessionApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSessionConsumer + readAnonymizeSessionApplicationSuffix

const readAnonymizeSessionApplicationPrefix = `SELECT a.acknowledgement_digest,a.evidence_key_version,a.applied_at
 FROM identity.user_anonymize_consumer_applications a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric
 AND a.consumer_id='`
const readAnonymizeSessionApplicationSuffix = `' AND c.user_id=$4 AND c.retention_policy_version=$5::text::numeric
 AND m.contract_version=$6 AND m.contract_fingerprint=$7`

type sessionApplicationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeSessionApplication) read(ctx context.Context, reader sessionApplicationReader, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, error) {
	var result AppliedUserAnonymizeSession
	var digest []byte
	var stored *int64
	query, err := userAnonymizeApplicationReadSQL(s.selection.ID)
	if err != nil {
		return AppliedUserAnonymizeSession{}, err
	}
	err = reader.QueryRow(ctx, query, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10), int64(s.selection.Contract.Version), s.selection.Contract.Fingerprint[:]).Scan(&digest, &stored, &result.AppliedAt)
	if ctx.Err() == nil && errors.Is(err, pgx.ErrNoRows) {
		return AppliedUserAnonymizeSession{}, ErrUserAnonymizeSessionApplicationAbsent
	}
	if err != nil || ctx.Err() != nil {
		return AppliedUserAnonymizeSession{}, readFailure(ctx, err)
	}
	// Settlement closed this consumer as never composed: its row carries no
	// acknowledgement, and no owner application can be recorded over it.
	if stored == nil && digest == nil {
		return AppliedUserAnonymizeSession{}, ErrUserAnonymizeConsumerNeverComposed
	}
	var version int64
	if stored != nil {
		version = *stored
	}
	if len(digest) != len(result.AcknowledgementDigest) || version <= 0 || version > math.MaxUint32 || !postgresExactTime(result.AppliedAt) {
		return AppliedUserAnonymizeSession{}, identity.UnavailableError{}
	}
	copy(result.AcknowledgementDigest[:], digest)
	if result.AcknowledgementDigest == ([32]byte{}) {
		return AppliedUserAnonymizeSession{}, identity.UnavailableError{}
	}
	result.EvidenceKeyVersion, result.AppliedAt = uint32(version), result.AppliedAt.UTC()
	return result, nil
}

func validSessionApplicationScope(ctx context.Context, scope UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func validSessionApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	return validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedSessionConsumer) &&
		ack.Record().CheckpointVersion == 1 && ack.Record().MutationVersion == 1
}

func validUserAnonymizeApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32, consumer string) bool {
	return matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, consumer) &&
		ack.Record().Status == identity.LifecycleAcknowledgementApplied
}

func matchingUserAnonymizeApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32, consumer string) bool {
	if !ack.Valid() || admission.EventSchemaVersion != 1 || contractVersion == 0 {
		return false
	}
	r := ack.Record()
	return r.CascadeID == scope.CascadeID && r.Generation == scope.Generation && r.ConsumerID == consumer &&
		r.ContractVersion == contractVersion && r.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 && r.EventID == admission.EventID &&
		r.EventSchemaMajor == admission.EventSchemaVersion && r.EventSchemaMinor == 0 &&
		r.LimitationCode == "" && r.EvidenceKeyVersion != 0 && r.Digest != ([32]byte{})
}

// userAnonymizeApplicationReadSQL selects the owner-application read of one
// wired consumer. Any other consumer is refused, never read as the session.
func userAnonymizeApplicationReadSQL(consumer string) (string, error) {
	switch consumer {
	case userAnonymizeAppliedSessionConsumer:
		return readUserAnonymizeSessionApplicationSQL, nil
	case userAnonymizeAppliedSessionCacheConsumer:
		return readUserAnonymizeSessionCacheApplicationSQL, nil
	case userAnonymizeAppliedLocaleConsumer:
		return readUserAnonymizeLocaleApplicationSQL, nil
	case userAnonymizeAppliedMFAConsumer:
		return readUserAnonymizeMFAApplicationSQL, nil
	case userAnonymizeAppliedEmailConsumer:
		return readUserAnonymizeEmailApplicationSQL, nil
	case userAnonymizeAppliedPhoneConsumer:
		return readUserAnonymizePhoneApplicationSQL, nil
	case userAnonymizeAppliedOTPConsumer:
		return readUserAnonymizeOTPApplicationSQL, nil
	case userAnonymizeAppliedPasswordConsumer:
		return readUserAnonymizePasswordApplicationSQL, nil
	case userAnonymizeAppliedOAuthConsumer:
		return readUserAnonymizeOAuthApplicationSQL, nil
	case userAnonymizeAppliedOneTapConsumer:
		return readUserAnonymizeOneTapApplicationSQL, nil
	case userAnonymizeAppliedOAuthProxyConsumer:
		return readUserAnonymizeOAuthProxyApplicationSQL, nil
	case userAnonymizeAppliedCapabilityConsumer:
		return readUserAnonymizeCapabilityApplicationSQL, nil
	case userAnonymizeAppliedSSOConsumer:
		return readUserAnonymizeSSOApplicationSQL, nil
	case userAnonymizeAppliedWebAuthnConsumer:
		return readUserAnonymizeWebAuthnApplicationSQL, nil
	case userAnonymizeAppliedPasskeyConsumer:
		return readUserAnonymizePasskeyApplicationSQL, nil
	case userAnonymizeAppliedDeliveryConsumer:
		return readUserAnonymizeDeliveryApplicationSQL, nil
	case userAnonymizeAppliedAPIKeyConsumer:
		return readUserAnonymizeAPIKeyApplicationSQL, nil
	case userAnonymizeAppliedAPIKeyCacheConsumer:
		return readUserAnonymizeAPIKeyCacheApplicationSQL, nil
	case userAnonymizeAppliedImpersonationConsumer:
		return readUserAnonymizeImpersonationApplicationSQL, nil
	case userAnonymizeAppliedOAuthServerConsumer:
		return readUserAnonymizeOAuthServerApplicationSQL, nil
	case userAnonymizeAppliedOIDCConsumer:
		return readUserAnonymizeOIDCApplicationSQL, nil
	case userAnonymizeAppliedRiskConsumer:
		return readUserAnonymizeRiskApplicationSQL, nil
	case userAnonymizeAuthorizationConsumer:
		return readUserAnonymizeAuthorizationApplicationSQL, nil
	case userAnonymizeAuthorizationCacheConsumer:
		return readUserAnonymizeAuthorizationCacheApplicationSQL, nil
	case userAnonymizeAppliedAuditConsumer:
		return readUserAnonymizeAuditApplicationSQL, nil
	}
	return "", identity.InvalidInputError{Field: "user_anonymize_application_consumer"}
}
