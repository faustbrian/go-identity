package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	authorityv5 "github.com/faustbrian/go-authorization/v5/postgres"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	userAnonymizeAuthorizationConsumer      = "authorization"
	userAnonymizeAuthorizationCacheConsumer = "authorization/valkey"
)

// ErrUserAnonymizeAuthorizationOutcomeUnknown means the primary did not
// confirm a commit. Retry the exact scope; every step is idempotent.
var ErrUserAnonymizeAuthorizationOutcomeUnknown = errors.New("identity/postgres: authorization anonymization outcome unknown")

// UserAnonymizeAuthorizationConfig is trusted composition input.
// ConsumerContract and CacheConsumerContract are the frozen contracts of the
// authorization and authorization/valkey consumers. RetainedKeys holds the
// acknowledgement evidence keys; keep earlier versions while their
// acknowledgements are read.
type UserAnonymizeAuthorizationConfig struct {
	ConsumerContract       StatusConsumerContract
	CacheConsumerContract  StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (UserAnonymizeAuthorizationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.UserAnonymizeAuthorizationConfig(redacted)")
}

// UserAnonymizeAuthorization is the authorization and authorization/valkey
// user anonymization consumer. Erase deletes, in one transaction under the
// admission locks, the user's role assignment, the role-set command evidence
// whose subject is the user, and the user's authority epoch in every policy
// namespace of the tenant. Afterwards every authority read denies and every
// advance conflicts; the anonymized user is never initialized again. Role-set
// evidence where the user was only the acting administrator is other
// subjects' history and stays. It borrows the configured primary and starts
// no background work.
type UserAnonymizeAuthorization struct {
	pool      *database.Pool
	duration  time.Duration
	current   uint32
	selection UserAnonymizeConsumerSelection
	cache     UserAnonymizeConsumerSelection
	keys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// NewUserAnonymizeAuthorization validates composition without I/O. Install
// UserAnonymizeAuthorizationMigrationSource and the authority subject index.
func NewUserAnonymizeAuthorization(pool *database.Pool, c UserAnonymizeAuthorizationConfig) (*UserAnonymizeAuthorization, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_authorization"}
	if pool == nil || pool.Raw() == nil || c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) ||
		c.CacheConsumerContract.Version == 0 || c.CacheConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 ||
		c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || c.CurrentKeyVersion == 0 || len(c.RetainedKeys) == 0 || len(c.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedKeys))
	for version, key := range c.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[c.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return &UserAnonymizeAuthorization{pool: pool, duration: c.MaximumDuration, current: c.CurrentKeyVersion, keys: keys,
		selection: UserAnonymizeConsumerSelection{ID: userAnonymizeAuthorizationConsumer, Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion},
		cache:     UserAnonymizeConsumerSelection{ID: userAnonymizeAuthorizationCacheConsumer, Contract: c.CacheConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion}}, nil
}

func (*UserAnonymizeAuthorization) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.UserAnonymizeAuthorization(redacted)")
}

// UserAnonymizeAuthorizationState describes one authorization consumer only.
type UserAnonymizeAuthorizationState string

const (
	// UserAnonymizeAuthorizationHeld means a live hold stopped the first
	// erasure before any change.
	UserAnonymizeAuthorizationHeld UserAnonymizeAuthorizationState = "held"
	// UserAnonymizeAuthorizationApplied means the acknowledgement is recorded.
	UserAnonymizeAuthorizationApplied UserAnonymizeAuthorizationState = "applied"
)

// UserAnonymizeAuthorizationResult is not authority to terminalize a user.
type UserAnonymizeAuthorizationResult struct {
	State           UserAnonymizeAuthorizationState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func validUserAnonymizeAuthorizationScope(ctx context.Context, scope UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeAuthorization) begin(ctx context.Context) (context.Context, pgx.Tx, func(), error) {
	call, cancel := context.WithTimeout(ctx, s.duration)
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		cancel()
		return nil, nil, nil, readFailure(call, err)
	}
	return call, tx, func() {
		//glippy:ignore context/no-background -- Roll back the bounded transaction even after caller cancellation, within its own 3s bound.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
		cancel()
	}, nil
}

// Erase deletes the user's role assignment, the role-set evidence whose
// subject is the user and the user's authority epochs, and records the
// authorization acknowledgement as Applied in the same transaction. A
// recorded acknowledgement is returned unchanged, even under a later hold; a
// live hold before the first erasure changes nothing.
func (s *UserAnonymizeAuthorization) Erase(ctx context.Context, scope UserAnonymizeCascadeScope) (UserAnonymizeAuthorizationResult, error) {
	return s.complete(ctx, scope, s.selection, func(call context.Context, tx pgx.Tx) error {
		// Role assignments exist only where administrative authorization was
		// ever installed; any that exist are erased, composed or not.
		var roles bool
		if err := tx.QueryRow(call, `SELECT pg_catalog.to_regclass('identity.user_role_assignments') IS NOT NULL`).Scan(&roles); err != nil {
			return readFailure(call, err)
		}
		for _, statement := range []string{
			`DELETE FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2`,
			`DELETE FROM identity.user_role_assignment_updates WHERE tenant_id=$1 AND user_id=$2`,
		} {
			if !roles {
				break
			}
			if _, err := tx.Exec(call, statement, string(scope.TenantID), string(scope.UserID)); err != nil {
				return readFailure(call, err)
			}
		}
		_, err := authorityv5.EraseSubjectAuthorities(call, tx, authorization.TenantID(scope.TenantID), authorization.SubjectID(scope.UserID), s.duration)
		if err != nil {
			return readFailure(call, err)
		}
		return nil
	}, identity.LifecycleAcknowledgementApplied)
}

// CompleteCache records the authorization/valkey acknowledgement as
// NotApplicable. Rule: the authorization cache keeps policy manifests keyed by
// policy revision and no subject-keyed entry, and every subject authority
// read is a primary read that denies once Erase removed the user's epochs.
// There is nothing to erase from Valkey.
func (s *UserAnonymizeAuthorization) CompleteCache(ctx context.Context, scope UserAnonymizeCascadeScope) (UserAnonymizeAuthorizationResult, error) {
	return s.complete(ctx, scope, s.cache, nil, identity.LifecycleAcknowledgementNotApplicable)
}

func (s *UserAnonymizeAuthorization) complete(ctx context.Context, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, erase func(context.Context, pgx.Tx) error, status identity.LifecycleAcknowledgementStatus) (UserAnonymizeAuthorizationResult, error) {
	if s == nil || !validUserAnonymizeAuthorizationScope(ctx, scope) {
		return UserAnonymizeAuthorizationResult{}, identity.InvalidInputError{Field: "user_anonymize_authorization_scope"}
	}
	call, tx, done, err := s.begin(ctx)
	if err != nil {
		return UserAnonymizeAuthorizationResult{}, err
	}
	defer done()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return UserAnonymizeAuthorizationResult{}, err
	}
	if prior, err := s.read(call, tx, scope, selection); err == nil {
		return UserAnonymizeAuthorizationResult{State: UserAnonymizeAuthorizationApplied, Acknowledgement: prior}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizeAuthorizationResult{}, err
	}
	if admission.Held {
		return UserAnonymizeAuthorizationResult{State: UserAnonymizeAuthorizationHeld}, nil
	}
	if erase != nil {
		if err := erase(call, tx); err != nil {
			return UserAnonymizeAuthorizationResult{}, err
		}
	}
	ack, err := s.record(call, tx, scope, selection, admission, status)
	if err != nil {
		return UserAnonymizeAuthorizationResult{}, err
	}
	return UserAnonymizeAuthorizationResult{State: UserAnonymizeAuthorizationApplied, Acknowledgement: ack}, nil
}

func (s *UserAnonymizeAuthorization) record(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, admission UserAnonymizeConsumerAdmission, status identity.LifecycleAcknowledgementStatus) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(ctx, err)
	}
	now = now.UTC().Truncate(time.Microsecond)
	if admission.EventSchemaVersion != 1 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: selection.ID,
		ContractVersion: selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.current])
	if err != nil || ack.Record().EvidenceKeyVersion != s.current {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO identity.user_anonymize_authorization_acknowledgements(tenant_id,cascade_id,generation,consumer_id,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6,$7)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), selection.ID, now, int64(s.current), wire)
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.UnavailableError{}
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return zero, ErrUserAnonymizeAuthorizationOutcomeUnknown
	}
	return ack, nil
}

type userAnonymizeAuthorizationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// read authenticates one consumer's stored acknowledgement for the exact
// scope. pgx.ErrNoRows means none is recorded.
func (s *UserAnonymizeAuthorization) read(ctx context.Context, reader userAnonymizeAuthorizationReader, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity.user_anonymize_authorization_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id=$6`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(selection.RetentionPolicyVersion, 10), selection.ID).Scan(
		&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, pgx.ErrNoRows
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, ok := s.keys[uint32(keyVersion)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	want := identity.LifecycleAcknowledgementApplied
	if selection.ID == userAnonymizeAuthorizationCacheConsumer {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != selection.ID || r.ContractVersion != selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != want || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// Status returns the authorization acknowledgement for the exact scope;
// absence does not mean the scope is erased.
func (s *UserAnonymizeAuthorization) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.status(ctx, scope, s.selection)
}

// CacheStatus returns the authorization/valkey acknowledgement.
func (s *UserAnonymizeAuthorization) CacheStatus(ctx context.Context, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.status(ctx, scope, s.cache)
}

func (s *UserAnonymizeAuthorization) status(ctx context.Context, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || !validUserAnonymizeAuthorizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "user_anonymize_authorization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.duration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope, selection)
}

// ReadUserAnonymizeAuthorizationCompletion is the owner's trusted
// same-primary completion source for the authorization consumer. It reads
// inside the supplied transaction and never finishes it, and wraps
// ErrUserAnonymizeCompletionPending while nothing is recorded.
func (s *UserAnonymizeAuthorization) ReadUserAnonymizeAuthorizationCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.readCompletion(ctx, tx, scope, s.selection)
}

// ReadUserAnonymizeAuthorizationCacheCompletion is the same source for the
// authorization/valkey consumer.
func (s *UserAnonymizeAuthorization) ReadUserAnonymizeAuthorizationCacheCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.readCompletion(ctx, tx, scope, s.cache)
}

func (s *UserAnonymizeAuthorization) readCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || nilQueryDependency(tx) || !validUserAnonymizeAuthorizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "user_anonymize_authorization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.duration)
	defer cancel()
	ack, err := s.read(call, tx, scope, selection)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: authorization anonymization acknowledgement absent", ErrUserAnonymizeCompletionPending)
	}
	return ack, err
}

// UserAnonymizeAuthorizationMigrationSource adds, after the authority table
// and the kernel's user anonymization consumer history, the immutable signed
// acknowledgements of the authorization and authorization/valkey consumers.
// Install the go-authorization authority subject index separately, and
// UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource where role
// assignments are installed.
type UserAnonymizeAuthorizationMigrationSource struct {
	Version migrations.Version
}

// Load returns the acknowledgement table without I/O.
func (s UserAnonymizeAuthorizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_authorization_migration"}
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	table, err := migrations.NewMigration(s.Version, "identity_user_anonymize_authorization_acknowledgements", migrations.TransactionModeDefault, userAnonymizeAuthorizationSQL, "")
	if err != nil {
		return nil, invalid
	}
	return []migrations.Migration{table}, nil
}

// UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource adds, after the
// role assignment history, a role-set evidence index by subject, built
// concurrently outside a transaction, so the erasure finds the user's
// evidence without a table scan. Drop an invalid build before retrying it.
type UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource struct {
	Version migrations.Version
}

// Load returns the concurrent index without I/O.
func (s UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_authorization_role_index_migration"}
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	index, err := migrations.NewMigration(s.Version, "identity_user_role_assignment_updates_subject", migrations.TransactionModeNone, userAnonymizeAuthorizationIndexSQL, "")
	if err != nil {
		return nil, invalid
	}
	return []migrations.Migration{index}, nil
}

// RequireUserAnonymizeAuthorizationStorage reports whether the
// acknowledgement table and the authority subject index are installed and
// valid (the authority table resolved through the search_path, as the
// erasure resolves it), and, when roleEvidence is set, the role-set evidence index. A
// missing or invalid object is ForbiddenError, so readiness refuses the graph.
func RequireUserAnonymizeAuthorizationStorage(ctx context.Context, pool *database.Pool, roleEvidence bool) error {
	if ctx == nil || pool == nil || pool.Raw() == nil {
		return identity.InvalidInputError{Field: "user_anonymize_authorization_storage"}
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, userAnonymizeAuthorizationReadySQL, roleEvidence).Scan(&ready); err != nil {
		return readFailure(ctx, err)
	}
	if !ready {
		return identity.ForbiddenError{}
	}
	return nil
}

const userAnonymizeAuthorizationReadySQL = `SELECT pg_catalog.to_regclass('identity.user_anonymize_authorization_acknowledgements') IS NOT NULL
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indisvalid AND i.indisready AND i.indislive
  AND i.indexrelid=pg_catalog.to_regclass('authorization_subject_authorities_subject') AND i.indrelid=pg_catalog.to_regclass('authorization_subject_authorities'))
 AND (NOT $1::boolean OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indisvalid AND i.indisready AND i.indislive
  AND i.indexrelid=pg_catalog.to_regclass('identity.identity_user_role_assignment_updates_subject') AND i.indrelid=pg_catalog.to_regclass('identity.user_role_assignment_updates')))`

const userAnonymizeAuthorizationIndexSQL = `CREATE INDEX CONCURRENTLY identity_user_role_assignment_updates_subject
 ON identity.user_role_assignment_updates(tenant_id,user_id);`

const userAnonymizeAuthorizationSQL = `CREATE TABLE identity.user_anonymize_authorization_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id IN ('authorization','authorization/valkey')),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION identity.keep_user_anonymize_authorization_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'authorization anonymization acknowledgements are immutable' USING ERRCODE='55000';
END
$guard$;
CREATE TRIGGER keep_user_anonymize_authorization_acknowledgement BEFORE UPDATE OR DELETE ON identity.user_anonymize_authorization_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION identity.keep_user_anonymize_authorization_acknowledgement();
CREATE TRIGGER keep_user_anonymize_authorization_acknowledgements BEFORE TRUNCATE ON identity.user_anonymize_authorization_acknowledgements
 FOR EACH STATEMENT EXECUTE FUNCTION identity.keep_user_anonymize_authorization_acknowledgement();`
