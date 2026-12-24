package postgres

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

const oauthAnonymizationConsumerID = "identity/oauth"

// ErrUserAnonymizationOutcomeUnknown means the primary did not acknowledge the
// erasure and acknowledgement commit. Query Status or retry the exact scope.
var ErrUserAnonymizationOutcomeUnknown = errors.New("oauth/postgres: user anonymization outcome unknown")

// ErrUserAnonymizationAcknowledgementAbsent means the exact scope has no
// recorded acknowledgement yet: the consumer is still pending. It proves
// neither erasure nor absent custody; complete the consumer and retry.
var ErrUserAnonymizationAcknowledgementAbsent = errors.New("oauth/postgres: user anonymization acknowledgement absent")

// UserAnonymizationState describes the "identity/oauth" consumer only.
type UserAnonymizationState string

const (
	// UserAnonymizationApplied carries the committed applied acknowledgement.
	UserAnonymizationApplied UserAnonymizationState = "applied"
	// UserAnonymizationHeld leaves the generation unacknowledged under a legal
	// hold. LifecycleAcknowledgementV1 admits pending only for reconciliation
	// limitations, none of which is a hold, so nothing is sealed or recorded.
	UserAnonymizationHeld UserAnonymizationState = "retained-under-hold"
)

// UserAnonymizationResult is not authority to terminalize a user.
type UserAnonymizationResult struct {
	State           UserAnonymizationState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// UserAnonymizationConfig is trusted composition input. Schema is the RP
// schema that holds UserAnonymizeMigrationSource. RetainedKeys are this
// consumer's own evidence keys; keep earlier versions while their
// acknowledgements are readable.
type UserAnonymizationConfig struct {
	Schema                 string
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	MaximumDuration        time.Duration
}

// UserAnonymization is the "identity/oauth" consumer of user anonymization.
// One transaction crypto-erases every retained provider token set of the user
// (keeping each row's linkage), erases the secrets of the user's open link and
// reauthentication transactions, settles the user's staged unlink revocations
// as not sent, and records the signed applied acknowledgement. It calls no
// provider and claims no remote revocation. Pre-authentication sign-in state
// carries no user, and logout state carries no provider credential and
// expires within ten minutes; One Tap custody belongs to the separate
// "identity/oauth/onetap" consumer; the pseudonymous reauthentication
// evidence is retained.
type UserAnonymization struct {
	pool              *database.Pool
	schema            string
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	maximumDuration   time.Duration
}

// NewUserAnonymization selects the consumer without I/O. Install
// UserAnonymizeMigrationSource, including its validation phase, first.
func NewUserAnonymization(pool *database.Pool, config UserAnonymizationConfig) (*UserAnonymization, error) {
	if pool == nil || pool.Raw() == nil || !rpSchemaName(config.Schema) || config.ConsumerContract.Version == 0 ||
		config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 || config.CurrentKeyVersion == 0 ||
		len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "oauth_user_anonymization"}
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, identity.InvalidInputError{Field: "oauth_user_anonymization"}
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, identity.InvalidInputError{Field: "oauth_user_anonymization"}
	}
	return &UserAnonymization{pool: pool, schema: config.Schema,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: oauthAnonymizationConsumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, maximumDuration: config.MaximumDuration}, nil
}

// Format redacts the evidence keys.
func (*UserAnonymization) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.postgres.UserAnonymization(redacted)"))
}

// Complete records the first and only "identity/oauth" acknowledgement for an
// exact admitted generation, erasing in the same transaction. A repeat returns
// the original acknowledgement, even under a later hold; otherwise a hold
// erases nothing and records nothing.
// An unlink revocation still invoking its provider is retryable unavailability:
// its token is erased when the invocation settles or expires.
func (s *UserAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	var zero UserAnonymizationResult
	source, ok := oauthAnonymizationSource(ctx, scope)
	if s == nil || s.pool == nil || !ok {
		return zero, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, oauthAnonymizationFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	// A recorded acknowledgement takes precedence over a later hold: the
	// erasure it proves already committed.
	if prior, err := s.read(call, tx, scope); err == nil {
		return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: prior}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return zero, oauthAnonymizationFailure(call)
	}
	if admission.Held {
		return UserAnonymizationResult{State: UserAnonymizationHeld}, call.Err()
	}
	if err := s.erase(call, tx, scope, source); err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, oauthAnonymizationFailure(call)
	}
	ack, err := s.seal(scope, admission, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, `INSERT INTO `+rpQuotedSchema(s.schema)+`.user_anonymize_acknowledgements(tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		time.UnixMicro(ack.Record().OccurredAtMicroseconds).UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || call.Err() != nil || tag.RowsAffected() != 1 {
		return zero, oauthAnonymizationFailure(call)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrUserAnonymizationOutcomeUnknown
	}
	return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: ack}, nil
}

// Status returns the authenticated original acknowledgement for the scope.
// identity.ForbiddenError means none is recorded; it does not imply erasure.
// Status answers this consumer's own callers, for whom an absent record is a
// refusal to disclose one; ReadUserAnonymizeOAuthCompletion answers the
// kernel application, for which the same absence means the consumer is still
// pending and the application should retry.
func (s *UserAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if _, ok := oauthAnonymizationSource(ctx, scope); s == nil || s.pool == nil || !ok {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	ack, err := s.read(call, s.pool.Raw(), scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizationResult{}, identity.ForbiddenError{}
	}
	if err != nil {
		return UserAnonymizationResult{}, oauthAnonymizationFailure(call)
	}
	return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: ack}, nil
}

// ReadUserAnonymizeOAuthCompletion is the kernel application's completion
// source. It authenticates the original acknowledgement inside the supplied
// transaction and never closes it, erases or signs. A scope with nothing
// recorded yet returns kernel.ErrUserAnonymizeCompletionPending wrapping
// ErrUserAnonymizationAcknowledgementAbsent; the kernel application passes it
// through unchanged and its callers retry.
func (s *UserAnonymization) ReadUserAnonymizeOAuthCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if _, ok := oauthAnonymizationSource(ctx, scope); s == nil || s.pool == nil || tx == nil || !ok {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	ack, err := s.read(call, tx, scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, userAnonymizeCompletionPending(ErrUserAnonymizationAcknowledgementAbsent)
	}
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, oauthAnonymizationFailure(call)
	}
	return ack, nil
}

func (s *UserAnonymization) erase(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, source []byte) error {
	schema := rpQuotedSchema(s.schema)
	tenant, user := string(scope.TenantID), string(scope.UserID)
	// Locking every open revocation before deciding serializes with the
	// claim, which locks the pending row before it starts invoking: a claim
	// committed first is seen here, and a later one finds it not sent.
	rows, err := tx.Query(ctx, `SELECT state FROM `+schema+`.unlink_revocations
 WHERE tenant_id=$1 AND user_id=$2 AND state IN ('pending','invoking') FOR UPDATE`, tenant, user)
	if err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	invoking := false
	for rows.Next() {
		var state string
		if err := rows.Scan(&state); err != nil {
			rows.Close()
			return oauthAnonymizationFailure(ctx)
		}
		invoking = invoking || state == "invoking"
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return oauthAnonymizationFailure(ctx)
	}
	if invoking {
		return identity.UnavailableError{}
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`UPDATE ` + schema + `.token_sets SET local_disposition='erased',erasure_ciphertext_digest=sha256(token_ciphertext),
 token_ciphertext=NULL,erasure_reason='user-anonymized',erasure_source=$3,erasure_at=clock_timestamp()
 WHERE tenant_id=$1 AND user_id=$2 AND local_disposition='retained'`, []any{tenant, user, source}},
		{`UPDATE ` + schema + `.transactions SET pkce_ciphertext=NULL,state_proof_ciphertext=NULL,secrets_erased_at=clock_timestamp(),version=2
 WHERE tenant_id=$1 AND user_id=$2 AND version=1 AND secrets_erased_at IS NULL`, []any{tenant, user}},
		{`UPDATE ` + schema + `.unlink_revocations SET state='not_sent',token_ciphertext=NULL,settled_at=clock_timestamp()
 WHERE tenant_id=$1 AND user_id=$2 AND state='pending'`, []any{tenant, user}},
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			return oauthAnonymizationFailure(ctx)
		}
	}
	return ctx.Err()
}

func (s *UserAnonymization) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: oauthAnonymizationConsumerID,
		ContractVersion: s.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

type oauthAnonymizationRow interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymization) read(ctx context.Context, reader oauthAnonymizationRow, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM `+rpQuotedSchema(s.schema)+`.user_anonymize_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/oauth'`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).
		Scan(&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if err != nil {
		return zero, err
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, s.selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, s.keys[uint32(keyVersion)])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != oauthAnonymizationConsumerID ||
		r.ContractVersion != s.selection.Contract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(keyVersion) || // #nosec G115 -- keyVersion is bounded above.
		r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// oauthAnonymizationSource validates the scope and returns the cascade's
// 16-byte identity, recorded as each token erasure's source.
func oauthAnonymizationSource(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) ([]byte, bool) {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	if ctx == nil || scope.Generation == 0 || user.Validate(scope.TenantID) != nil {
		return nil, false
	}
	if _, err := identity.ParseCascadeID(string(scope.CascadeID)); err != nil {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	return raw, err == nil && len(raw) == 16
}

func oauthAnonymizationFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
