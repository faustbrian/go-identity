package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// anonymizationLedger is the shared signed-acknowledgement custody of the
// OAuth anonymization consumers: one immutable checkpoint-1 record per
// admitted generation, in the consumer's own table, sealed with its own keys.
// It seals its selected status and reads back a recorded record only of a
// status the consumer accepts.
type anonymizationLedger struct {
	pool          *database.Pool
	schema, table string
	consumerID    string
	// recorded is the acknowledgement status this consumer variant seals.
	recorded identity.LifecycleAcknowledgementStatus
	// accepted holds every status this consumer reads back as its own.
	accepted          []identity.LifecycleAcknowledgementStatus
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	maximumDuration   time.Duration
}

// anonymizationWork applies a consumer's own mutation in the acknowledgement
// transaction, after the admission lock and before the seal.
type anonymizationWork func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, source []byte) error

func newAnonymizationLedger(pool *database.Pool, config UserAnonymizationConfig, consumerID, table string, status identity.LifecycleAcknowledgementStatus, accepted ...identity.LifecycleAcknowledgementStatus) (*anonymizationLedger, error) {
	if !slices.Contains(accepted, status) {
		return nil, identity.InvalidInputError{Field: "oauth_anonymization"}
	}
	for _, a := range accepted {
		if a != identity.LifecycleAcknowledgementApplied && a != identity.LifecycleAcknowledgementNotApplicable {
			return nil, identity.InvalidInputError{Field: "oauth_anonymization"}
		}
	}
	if pool == nil || pool.Raw() == nil || !rpSchemaName(config.Schema) || config.ConsumerContract.Version == 0 ||
		config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 || config.CurrentKeyVersion == 0 ||
		len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "oauth_anonymization"}
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, identity.InvalidInputError{Field: "oauth_anonymization"}
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, identity.InvalidInputError{Field: "oauth_anonymization"}
	}
	return &anonymizationLedger{pool: pool, schema: config.Schema, table: table, consumerID: consumerID, recorded: status,
		accepted:          slices.Clone(accepted),
		selection:         kernel.UserAnonymizeConsumerSelection{ID: consumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, maximumDuration: config.MaximumDuration}, nil
}

func (l *anonymizationLedger) complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, work anonymizationWork) (UserAnonymizationResult, error) {
	var zero UserAnonymizationResult
	source, ok := oauthAnonymizationSource(ctx, scope)
	if l == nil || l.pool == nil || work == nil || !ok {
		return zero, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, l.maximumDuration)
	defer cancel()
	tx, err := l.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, oauthAnonymizationFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, l.selection)
	if err != nil {
		return zero, err
	}
	// A recorded acknowledgement takes precedence over a later hold: the
	// work it proves already committed.
	if prior, err := l.read(call, tx, scope); err == nil {
		return l.result(prior), nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return zero, oauthAnonymizationFailure(call)
	}
	if admission.Held {
		return UserAnonymizationResult{State: UserAnonymizationHeld}, identity.CallerCause(call)
	}
	if err := work(call, tx, scope, source); err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, oauthAnonymizationFailure(call)
	}
	ack, err := l.seal(scope, admission, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, `INSERT INTO `+rpQuotedSchema(l.schema)+`.`+l.table+`(tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		time.UnixMicro(ack.Record().OccurredAtMicroseconds).UTC(), int64(l.currentKeyVersion), wire)
	if err != nil || identity.CallerCause(call) != nil || tag.RowsAffected() != 1 {
		return zero, oauthAnonymizationFailure(call)
	}
	if err := tx.Commit(call); err != nil {
		return zero, ErrUserAnonymizationOutcomeUnknown
	}
	return l.result(ack), nil
}

// result maps the recorded status, not the selected variant: a sealed
// acknowledgement wins over a later variant switch, as it does over a later
// hold.
func (l *anonymizationLedger) result(ack identity.LifecycleAcknowledgementV1) UserAnonymizationResult {
	if ack.Record().Status == identity.LifecycleAcknowledgementNotApplicable {
		return UserAnonymizationResult{State: UserAnonymizationNotApplicable, Acknowledgement: ack}
	}
	return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: ack}
}

func (l *anonymizationLedger) status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if _, ok := oauthAnonymizationSource(ctx, scope); l == nil || l.pool == nil || !ok {
		return UserAnonymizationResult{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, l.maximumDuration)
	defer cancel()
	ack, err := l.read(call, l.pool.Raw(), scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizationResult{}, identity.ForbiddenError{}
	}
	if err != nil {
		return UserAnonymizationResult{}, oauthAnonymizationFailure(call)
	}
	return l.result(ack), nil
}

func (l *anonymizationLedger) completion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if _, ok := oauthAnonymizationSource(ctx, scope); l == nil || l.pool == nil || tx == nil || !ok {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "oauth_user_anonymization_scope"}
	}
	call, cancel := context.WithTimeout(ctx, l.maximumDuration)
	defer cancel()
	ack, err := l.read(call, tx, scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, userAnonymizeCompletionPending(ErrUserAnonymizationAcknowledgementAbsent)
	}
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, oauthAnonymizationFailure(call)
	}
	return ack, nil
}

func (l *anonymizationLedger) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: l.consumerID,
		ContractVersion: l.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: l.recorded, OccurredAtMicroseconds: now.UnixMicro(),
	}, l.keys[l.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != l.currentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

type oauthAnonymizationRow interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (l *anonymizationLedger) read(ctx context.Context, reader oauthAnonymizationRow, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM `+rpQuotedSchema(l.schema)+`.`+l.table+` a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id=$6`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(l.selection.RetentionPolicyVersion, 10), l.consumerID).
		Scan(&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if err != nil {
		return zero, err
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(l.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, l.selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, l.keys[uint32(keyVersion)])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != l.consumerID ||
		r.ContractVersion != l.selection.Contract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		!slices.Contains(l.accepted, r.Status) || r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(keyVersion) || // #nosec G115 -- keyVersion is bounded above.
		r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
