package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// DeletionCascadeScope selects one original identity_delete admission. Scope
// identifiers are correlation, not authority to delete data or acknowledge it.
type DeletionCascadeScope struct {
	TenantID   identity.TenantID
	UserID     identity.UserID
	CascadeID  identity.CascadeID
	Generation uint64
}

// DeletionConsumerSelection is trusted worker configuration, matched exactly
// against the contract and retention revision frozen at original admission.
type DeletionConsumerSelection struct {
	ID                     string
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// DeletionConsumerAdmission is a borrowed original-generation fence, never a
// deletion grant or completion. A held subject must not be erased. The consumer
// independently owns retention and its local effects in this same transaction.
type DeletionConsumerAdmission struct {
	CommandID                                   identity.CommandID
	EventID                                     string
	UserVersion, AuthorityVersion, PrivacyEpoch uint64
	Held                                        bool
	RequestedAt, ObservedAt                     time.Time
}

func (DeletionCascadeScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionCascadeScope(redacted)"))
}
func (DeletionConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionConsumerAdmission(redacted)"))
}

func validDeletionConsumer(ctx context.Context, scope DeletionCascadeScope, selection DeletionConsumerSelection) bool {
	if ctx == nil || scope.Generation != 1 || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) || selection.RetentionPolicyVersion == 0 ||
		!slices.Contains(identity.DeletionConsumers(), selection.ID) || (identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}).Validate(scope.TenantID) != nil {
		return false
	}
	_, deadline := ctx.Deadline()
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return deadline && err == nil
}

// LockDeletionConsumerAdmission locks the exact primary user, original
// committed confirmation, pending generation and frozen consumer. The existing
// caller transaction owns commit/rollback. This function consumes no proof,
// changes no data, acknowledges nothing and cannot close the identity cascade.
func LockDeletionConsumerAdmission(ctx context.Context, tx pgx.Tx, scope DeletionCascadeScope, selection DeletionConsumerSelection) (DeletionConsumerAdmission, error) {
	var out DeletionConsumerAdmission
	if !validDeletionConsumer(ctx, scope, selection) || nilQueryDependency(tx) {
		return out, identity.InvalidInputError{Field: "deletion_consumer"}
	}
	var command, fingerprint []byte
	var version uint32
	var user, authority, privacy string
	err := tx.QueryRow(ctx, lockDeletionConsumerSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), selection.ID,
		strconv.FormatUint(selection.RetentionPolicyVersion, 10)).Scan(&command, &out.EventID, &user, &authority, &privacy, &out.Held, &out.RequestedAt, &out.ObservedAt, &version, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeletionConsumerAdmission{}, identity.ConflictError{}
	}
	if err != nil {
		return DeletionConsumerAdmission{}, readFailure(ctx, err)
	}
	if version != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) {
		return DeletionConsumerAdmission{}, identity.ConflictError{}
	}
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(command))
	if err != nil || out.EventID != lifecycleEventID(id, 0) ||
		!postgresExactTime(out.RequestedAt) || !postgresExactTime(out.ObservedAt) || out.ObservedAt.Before(out.RequestedAt) {
		return DeletionConsumerAdmission{}, identity.UnavailableError{}
	}
	for _, field := range []struct {
		text   string
		target *uint64
	}{{user, &out.UserVersion}, {authority, &out.AuthorityVersion}, {privacy, &out.PrivacyEpoch}} {
		value, err := strconv.ParseUint(field.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != field.text {
			return DeletionConsumerAdmission{}, identity.UnavailableError{}
		}
		*field.target = value
	}
	if err := ctx.Err(); err != nil {
		return DeletionConsumerAdmission{}, readFailure(ctx, err)
	}
	out.CommandID = id
	out.RequestedAt = out.RequestedAt.UTC()
	out.ObservedAt = out.ObservedAt.UTC()
	return out, nil
}

const lockDeletionConsumerSQL = `SELECT g.command_key,g.trigger_event_id,g.user_version::text,g.authority_version::text,g.privacy_epoch::text,
 u.legal_hold,g.requested_at,clock_timestamp(),m.contract_version,m.contract_fingerprint
 FROM identity.users u JOIN identity.deletion_cascades g USING(tenant_id,user_id)
 JOIN identity.deletion_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(g.tenant_id,g.operation,g.command_key)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND g.cascade_id=$3 AND g.generation=$4::text::numeric AND m.consumer_id=$5
 AND g.retention_policy_version=$6::text::numeric AND g.manifest_version='identity-lifecycle-consumers-v1'
 AND g.state='pending' AND u.status='suspended' AND u.privacy_disposition='deletion-pending'
 AND u.version=g.user_version AND u.authority_version=g.authority_version AND u.privacy_epoch=g.privacy_epoch AND j.state='committed'
 FOR UPDATE OF u,g FOR SHARE OF m`

// DeletionConsumerCompletionSource is the selected same-primary native
// consumer store. It reads and authenticates its already committed original
// acknowledgement in the supplied transaction. It must not mint a new receipt,
// apply cleanup, close the transaction or interpret queue acceptance as success.
type DeletionConsumerCompletionSource interface {
	ReadDeletionConsumerCompletion(context.Context, pgx.Tx, DeletionCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// DeletionConsumerApplicationConfig pins one exact native completion reader.
// MaximumDuration is a finite 1ms..1min bound, not a cleanup deadline.
type DeletionConsumerApplicationConfig struct {
	Selection       DeletionConsumerSelection
	Completion      DeletionConsumerCompletionSource
	MaximumDuration time.Duration
}

// DeletionConsumerApplication records acknowledgement of one committed native
// consumer only. Even all 29 applications leave the identity cascade pending.
type DeletionConsumerApplication struct {
	pool   *database.Pool
	config DeletionConsumerApplicationConfig
}

// NewDeletionConsumerApplication validates explicit native composition without
// I/O. The caller owns the primary pool and configured concurrency-safe reader.
func NewDeletionConsumerApplication(pool *database.Pool, c DeletionConsumerApplicationConfig) (*DeletionConsumerApplication, error) {
	if pool == nil || pool.Raw() == nil || nilQueryDependency(c.Completion) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > time.Minute ||
		!slices.Contains(identity.DeletionConsumers(), c.Selection.ID) || c.Selection.Contract.Version == 0 || c.Selection.Contract.Fingerprint == ([32]byte{}) || c.Selection.RetentionPolicyVersion == 0 {
		return nil, identity.InvalidInputError{Field: "deletion_application"}
	}
	return &DeletionConsumerApplication{pool: pool, config: c}, nil
}

func (*DeletionConsumerApplication) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionConsumerApplication(redacted)"))
}

// Apply records the selected reader's authenticated original applied
// acknowledgement for the exact generation/event/contract. The identity/i18n
// reader may additionally prove its persisted absent-preference checkpoint as
// not-applicable. Other owners retain applied-only selection. Pending, unknown,
// limited and unproven not-applicable observations cannot acknowledge cleanup.
// The manifest row retains the original digest on exact retry; mismatch denies.
func (s *DeletionConsumerApplication) Apply(ctx context.Context, scope DeletionCascadeScope) (result identity.LifecycleAcknowledgementRecordV1, err error) {
	var zero identity.LifecycleAcknowledgementRecordV1
	defer func() {
		if recover() != nil {
			result = zero
			err = identity.UnavailableError{}
		}
	}()
	if s == nil || ctx == nil {
		return zero, identity.InvalidInputError{Field: "deletion_application"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if !validDeletionConsumer(bounded, scope, s.config.Selection) {
		return zero, identity.InvalidInputError{Field: "deletion_application"}
	}
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(bounded, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Rollback must survive caller cancellation; MaximumDuration bounds this detached cleanup.
		cleanup, stop := context.WithTimeout(context.Background(), s.config.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	admission, err := LockDeletionConsumerAdmission(bounded, tx, scope, s.config.Selection)
	if err != nil {
		return zero, err
	}
	ack, err := s.config.Completion.ReadDeletionConsumerCompletion(bounded, tx, scope)
	if err != nil {
		return zero, readFailure(bounded, err)
	}
	r := ack.Record()
	if !ack.Valid() || r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != s.config.Selection.ID || r.ContractVersion != s.config.Selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != admission.EventID || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		!deletionCompletionStatusAllowed(s.config.Selection.ID, r.Status) || r.CheckpointVersion == 0 || r.MutationVersion == 0 ||
		r.OccurredAtMicroseconds < admission.RequestedAt.UnixMicro() || r.OccurredAtMicroseconds > admission.ObservedAt.UnixMicro() {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(bounded, `UPDATE identity.deletion_consumers SET acknowledgement_digest=$6,evidence_key_version=$7,applied_at=$8
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id=$4 AND contract_version=$5
 AND ((acknowledgement_digest IS NULL AND applied_at IS NULL) OR (acknowledgement_digest=$6 AND evidence_key_version=$7 AND applied_at=$8))`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), s.config.Selection.ID, int64(s.config.Selection.Contract.Version), r.Digest[:], int64(r.EvidenceKeyVersion), time.UnixMicro(r.OccurredAtMicroseconds).UTC())
	if err != nil {
		return zero, readFailure(bounded, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	if err := tx.Commit(bounded); err != nil {
		return zero, identity.UnknownCommitError{CommandID: admission.CommandID}
	}
	return r, nil
}

// Only the existing trusted locale completion source has a selected durable
// absence policy. This does not widen other consumers' applicability authority.
func deletionCompletionStatusAllowed(owner string, status identity.LifecycleAcknowledgementStatus) bool {
	return status == identity.LifecycleAcknowledgementApplied || owner == "identity/i18n" && status == identity.LifecycleAcknowledgementNotApplicable
}
