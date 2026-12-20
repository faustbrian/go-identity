package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func (s *UserAnonymizePreferenceContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress preferenceAnonymizationProgress) (PreferenceAnonymizationResult, error) {
	var zero PreferenceAnonymizationResult
	if progress.erasedThrough != progress.priorCheckpoint {
		return zero, i18n.PreferenceUnavailableError{}
	}
	// This verifies the actual final projection, not a prior batch's drained
	// count. The native user lock excludes newly admitted ordinary writers.
	var matches bool
	if err := tx.QueryRow(ctx, userAnonymizePreferenceTombstoneSQL, string(scope.TenantID), string(scope.UserID), progress.present,
		strconv.FormatUint(progress.priorVersion, 10), strconv.FormatUint(progress.checkpoint, 10)).Scan(&matches); err != nil || !matches {
		return zero, preferenceAnonymizationFailure(ctx, err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, preferenceAnonymizationFailure(ctx, err)
	}
	status := identity.LifecycleAcknowledgementApplied
	if !progress.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: preferenceExportOwner, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: progress.checkpoint, MutationVersion: progress.checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, i18n.PreferenceUnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, i18n.PreferenceUnavailableError{}
	}
	tag, err := tx.Exec(ctx, completeUserAnonymizePreferenceSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, preferenceAnonymizationFailure(ctx, err)
	}
	return preferenceAnonymizationCompletedResult(ack), nil
}

func preferenceAnonymizationCompletedResult(ack identity.LifecycleAcknowledgementV1) PreferenceAnonymizationResult {
	return PreferenceAnonymizationResult{State: PreferenceAnonymizationState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current lifecycle authority; held/partial work has no usable checkpoint.
// This trusted consumer-only API is not a subject-facing preference read.
func (s *UserAnonymizePreferenceContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validPreferenceAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, i18n.PreferenceInputError{}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

type preferenceAnonymizationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type storedPreferenceAnonymization struct {
	wire, contractFingerprint, commandKey []byte
	commandID, manifest, status           string
	checkpoint, priorCheckpoint, prior    string
	erasedThrough                         string
	event                                 string
	keyVersion, contractVersion           int64
	eventSchema                           uint16
	occurred                              time.Time
	present                               bool
}

func (s *UserAnonymizePreferenceContributor) read(ctx context.Context, reader preferenceAnonymizationReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.readLifecycle(ctx, reader, scope, nil)
}

func (s *UserAnonymizePreferenceContributor) readLifecycle(ctx context.Context, reader preferenceAnonymizationReader, scope kernel.UserAnonymizeCascadeScope, binding *i18n.PreferenceLifecycleCommand) (identity.LifecycleAcknowledgementV1, error) {
	var row storedPreferenceAnonymization
	err := reader.QueryRow(ctx, readUserAnonymizePreferenceCheckpointSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&row.wire, &row.occurred, &row.keyVersion, &row.status, &row.checkpoint, &row.priorCheckpoint, &row.prior, &row.present, &row.erasedThrough,
		&row.commandID, &row.manifest, &row.commandKey, &row.event, &row.eventSchema, &row.contractVersion, &row.contractFingerprint)
	if ctx.Err() != nil {
		return identity.LifecycleAcknowledgementV1{}, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.LifecycleAcknowledgementV1{}, ErrPreferenceAnonymizationCheckpointAbsent
	}
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, preferenceAnonymizationFailure(ctx, err)
	}
	ack, err := s.verify(scope, row)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	prior, err := strconv.ParseUint(row.prior, 10, 64)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, i18n.PreferenceUnavailableError{}
	}
	if err := validatePreferenceLifecycleCut(binding, prior); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	return ack, nil
}

func (s *UserAnonymizePreferenceContributor) verify(scope kernel.UserAnonymizeCascadeScope, row storedPreferenceAnonymization) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	checkpoint, checkpointErr := strconv.ParseUint(row.checkpoint, 10, 64)
	priorCheckpoint, priorCheckpointErr := strconv.ParseUint(row.priorCheckpoint, 10, 64)
	prior, priorErr := strconv.ParseUint(row.prior, 10, 64)
	erasedThrough, erasedErr := strconv.ParseUint(row.erasedThrough, 10, 64)
	command, commandErr := identity.ParseCommandID(row.commandID)
	if checkpointErr != nil || priorCheckpointErr != nil || priorErr != nil || erasedErr != nil || erasedThrough != priorCheckpoint || checkpoint == 0 || priorCheckpoint == math.MaxUint64 ||
		checkpoint != priorCheckpoint+1 || prior > priorCheckpoint || (!row.present && (prior != 0 || priorCheckpoint != 0)) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(row.commandKey) || row.manifest != "identity-lifecycle-consumers-v1" ||
		row.keyVersion <= 0 || row.keyVersion > math.MaxUint32 || row.contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(row.contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || row.eventSchema != 1 || row.occurred.IsZero() || row.occurred.Nanosecond()%1000 != 0 {
		return zero, i18n.PreferenceUnavailableError{}
	}
	key, retained := s.keys[uint32(row.keyVersion)]
	if !retained {
		return zero, i18n.PreferenceUnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(row.wire, key)
	if err != nil {
		return zero, i18n.PreferenceUnavailableError{}
	}
	status := identity.LifecycleAcknowledgementApplied
	if !row.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != preferenceExportOwner || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != row.event || r.EventSchemaMajor != row.eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != checkpoint || r.MutationVersion != checkpoint || r.Status != status || row.status != string(status) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(row.keyVersion) || r.OccurredAtMicroseconds != row.occurred.UnixMicro() {
		return zero, i18n.PreferenceUnavailableError{}
	}
	return ack, nil
}

const userAnonymizePreferenceTombstoneSQL = `SELECT CASE WHEN $3::boolean THEN
 EXISTS(SELECT 1 FROM identity_i18n.preferences WHERE tenant_id=$1 AND subject_id=$2 AND closed AND locale=''
 AND version=$4::text::numeric AND checkpoint=$5::text::numeric)
 ELSE NOT EXISTS(SELECT 1 FROM identity_i18n.preferences WHERE tenant_id=$1 AND subject_id=$2) END`

const completeUserAnonymizePreferenceSQL = `UPDATE identity_i18n.user_anonymize_preferences
 SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizePreferenceCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.checkpoint::text,
 a.prior_checkpoint::text,a.prior_preference_version::text,a.preference_present,a.erased_through_checkpoint::text,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_i18n.user_anonymize_preferences a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.subject_id=$4 AND c.user_id=a.subject_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='identity/i18n' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
