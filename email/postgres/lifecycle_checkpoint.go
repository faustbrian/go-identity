package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrLifecycleCheckpointAbsent proves neither absent email nor completion.
var ErrLifecycleCheckpointAbsent = errors.New("identity.email: lifecycle checkpoint absent")

// ErrLifecycleCheckpointOutcomeUnknown requires original-command reconciliation.
var ErrLifecycleCheckpointOutcomeUnknown = errors.New("identity.email: lifecycle checkpoint outcome unknown")

// LifecycleCheckpointConfig selects one native anonymization owner. Reuse keys
// are the existing directory policy. Evidence keys belong to this email owner;
// retain their original versions while durable checkpoints remain readable.
type LifecycleCheckpointConfig struct {
	MaximumDuration           time.Duration
	Retirement                kernel.EmailAnonymizationRetirementConfig
	CurrentEvidenceKeyVersion uint32
	RetainedEvidenceKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// LifecycleCheckpointContributor borrows a primary pool, owns no goroutine and
// atomically commits the original native email effect and sole checkpoint. It
// selects anonymization only, never export/deletion or identity finalization.
type LifecycleCheckpointContributor struct {
	pool   *database.Pool
	config LifecycleCheckpointConfig
	domain *kernel.EmailAnonymizationRetirementDomain
}

var _ email.LifecycleCheckpointContributor = (*LifecycleCheckpointContributor)(nil)

func (*LifecycleCheckpointContributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.LifecycleCheckpointContributor(redacted)"))
}

func (LifecycleCheckpointConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.LifecycleCheckpointConfig(redacted)"))
}
func (LifecycleCheckpointConfig) MarshalJSON() ([]byte, error) {
	return nil, email.InvalidLifecycleCheckpointError{}
}
func (LifecycleCheckpointConfig) MarshalText() ([]byte, error) {
	return nil, email.InvalidLifecycleCheckpointError{}
}

func checkpointFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch err.(type) {
	case identity.InvalidInputError, identity.ConflictError, identity.UnavailableError, identity.CancelledError, identity.DeadlineExceededError:
		return err
	}
	return identity.UnavailableError{}
}

// NewLifecycleCheckpointContributor copies immutable deployment policy and
// retained evidence keys without I/O. The caller retains ownership of pool.
func NewLifecycleCheckpointContributor(pool *database.Pool, c LifecycleCheckpointConfig) (*LifecycleCheckpointContributor, error) {
	if pool == nil || pool.Raw() == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || c.CurrentEvidenceKeyVersion == 0 || len(c.RetainedEvidenceKeys) == 0 || len(c.RetainedEvidenceKeys) > 64 {
		return nil, email.InvalidLifecycleCheckpointError{}
	}
	d, err := kernel.NewEmailAnonymizationRetirementDomain(c.Retirement)
	if err != nil {
		return nil, err
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedEvidenceKeys))
	for version, key := range c.RetainedEvidenceKeys {
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: "identity/email", ContractVersion: 1, EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1, Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable}, key)
		if err != nil || version == 0 || sample.Record().EvidenceKeyVersion != version {
			return nil, email.InvalidLifecycleCheckpointError{}
		}
		keys[version] = key
	}
	if _, ok := keys[c.CurrentEvidenceKeyVersion]; !ok {
		return nil, email.InvalidLifecycleCheckpointError{}
	}
	c.RetainedEvidenceKeys = keys
	// Native domain has copied the directory keys; never retain a mutable caller map.
	c.Retirement.RetainedKeys = nil
	return &LifecycleCheckpointContributor{pool: pool, config: c, domain: d}, nil
}

// ContributeLifecycle consumes only the exact original admitted command. Holds
// return pending without writes. A successful result is disclosed only after
// native retirements, email removal and this checkpoint commit together. Exact
// retry authenticates retained evidence before observing the now-empty directory.
func (p *LifecycleCheckpointContributor) ContributeLifecycle(ctx context.Context, c email.LifecycleCheckpointCommand) (email.LifecycleCheckpointResult, error) {
	var zero email.LifecycleCheckpointResult
	if p == nil || ctx == nil || c.Validate() != nil || c.PolicyVersion != p.config.Retirement.RetentionPolicyVersion || c.ContributorVersion != p.config.Retirement.ConsumerContract.Version {
		return zero, email.InvalidLifecycleCheckpointError{}
	}
	call, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	tx, err := p.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: c.TenantID, UserID: c.SubjectID, CascadeID: c.SnapshotID, Generation: c.Generation}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, kernel.UserAnonymizeConsumerSelection{ID: "identity/email", Contract: p.config.Retirement.ConsumerContract, RetentionPolicyVersion: c.PolicyVersion})
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	if admission.CommandID != c.CommandID || admission.UserVersion != c.ExpectedVersion || admission.PrivacyEpoch != c.PrivacyEpoch {
		return zero, identity.ConflictError{}
	}
	if admission.Held {
		return email.LifecycleCheckpointResult{Command: c, Outcome: email.LifecycleCheckpointPending, Held: true}, nil
	}
	prior, err := p.read(call, tx, c, admission.EventID)
	if err == nil {
		return prior, nil
	}
	if !errors.Is(err, ErrLifecycleCheckpointAbsent) {
		return zero, checkpointFailure(ctx, err)
	}
	effect, err := p.domain.Retire(call, tx, kernel.EmailAnonymizationRetirementIntent{Scope: scope, CommandID: c.CommandID, ExpectedUserVersion: c.ExpectedVersion, PrivacyEpoch: c.PrivacyEpoch})
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	if effect.Held {
		return email.LifecycleCheckpointResult{Command: c, Outcome: email.LifecycleCheckpointPending, Held: true}, nil
	}
	outcome := email.LifecycleCheckpointApplied
	if effect.Count == 0 {
		outcome = email.LifecycleCheckpointNotApplicable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: c.SnapshotID, Generation: c.Generation, ConsumerID: "identity/email", ContractVersion: c.ContributorVersion, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementStatus(outcome), OccurredAtMicroseconds: effect.OccurredAt.UnixMicro()}, p.config.RetainedEvidenceKeys[p.config.CurrentEvidenceKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != p.config.CurrentEvidenceKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	fingerprint := p.config.Retirement.ConsumerContract.Fingerprint
	_, err = tx.Exec(call, `INSERT INTO identity_email.lifecycle_checkpoints
 (tenant_id,subject_id,snapshot_id,generation,command_id,user_version,privacy_epoch,policy_version,contributor_version,contract_fingerprint,content_digest,retired_count,outcome,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6::text::numeric,$7::text::numeric,$8::text::numeric,$9,$10,$11,$12,$13,$14,$15,$16)`, string(c.TenantID), string(c.SubjectID), string(c.SnapshotID), strconv.FormatUint(c.Generation, 10), string(c.CommandID), strconv.FormatUint(c.ExpectedVersion, 10), strconv.FormatUint(c.PrivacyEpoch, 10), strconv.FormatUint(c.PolicyVersion, 10), c.ContributorVersion, fingerprint[:], effect.ContentDigest[:], effect.Count, string(outcome), effect.OccurredAt, p.config.CurrentEvidenceKeyVersion, wire)
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return email.LifecycleCheckpointResult{Command: c, Outcome: email.LifecycleCheckpointOutcomeUnknown}, ErrLifecycleCheckpointOutcomeUnknown
	}
	return email.LifecycleCheckpointResult{Command: c, Outcome: outcome, ContentDigest: effect.ContentDigest, RetiredCount: effect.Count, Acknowledgement: ack}, nil
}

func (p *LifecycleCheckpointContributor) read(ctx context.Context, tx pgx.Tx, c email.LifecycleCheckpointCommand, event string) (email.LifecycleCheckpointResult, error) {
	var zero email.LifecycleCheckpointResult
	var command, version, epoch, policy, outcome string
	var contributor, keyVersion, count int64
	var fingerprint, digest, wire []byte
	var occurred time.Time
	err := tx.QueryRow(ctx, `SELECT command_id,user_version::text,privacy_epoch::text,policy_version::text,contributor_version,contract_fingerprint,content_digest,retired_count,outcome,occurred_at,key_version,acknowledgement
 FROM identity_email.lifecycle_checkpoints WHERE tenant_id=$1 AND subject_id=$2 AND snapshot_id=$3 AND generation=$4::text::numeric`, string(c.TenantID), string(c.SubjectID), string(c.SnapshotID), strconv.FormatUint(c.Generation, 10)).Scan(&command, &version, &epoch, &policy, &contributor, &fingerprint, &digest, &count, &outcome, &occurred, &keyVersion, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrLifecycleCheckpointAbsent
	}
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	expectedFingerprint := p.config.Retirement.ConsumerContract.Fingerprint
	if command != string(c.CommandID) || version != strconv.FormatUint(c.ExpectedVersion, 10) || epoch != strconv.FormatUint(c.PrivacyEpoch, 10) || policy != strconv.FormatUint(c.PolicyVersion, 10) || contributor != int64(c.ContributorVersion) || subtle.ConstantTimeCompare(fingerprint, expectedFingerprint[:]) != 1 || len(digest) != 32 || count < 0 || count > 128 || keyVersion < 1 || keyVersion > math.MaxUint32 {
		return zero, identity.ConflictError{}
	}
	key, ok := p.config.RetainedEvidenceKeys[uint32(keyVersion)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	record := ack.Record()
	expected := email.LifecycleCheckpointApplied
	if count == 0 {
		expected = email.LifecycleCheckpointNotApplicable
	}
	if outcome != string(expected) || record.CascadeID != c.SnapshotID || record.Generation != c.Generation || record.ConsumerID != "identity/email" || record.ContractVersion != c.ContributorVersion || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventID != event || record.EventSchemaMajor != 1 || record.EventSchemaMinor != 0 || record.CheckpointVersion != 1 || record.MutationVersion != 1 || string(record.Status) != outcome || record.OccurredAtMicroseconds != occurred.UnixMicro() || record.EvidenceKeyVersion != uint32(keyVersion) {
		return zero, identity.UnavailableError{}
	}
	result := email.LifecycleCheckpointResult{Command: c, Outcome: expected, RetiredCount: uint32(count), Acknowledgement: ack}
	copy(result.ContentDigest[:], digest)
	return result, nil
}
