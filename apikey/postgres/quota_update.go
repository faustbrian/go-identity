package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type quotaCapacityChange struct{ Before, After uint64 }

// Refill remains immutable in the configuration. Only the exact native bucket
// capacity may narrow; metadata and earlier observations cannot restore it.
func quotaPolicyWithinCeiling(policy apikey.TokenBucketPolicy, configuration apikey.ConfigurationSpec) bool {
	ceiling := configuration.TokenBucket
	return configuration.Quota == apikey.QuotaTokenBucket && policy.Validate() == nil && policy.Capacity <= ceiling.Capacity && policy.RefillAmount == ceiling.RefillAmount && policy.RefillInterval == ceiling.RefillInterval
}

func quotaPolicyFromCapacity(wire string, record apikey.Record, c apikey.ConfigurationSpec) (apikey.TokenBucketPolicy, error) {
	capacity, err := positive(wire)
	policy := c.TokenBucket
	policy.Capacity = capacity
	if err != nil || !quotaPolicyWithinCeiling(policy, c) || capacity < c.TokenBucket.Capacity && record.Owner.Spec().Kind != apikey.OwnerUser {
		return apikey.TokenBucketPolicy{}, identity.UnavailableError{}
	}
	return policy, nil
}

// capacity_units already owns capacity in interval-microsecond numerator units.
// A row must divide exactly by its immutable denominator; malformed state never
// falls back to the configured default. A genuinely absent row begins full.
const quotaCapacitySQL = `SELECT (CASE WHEN mod(capacity_units,$4::numeric)=0 THEN (capacity_units/$4::numeric)::numeric(39,0) END)::text FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`

func readQuotaPolicy(ctx context.Context, w kernel.Work, record apikey.Record, c apikey.ConfigurationSpec) (apikey.TokenBucketPolicy, error) {
	rows, err := w.Query(ctx, quotaCapacitySQL, string(record.Owner.Spec().TenantID), record.ConfigurationID, string(record.ID), strconv.FormatInt(c.TokenBucket.RefillInterval.Microseconds(), 10))
	if err != nil {
		return apikey.TokenBucketPolicy{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return apikey.TokenBucketPolicy{}, rows.Err()
		}
		if !quotaPolicyWithinCeiling(c.TokenBucket, c) {
			return apikey.TokenBucketPolicy{}, identity.UnavailableError{}
		}
		return c.TokenBucket, nil
	}
	var wire string
	if err := rows.Scan(&wire); err != nil {
		return apikey.TokenBucketPolicy{}, err
	}
	if rows.Next() || rows.Err() != nil {
		return apikey.TokenBucketPolicy{}, identity.UnavailableError{}
	}
	return quotaPolicyFromCapacity(wire, record, c)
}

func quotaUpdatedRecord(prior, next apikey.Record, c apikey.Configuration, change quotaCapacityChange) (apikey.Record, error) {
	policy := c.Spec()
	selectedProfile := policy.Algorithm == apikey.AlgorithmModernHMACSHA256 && policy.Quota == apikey.QuotaTokenBucket && policy.Cache == apikey.CacheDisabled && prior.Owner.Spec().Kind == apikey.OwnerUser
	strictReduction := change.Before > 0 && change.Before <= policy.TokenBucket.Capacity && change.After > 0 && change.After < change.Before
	onlyQuotaChanged := prior.Name == next.Name && slices.Equal(prior.Grant, next.Grant) && prior.Metadata == next.Metadata && next.AuthorityVersion == prior.AuthorityVersion && next.RootVersion == prior.RootVersion
	canAdvanceEpochs := prior.AuthorityVersion != ^uint64(0) && prior.RootVersion != ^uint64(0)
	if !selectedProfile || !strictReduction || !onlyQuotaChanged || !canAdvanceEpochs {
		return apikey.Record{}, apikey.ErrDenied
	}
	next.AuthorityVersion++
	next.RootVersion++
	return next, nil
}

func (p *creationPhase) prepareQuotaReduction(ctx context.Context) error {
	if !p.updating() || p.service.update.QuotaCapacity == nil {
		return nil
	}
	if p.input.PreviousRecord == nil || p.input.ConfigurationAuthority.Version == ^uint64(0) {
		return apikey.ErrDenied
	}
	prior := *p.input.PreviousRecord
	c := p.input.Configuration.Spec()
	var wire string
	err := p.service.pool.Raw().QueryRow(ctx, quotaCapacitySQL, string(p.input.Binding.TenantID), prior.ConfigurationID, string(prior.ID), strconv.FormatInt(c.TokenBucket.RefillInterval.Microseconds(), 10)).Scan(&wire)
	if errors.Is(err, pgx.ErrNoRows) {
		wire = strconv.FormatUint(c.TokenBucket.Capacity, 10)
	} else if err != nil {
		return nativeError(ctx, err)
	}
	policy, err := quotaPolicyFromCapacity(wire, prior, c)
	if err != nil {
		return err
	}
	at, err := p.service.primaryTime(ctx)
	if err != nil {
		return err
	}
	if p.observed.ValidateAt(at) != nil || at.Before(p.input.VerifiedAt) || at.Sub(p.input.ReadStartedAt) > c.MaximumRead || !at.Before(p.input.ValidUntil) {
		return apikey.ErrDenied
	}
	p.input.VerifiedAt = at
	change := quotaCapacityChange{policy.Capacity, *p.service.update.QuotaCapacity}
	record, err := quotaUpdatedRecord(prior, p.input.Record, p.input.Configuration, change)
	if err != nil {
		return err
	}
	p.input.Record, p.input.QuotaReduction = record, &change
	return nil
}

func (p *creationPhase) requireQuotaReduction(ctx context.Context, w kernel.Work) error {
	if p.input.QuotaReduction == nil {
		return nil
	}
	policy, err := readQuotaPolicy(ctx, w, p.input.Record, p.input.Configuration.Spec())
	if err != nil {
		return err
	}
	expected := p.input.QuotaReduction.Before
	if p.applied {
		expected = p.input.QuotaReduction.After
	}
	if policy.Capacity != expected {
		return identity.ConflictError{}
	}
	return nil
}

// Same configuration/key locks as verification. Accrue only the original refill
// at primary time and clamp to the strictly smaller ceiling, never reset full.
const reduceQuotaSQL = `WITH locked AS MATERIALIZED (
 SELECT balance,observed_at FROM identity_api_keys.quotas
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3
 AND capacity_units=$4::numeric*$5::numeric AND observed_at<=$8::timestamptz FOR UPDATE
), changed AS (
 UPDATE identity_api_keys.quotas q SET capacity_units=$6::numeric*$5::numeric,
 balance=LEAST($6::numeric*$5::numeric,l.balance+EXTRACT(EPOCH FROM ($8::timestamptz-l.observed_at))*1000000*$7::numeric),
 observed_at=$8::timestamptz FROM locked l
 WHERE q.tenant_id=$1 AND q.configuration_id=$2 AND q.key_id=$3
 RETURNING FLOOR(q.balance/$5::numeric)::bigint AS remaining,q.observed_at
) SELECT remaining,observed_at FROM changed`

func (p *creationPhase) applyQuotaReduction(ctx context.Context, w kernel.Work) error {
	change := p.input.QuotaReduction
	if change == nil {
		return nil
	}
	c := p.input.Configuration.Spec()
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	period := strconv.FormatInt(c.TokenBucket.RefillInterval.Microseconds(), 10)
	args := []any{string(p.input.Binding.TenantID), p.input.Record.ConfigurationID, string(p.input.Record.ID), strconv.FormatUint(change.Before, 10), period}
	if _, err := w.Exec(ctx, initializeQuotaSQL, append(args, at)...); err != nil {
		return err
	}
	args = append(args, strconv.FormatUint(change.After, 10), strconv.FormatUint(c.TokenBucket.RefillAmount, 10), at)
	rows, err := w.Query(ctx, reduceQuotaSQL, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	metadata := &apikey.QuotaMetadata{TokenBucketPolicy: c.TokenBucket}
	metadata.Capacity = change.After
	var remaining int64
	if !rows.Next() {
		if rows.Err() != nil {
			return rows.Err()
		}
		return identity.ConflictError{}
	}
	if err := rows.Scan(&remaining, &metadata.ObservedAt); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil || remaining < 0 {
		return identity.UnavailableError{}
	}
	metadata.Remaining = uint64(remaining)
	metadata.ObservedAt = metadata.ObservedAt.UTC()
	if metadata.Validate() != nil {
		return identity.UnavailableError{}
	}
	p.quotaResult = metadata
	return nil
}

func (s *Service) originalQuotaUpdate(ctx context.Context, b identity.CommandBinding) (apikey.QuotaMetadata, error) {
	var binding, wire []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2 AND key_id=$3`, string(b.TenantID), string(b.CommandID), b.RecordID).Scan(&binding, &wire)
	if err != nil {
		return apikey.QuotaMetadata{}, evidenceError(ctx, err)
	}
	want, _ := json.Marshal(storedBinding(b))
	var snapshot updateSnapshot
	if !bytes.Equal(binding, want) || len(wire) > maximumCommandEffectBytes || decodeCanonical(wire, &snapshot) != nil || snapshot.Schema != 1 || snapshot.Quota == nil || snapshot.Quota.Validate() != nil || !quotaPolicyWithinCeiling(snapshot.Quota.TokenBucketPolicy, s.config().Configuration.Spec()) {
		return apikey.QuotaMetadata{}, identity.UnavailableError{}
	}
	return *snapshot.Quota, nil
}
