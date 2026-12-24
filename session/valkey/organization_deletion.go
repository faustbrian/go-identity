package sessionvalkey

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationDeletionCacheConsumerID is the session cache consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionCacheConsumerID = "identity/session/valkey"

// OrganizationDeletionCacheScope names one admitted organization deletion.
// SessionAcknowledgement is the session consumer's applied acknowledgement of
// it: the cache consumer cites the same cascade, generation and event, and
// takes its checkpoint, the organization credential epoch the session
// consumer read under lock, rather than trusting a caller's value.
type OrganizationDeletionCacheScope struct {
	TenantID               identity.TenantID
	ContractVersion        uint32
	SessionAcknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionCacheConsumer invalidates the cached projections of the
// sessions the session consumer revoked for a deleted organization, then
// seals its applied acknowledgement. Run it after the session consumer has
// acknowledged; the caller records the acknowledgement with the organization
// owner.
type OrganizationDeletionCacheConsumer struct {
	cache *Cache
	key   identity.LifecycleAcknowledgementEvidenceKey
	now   func() time.Time
}

// NewOrganizationDeletionCacheConsumer borrows the cache without IO.
func NewOrganizationDeletionCacheConsumer(cache *Cache, key identity.LifecycleAcknowledgementEvidenceKey) (*OrganizationDeletionCacheConsumer, error) {
	if cache == nil || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return nil, ErrInvalidInput
	}
	return &OrganizationDeletionCacheConsumer{cache: cache, key: key, now: time.Now}, nil
}

// Apply invalidates every page the revoked iterator yields and, once it is
// exhausted, seals the applied acknowledgement. revoked returns the next
// page of revoked session IDs after after, empty at the end. A failed or
// unknown invalidation returns its error and no acknowledgement: retry.
func (c *OrganizationDeletionCacheConsumer) Apply(ctx context.Context, s OrganizationDeletionCacheScope, revoked func(ctx context.Context, after string) ([]string, error)) (identity.LifecycleAcknowledgementV1, error) {
	if c == nil || ctx == nil || revoked == nil || s.ContractVersion == 0 || !s.SessionAcknowledgement.Valid() {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	upstream := s.SessionAcknowledgement.Record()
	if upstream.ConsumerID != "identity/session" || upstream.Status != identity.LifecycleAcknowledgementApplied || upstream.CheckpointVersion < 2 {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	after := ""
	for {
		page, err := revoked(ctx, after)
		if err != nil {
			return identity.LifecycleAcknowledgementV1{}, err
		}
		if len(page) == 0 {
			break
		}
		for _, id := range page {
			if id <= after {
				return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
			}
			if err = c.cache.Invalidate(ctx, s.TenantID, id); err != nil {
				return identity.LifecycleAcknowledgementV1{}, err
			}
			after = id
		}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: upstream.CascadeID, Generation: upstream.Generation, ConsumerID: OrganizationDeletionCacheConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: upstream.EventProfile, EventID: upstream.EventID, EventSchemaMajor: upstream.EventSchemaMajor, EventSchemaMinor: upstream.EventSchemaMinor, CheckpointVersion: upstream.CheckpointVersion, MutationVersion: upstream.CheckpointVersion,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: c.now().UnixMicro()}, c.key)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	return ack, nil
}
