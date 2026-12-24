package sessionvalkey

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationDeletionCacheConsumerID is the session cache consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionCacheConsumerID = "identity/session/valkey"

// OrganizationDeletionCacheScope names one admitted organization deletion, the
// lifecycle event its acknowledgement cites, and the organization credential
// epoch that is its checkpoint.
type OrganizationDeletionCacheScope struct {
	TenantID                      identity.TenantID
	CascadeID                     identity.CascadeID
	Generation                    uint64
	ContractVersion               uint32
	EventProfile                  identity.LifecycleEventProfileV1
	EventID                       string
	OrganizationCredentialVersion uint64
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
	if c == nil || ctx == nil || revoked == nil || s.Generation == 0 || s.ContractVersion == 0 || s.OrganizationCredentialVersion == 0 {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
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
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: OrganizationDeletionCacheConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: s.OrganizationCredentialVersion, MutationVersion: s.OrganizationCredentialVersion,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: c.now().UnixMicro()}, c.key)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	return ack, nil
}
