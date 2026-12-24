package apikeyvalkey

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationDeletionCacheConsumerID is the API-key cache consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionCacheConsumerID = "identity/apikey/valkey"

// OrganizationDeletionCacheScope names one admitted organization deletion.
// APIKeyAcknowledgement is the API-key consumer's applied acknowledgement of
// it: the cache consumer cites the same cascade, generation and event, and
// takes its checkpoint, the organization credential epoch the API-key
// consumer observed, rather than trusting a caller's value.
type OrganizationDeletionCacheScope struct {
	ContractVersion       uint32
	APIKeyAcknowledgement identity.LifecycleAcknowledgementV1
}

// AcknowledgeOrganizationDeletion seals the API-key cache's applied
// acknowledgement of an organization deletion. Every organization key's
// positive projection is addressed by the organization's version and
// credential version (OrganizationPositiveProjectionLookup), and archive and
// deletion each advance the credential version, so no projection made before
// the deletion can be looked up again; the cache holds no organization index
// to sweep. Record the acknowledgement with the organization owner beside the
// API-key consumer's.
func AcknowledgeOrganizationDeletion(s OrganizationDeletionCacheScope, key identity.LifecycleAcknowledgementEvidenceKey, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	if key == (identity.LifecycleAcknowledgementEvidenceKey{}) || s.ContractVersion == 0 || !s.APIKeyAcknowledgement.Valid() || now.IsZero() {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	upstream := s.APIKeyAcknowledgement.Record()
	if upstream.ConsumerID != "identity/apikey" || upstream.Status != identity.LifecycleAcknowledgementApplied || upstream.CheckpointVersion < 2 {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: upstream.CascadeID, Generation: upstream.Generation, ConsumerID: OrganizationDeletionCacheConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: upstream.EventProfile, EventID: upstream.EventID, EventSchemaMajor: upstream.EventSchemaMajor, EventSchemaMinor: upstream.EventSchemaMinor, CheckpointVersion: upstream.CheckpointVersion, MutationVersion: upstream.CheckpointVersion,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro()}, key)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	return ack, nil
}
