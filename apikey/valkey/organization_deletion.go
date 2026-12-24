package apikeyvalkey

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationDeletionCacheConsumerID is the API-key cache consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionCacheConsumerID = "identity/apikey/valkey"

// OrganizationDeletionCacheScope names one admitted organization deletion, the
// lifecycle event its acknowledgement cites, and the organization credential
// epoch that is its checkpoint.
type OrganizationDeletionCacheScope struct {
	CascadeID                     identity.CascadeID
	Generation                    uint64
	ContractVersion               uint32
	EventProfile                  identity.LifecycleEventProfileV1
	EventID                       string
	OrganizationCredentialVersion uint64
}

// AcknowledgeOrganizationDeletion seals the API-key cache's applied
// acknowledgement of an organization deletion. Every organization key's
// positive projection is addressed by the organization's version and
// credential version (OrganizationPositiveProjectionLookup), and archive and
// deletion each advance the credential version, so no projection made before
// the deletion can be looked up again; the cache holds no organization index
// to sweep. Record the acknowledgement with the organization owner after the
// API-key consumer has acknowledged.
func AcknowledgeOrganizationDeletion(s OrganizationDeletionCacheScope, key identity.LifecycleAcknowledgementEvidenceKey, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	if key == (identity.LifecycleAcknowledgementEvidenceKey{}) || s.Generation == 0 || s.ContractVersion == 0 || s.OrganizationCredentialVersion < 2 || now.IsZero() {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: OrganizationDeletionCacheConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: s.OrganizationCredentialVersion, MutationVersion: s.OrganizationCredentialVersion,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro()}, key)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, ErrInvalidInput
	}
	return ack, nil
}
