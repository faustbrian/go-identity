package apikeyvalkey

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestAcknowledgeOrganizationDeletionRequiresAnAdvancedEpoch(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{61})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionCacheScope{CascadeID: cascade, Generation: 1, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", OrganizationCredentialVersion: 3}
	ack, err := AcknowledgeOrganizationDeletion(scope, key, time.Now())
	r := ack.Record()
	if err != nil || !ack.Valid() || r.ConsumerID != OrganizationDeletionCacheConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 3 {
		t.Fatal("the cache consumer did not acknowledge applied", err, r)
	}
	// An organization whose credential epoch never advanced still has
	// reachable projections; that is never a deletion acknowledgement.
	scope.OrganizationCredentialVersion = 1
	if _, err := AcknowledgeOrganizationDeletion(scope, key, time.Now()); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an unadvanced epoch was acknowledged", err)
	}
}
