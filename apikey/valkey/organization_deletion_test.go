package apikeyvalkey

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func apikeyAcknowledgement(t *testing.T, consumer string, checkpoint uint64) identity.LifecycleAcknowledgementV1 {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{60})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: cascade, Generation: 1, ConsumerID: consumer, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: identity.LifecycleAcknowledgementApplied}, key)
	if err != nil {
		t.Fatal(err)
	}
	return ack
}

func TestAcknowledgeOrganizationDeletionFollowsTheAPIKeyAcknowledgement(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{61})
	if err != nil {
		t.Fatal(err)
	}
	upstream := apikeyAcknowledgement(t, "identity/apikey", 3)
	ack, err := AcknowledgeOrganizationDeletion(OrganizationDeletionCacheScope{ContractVersion: 1, APIKeyAcknowledgement: upstream}, key, time.Now())
	r, u := ack.Record(), upstream.Record()
	if err != nil || !ack.Valid() || r.ConsumerID != OrganizationDeletionCacheConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 3 || r.CascadeID != u.CascadeID || r.EventID != u.EventID {
		t.Fatal("the cache consumer did not acknowledge applied from the API-key acknowledgement", err, r)
	}
	// An organization whose credential epoch never advanced still has
	// reachable projections; that is never a deletion acknowledgement.
	for name, upstream := range map[string]identity.LifecycleAcknowledgementV1{
		"unadvanced epoch": apikeyAcknowledgement(t, "identity/apikey", 1),
		"another consumer": apikeyAcknowledgement(t, "identity/session", 3),
		"missing":          {},
	} {
		if _, err := AcknowledgeOrganizationDeletion(OrganizationDeletionCacheScope{ContractVersion: 1, APIKeyAcknowledgement: upstream}, key, time.Now()); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(name, "was accepted", err)
		}
	}
}
