package sessionvalkey

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestOrganizationDeletionCacheConsumerAcknowledgesOnlyAnExhaustedIteration(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{59})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewOrganizationDeletionCacheConsumer(nil, key); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a consumer without a cache was built", err)
	}
	c, err := NewOrganizationDeletionCacheConsumer(&Cache{}, key)
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionCacheScope{TenantID: "tenant-a", CascadeID: cascade, Generation: 1, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", OrganizationCredentialVersion: 3}
	ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return nil, nil })
	r := ack.Record()
	if err != nil || !ack.Valid() || r.ConsumerID != OrganizationDeletionCacheConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 3 {
		t.Fatal("an exhausted iteration did not acknowledge applied", err, r)
	}
	failure := errors.New("primary unavailable")
	if ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return nil, failure }); !errors.Is(err, failure) || ack.Valid() {
		t.Fatal("a failed page acknowledged", err)
	}
	if ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return []string{""}, nil }); !errors.Is(err, ErrInvalidInput) || ack.Valid() {
		t.Fatal("a non-advancing page acknowledged", err)
	}
	invalid := scope
	invalid.OrganizationCredentialVersion = 0
	if _, err := c.Apply(context.Background(), invalid, func(context.Context, string) ([]string, error) { return nil, nil }); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a scope without the credential epoch acknowledged", err)
	}
}
