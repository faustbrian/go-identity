package sessionvalkey

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func sessionAcknowledgement(t *testing.T, consumer string, status identity.LifecycleAcknowledgementStatus, checkpoint uint64) identity.LifecycleAcknowledgementV1 {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{58})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{CascadeID: cascade, Generation: 1, ConsumerID: consumer, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status}
	if status == identity.LifecycleAcknowledgementPending {
		spec.CheckpointVersion, spec.MutationVersion, spec.LimitationCode = 0, 0, identity.LifecycleLimitationDependencyUnavailable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
	if err != nil {
		t.Fatal(err)
	}
	return ack
}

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
	upstream := sessionAcknowledgement(t, "identity/session", identity.LifecycleAcknowledgementApplied, 3)
	scope := OrganizationDeletionCacheScope{TenantID: "tenant-a", ContractVersion: 1, SessionAcknowledgement: upstream}
	// An exhausted iteration ends at its first empty page; a second read
	// past the end fails, so a consumer that loops on an empty page stops.
	empty := func(context.Context, string) ([]string, error) { return nil, nil }
	once := func() func(context.Context, string) ([]string, error) {
		read := false
		return func(context.Context, string) ([]string, error) {
			if read {
				return nil, errors.New("revoked read past the end")
			}
			read = true
			return nil, nil
		}
	}
	ack, err := c.Apply(context.Background(), scope, once())
	r, u := ack.Record(), upstream.Record()
	if err != nil || !ack.Valid() || r.ConsumerID != OrganizationDeletionCacheConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 3 || r.CascadeID != u.CascadeID || r.EventID != u.EventID {
		t.Fatal("an exhausted iteration did not acknowledge applied from the session acknowledgement", err, r)
	}
	failure := errors.New("primary unavailable")
	if ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return nil, failure }); !errors.Is(err, failure) || ack.Valid() {
		t.Fatal("a failed page acknowledged", err)
	}
	if ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return []string{""}, nil }); !errors.Is(err, ErrInvalidInput) || ack.Valid() {
		t.Fatal("a non-advancing page acknowledged", err)
	}
	for name, ack := range map[string]identity.LifecycleAcknowledgementV1{
		"another consumer": sessionAcknowledgement(t, "identity/apikey", identity.LifecycleAcknowledgementApplied, 3),
		"pending session":  sessionAcknowledgement(t, "identity/session", identity.LifecycleAcknowledgementPending, 0),
		"missing":          {},
	} {
		invalid := scope
		invalid.SessionAcknowledgement = ack
		if _, err := c.Apply(context.Background(), invalid, empty); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(name, "was accepted as the session acknowledgement", err)
		}
	}
	// An invalidation that fails ends the iteration with its error.
	if ack, err := c.Apply(context.Background(), scope, func(context.Context, string) ([]string, error) { return []string{"session-a"}, nil }); !errors.Is(err, ErrInvalidInput) || ack.Valid() {
		t.Fatal("a failed invalidation acknowledged", err)
	}
}
