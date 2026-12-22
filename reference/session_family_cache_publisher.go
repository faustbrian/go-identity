package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
	"github.com/faustbrian/go-transactional-outbox/v2/relay"
)

// CanonicalSessionFamilyCachePublisher wraps the deployment's existing outbox
// relay publisher so a committed session_family.revoked.v1 event also reaches
// the graph's Valkey cache as the relay delivers it, instead of cached
// positives lingering until they expire. It claims nothing itself and starts
// no goroutine: the deployment's relay.Relay stays the only outbox consumer.
//
// Publish always delegates to next first. Only after next succeeds, and only
// for a family event of a tenant this graph serves, does it call
// CanonicalSessionFamilyCacheService.Apply. An Apply error, including an
// unknown confirmation outcome, is returned so the relay retries; the retry
// publishes the same envelope again (the relay is at-least-once) and repeats
// Apply, which is a no-op once confirmed. If Apply still fails at the relay's
// MaxAttempts, the message is dead-lettered after it was already published:
// only the cache effect is lost, and cached positives still expire at their
// bounded cache age. Stop the relay before closing the graph; after Close,
// Apply fails and the relay retries until MaxAttempts.
func (f FeatureSet) CanonicalSessionFamilyCachePublisher(next relay.Publisher) (relay.Publisher, error) {
	if next == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_family_cache_publisher"}
	}
	worker, err := f.CanonicalSessionFamilyCache()
	if err != nil {
		return nil, err
	}
	tenants := worker.state.tenants // Fixed at composition; read-only afterwards.
	return &sessionFamilyCachePublisher{
		next: next,
		apply: func(ctx context.Context, event identity.LifecycleEnvelopeV1) error {
			_, err := worker.Apply(ctx, event)
			return err
		},
		serves: func(tenant identity.TenantID) bool { return tenants[string(tenant)] != nil },
	}, nil
}

type sessionFamilyCachePublisher struct {
	next   relay.Publisher
	apply  func(context.Context, identity.LifecycleEnvelopeV1) error
	serves func(identity.TenantID) bool
}

func (p *sessionFamilyCachePublisher) Publish(ctx context.Context, envelope outbox.Envelope) error {
	if err := p.next.Publish(ctx, envelope); err != nil {
		return err
	}
	event, err := identity.ParseLifecycleEnvelopeV1(envelope.Payload)
	if err != nil || event.Record().Schema != identity.LifecycleSessionFamilyRevokedV1 || !p.serves(event.Record().TenantID) {
		return nil
	}
	return p.apply(ctx, event)
}

func (*sessionFamilyCachePublisher) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.sessionFamilyCachePublisher(redacted)")
}

func (*sessionFamilyCachePublisher) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
