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
// relay publisher so a committed session_family.revoked.v1 event reaches the
// graph's Valkey cache as the relay delivers it, instead of waiting for cached
// positives to expire. It claims nothing itself and starts no goroutine: the
// deployment's relay.Relay stays the only outbox consumer.
//
// For a family event of a tenant this graph serves, Publish first applies it
// through CanonicalSessionFamilyCacheService.Apply, then delegates to next.
// An Apply error, including an unknown confirmation outcome, is returned
// without publishing, so the relay retries the exact event; confirmed
// duplicates are idempotent. A permanently failing Apply therefore also holds
// back that event's broker publication until the relay's MaxAttempts. All other
// envelopes, and family events of other tenants, go straight to next.
func (f FeatureSet) CanonicalSessionFamilyCachePublisher(next relay.Publisher) (relay.Publisher, error) {
	if next == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_family_cache_publisher"}
	}
	worker, err := f.CanonicalSessionFamilyCache()
	if err != nil {
		return nil, err
	}
	return &sessionFamilyCachePublisher{worker: worker, next: next}, nil
}

type sessionFamilyCachePublisher struct {
	worker *CanonicalSessionFamilyCacheService
	next   relay.Publisher
}

func (p *sessionFamilyCachePublisher) Publish(ctx context.Context, envelope outbox.Envelope) error {
	event, err := identity.ParseLifecycleEnvelopeV1(envelope.Payload)
	if err == nil && event.Record().Schema == identity.LifecycleSessionFamilyRevokedV1 && p.serves(event.Record().TenantID) {
		if _, err := p.worker.Apply(ctx, event); err != nil {
			return err
		}
	}
	return p.next.Publish(ctx, envelope)
}

// serves reports whether this graph admits the tenant. Read-only after
// composition, so no lock is needed; Apply still enforces full admission.
func (p *sessionFamilyCachePublisher) serves(tenant identity.TenantID) bool {
	return p.worker.state.tenants[string(tenant)] != nil
}

func (*sessionFamilyCachePublisher) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.sessionFamilyCachePublisher(redacted)")
}

func (*sessionFamilyCachePublisher) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
