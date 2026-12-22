package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

type familyPublisherCall struct {
	kind string // "publish" or "apply"
	id   string
}

type familyPublisherFixture struct {
	calls      []familyPublisherCall
	publishErr error
	applyErrs  []error // consumed one per Apply call; nil after exhaustion
	confirmed  bool
}

func (f *familyPublisherFixture) publisher(tenant identity.TenantID) *sessionFamilyCachePublisher {
	return &sessionFamilyCachePublisher{
		next: familyPublisherNext{f},
		apply: func(_ context.Context, event identity.LifecycleEnvelopeV1) error {
			f.calls = append(f.calls, familyPublisherCall{"apply", string(event.Record().EventID)})
			if len(f.applyErrs) > 0 {
				err := f.applyErrs[0]
				f.applyErrs = f.applyErrs[1:]
				if err != nil {
					return err
				}
			}
			f.confirmed = true // A later Apply of a confirmed event is a no-op.
			return nil
		},
		serves: func(t identity.TenantID) bool { return t == tenant },
	}
}

type familyPublisherNext struct{ f *familyPublisherFixture }

func (n familyPublisherNext) Publish(_ context.Context, e outbox.Envelope) error {
	n.f.calls = append(n.f.calls, familyPublisherCall{"publish", e.ID})
	return n.f.publishErr
}

func familyEnvelope(t *testing.T, id string, event identity.LifecycleEnvelopeV1) outbox.Envelope {
	t.Helper()
	wire, err := event.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return outbox.Envelope{ID: id, Payload: wire}
}

func familyPublisherState(ctx context.Context, tenant identity.TenantID) *storeState {
	return &storeState{lifetime: ctx, tenants: map[string]*tenantRecovery{string(tenant): {}}, features: &featureState{
		composed: true, ready: true, timeout: time.Second, session: &sessionState{canonicalLifecycleHistory: true, cache: &sessionCacheState{},
			familyCache: &sessionFamilyCacheState{history: true, guard: new(sessionpg.FamilyReplayGuard)}},
	}}
}

func TestSessionFamilyCachePublisherPublishesBeforeApplyAndRetries(t *testing.T) {
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	event := sessionFamilyCacheEvent(t, tenant)
	envelope := familyEnvelope(t, "family", event)
	failure := errors.New("unknown confirmation")
	f := &familyPublisherFixture{applyErrs: []error{failure}}
	p := f.publisher(tenant)
	// First delivery: published downstream, Apply fails, error returned so
	// the relay retries the same envelope.
	if err := p.Publish(t.Context(), envelope); !errors.Is(err, failure) {
		t.Fatal("failed Apply was hidden from the relay", err)
	}
	if len(f.calls) != 2 || f.calls[0] != (familyPublisherCall{"publish", "family"}) || f.calls[1].kind != "apply" || f.confirmed {
		t.Fatal("family event was not published before Apply", f.calls)
	}
	// Retry: duplicate publish, then Apply succeeds.
	if err := p.Publish(t.Context(), envelope); err != nil || len(f.calls) != 4 || f.calls[2].kind != "publish" || f.calls[3].kind != "apply" || !f.confirmed {
		t.Fatal("retry did not republish and then confirm", err, f.calls)
	}
	// A later duplicate delivery after confirmation publishes and no-ops.
	if err := p.Publish(t.Context(), envelope); err != nil || len(f.calls) != 6 || !f.confirmed {
		t.Fatal("confirmed duplicate delivery failed", err, f.calls)
	}
}

func TestSessionFamilyCachePublisherSkipsApplyWhenPublishFails(t *testing.T) {
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	broker := errors.New("broker down")
	f := &familyPublisherFixture{publishErr: broker}
	if err := f.publisher(tenant).Publish(t.Context(), familyEnvelope(t, "family", sessionFamilyCacheEvent(t, tenant))); !errors.Is(err, broker) || len(f.calls) != 1 {
		t.Fatal("Apply ran although the broker refused the event", err, f.calls)
	}
}

func TestSessionFamilyCachePublisherPassesOtherEnvelopesThrough(t *testing.T) {
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	for name, envelope := range map[string]outbox.Envelope{
		"other payload":   {ID: "other", Payload: []byte(`{"not":"lifecycle"}`)},
		"single-session":  familyEnvelope(t, "single", canonicalSessionCacheEvent(t, tenant)),
		"unserved family": familyEnvelope(t, "foreign", sessionFamilyCacheEvent(t, "BwcHBwcHBwcHBwcHBwcHBw")),
	} {
		f := &familyPublisherFixture{applyErrs: []error{errors.New("must not apply")}}
		if err := f.publisher(tenant).Publish(t.Context(), envelope); err != nil || len(f.calls) != 1 || f.calls[0].kind != "publish" {
			t.Fatal("non-applicable envelope was not passed through untouched", name, err, f.calls)
		}
	}
}

func TestSessionFamilyCachePublisherRequiresSelectionAndNext(t *testing.T) {
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	if _, err := (FeatureSet{state: familyPublisherState(t.Context(), tenant)}).CanonicalSessionFamilyCachePublisher(nil); err == nil {
		t.Fatal("publisher accepted no downstream publisher")
	}
	state := familyPublisherState(t.Context(), tenant)
	state.features.session.familyCache.guard = nil
	var unavailable identity.UnavailableError
	if _, err := (FeatureSet{state: state}).CanonicalSessionFamilyCachePublisher(&familyPublisherNext{&familyPublisherFixture{}}); !errors.As(err, &unavailable) {
		t.Fatal("unselected family consumer returned a publisher", err)
	}
	// The real composition publishes first: with no initialized cache, Apply
	// fails after the downstream publish and the error reaches the relay.
	f := &familyPublisherFixture{}
	publisher, err := (FeatureSet{state: familyPublisherState(t.Context(), tenant)}).CanonicalSessionFamilyCachePublisher(familyPublisherNext{f})
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.Publish(t.Context(), familyEnvelope(t, "family", sessionFamilyCacheEvent(t, tenant))); err == nil || len(f.calls) != 1 || f.calls[0].kind != "publish" {
		t.Fatal("composed publisher did not publish before a failing Apply", err, f.calls)
	}
	if fmt.Sprintf("%#v", publisher) != "reference.sessionFamilyCachePublisher(redacted)" {
		t.Fatal("publisher diagnostics traversed graph")
	}
	if _, err := json.Marshal(publisher); err == nil {
		t.Fatal("publisher graph custody serialized")
	}
}
