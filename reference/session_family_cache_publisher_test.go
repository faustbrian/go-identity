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

type recordingFamilyPublisher struct{ published []outbox.Envelope }

func (r *recordingFamilyPublisher) Publish(_ context.Context, e outbox.Envelope) error {
	r.published = append(r.published, e)
	return nil
}

func familyPublisherState(ctx context.Context, tenant identity.TenantID) *storeState {
	return &storeState{lifetime: ctx, tenants: map[string]*tenantRecovery{string(tenant): {}}, features: &featureState{
		composed: true, ready: true, timeout: time.Second, session: &sessionState{canonicalLifecycleHistory: true, cache: &sessionCacheState{},
			familyCache: &sessionFamilyCacheState{history: true, guard: new(sessionpg.FamilyReplayGuard)}},
	}}
}

func TestSessionFamilyCachePublisherAppliesBeforePublishing(t *testing.T) {
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	state := familyPublisherState(t.Context(), tenant)
	next := &recordingFamilyPublisher{}
	publisher, err := (FeatureSet{state: state}).CanonicalSessionFamilyCachePublisher(next)
	if err != nil {
		t.Fatal(err)
	}
	payload := func(event identity.LifecycleEnvelopeV1) []byte {
		t.Helper()
		wire, err := event.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	// The graph has no initialized cache projection, so Apply fails: the
	// served family event must not be published, letting the relay retry it.
	if err := publisher.Publish(t.Context(), outbox.Envelope{ID: "family", Payload: payload(sessionFamilyCacheEvent(t, tenant))}); err == nil || len(next.published) != 0 {
		t.Fatal("failed cache Apply still published the family event", err)
	}
	for name, envelope := range map[string]outbox.Envelope{
		"other payload":   {ID: "other", Payload: []byte(`{"not":"lifecycle"}`)},
		"single-session":  {ID: "single", Payload: payload(canonicalSessionCacheEvent(t, tenant))},
		"unserved family": {ID: "foreign", Payload: payload(sessionFamilyCacheEvent(t, "BwcHBwcHBwcHBwcHBwcHBw"))},
	} {
		before := len(next.published)
		if err := publisher.Publish(t.Context(), envelope); err != nil || len(next.published) != before+1 || next.published[before].ID != envelope.ID {
			t.Fatal("non-applicable envelope was not passed through", name, err)
		}
	}
	if fmt.Sprintf("%#v", publisher) != "reference.sessionFamilyCachePublisher(redacted)" {
		t.Fatal("publisher diagnostics traversed graph")
	}
	if _, err := json.Marshal(publisher); err == nil {
		t.Fatal("publisher graph custody serialized")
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
	if _, err := (FeatureSet{state: state}).CanonicalSessionFamilyCachePublisher(&recordingFamilyPublisher{}); !errors.As(err, &unavailable) {
		t.Fatal("unselected family consumer returned a publisher", err)
	}
}
