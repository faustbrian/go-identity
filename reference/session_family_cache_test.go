package reference

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func sessionFamilyCacheEvent(t *testing.T, tenant identity.TenantID) identity.LifecycleEnvelopeV1 {
	t.Helper()
	event, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: "AQEBAQEBAQEBAQEBAQEBAQ", CommandID: "AgICAgICAgICAgICAgICAg", TenantID: tenant,
		Schema: identity.LifecycleSessionFamilyRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionFamilyV1, AggregateID: "AwMDAwMDAwMDAwMDAwMDAw", AggregateVersion: 2,
		Actor:         identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: "BAQEBAQEBAQEBAQEBAQEBA"},
		PolicyVersion: 1, CorrelationID: "BQUFBQUFBQUFBQUFBQUFBQ", OccurredAtMicroseconds: time.Now().UnixMicro(),
		SessionFamilyRevoked: identity.LifecycleSessionFamilyRevokedPayloadV1{BeforeVersion: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestSessionFamilyCacheSelectionRetainsOriginalPrerequisites(t *testing.T) {
	selected := func() StoreConfiguration {
		return StoreConfiguration{Session: &SessionConfiguration{
			RotationHistory: true, CanonicalLifecycleHistory: true, CanonicalFamilyCacheHistory: true,
			Cache: &SessionCacheConfiguration{}, CanonicalFamilyCache: &SessionFamilyCacheConfiguration{ActorID: "BAQEBAQEBAQEBAQEBAQEBA"},
		}}
	}
	if err := validateSessionFamilyCacheSelection(selected()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*SessionConfiguration){
		"rotation history": func(c *SessionConfiguration) { c.RotationHistory = false },
		"outbox history":   func(c *SessionConfiguration) { c.CanonicalLifecycleHistory = false },
		"family history":   func(c *SessionConfiguration) { c.CanonicalFamilyCacheHistory = false },
		"cache":            func(c *SessionConfiguration) { c.Cache = nil },
		"actor":            func(c *SessionConfiguration) { c.CanonicalFamilyCache.ActorID = "client-actor" },
	} {
		t.Run(name, func(t *testing.T) {
			c := selected()
			change(c.Session)
			if validateSessionFamilyCacheSelection(c) == nil {
				t.Fatal("incomplete family profile selected")
			}
		})
	}
	c := selected()
	c.Session.CanonicalFamilyCache = nil
	c.Session.Cache = nil
	if err := validateSessionFamilyCacheSelection(c); err != nil {
		t.Fatal("retained history acquired runtime dependency", err)
	}
	if c.Session.CanonicalCacheHistory {
		t.Fatal("family selection changed single-session checkpoint selection")
	}
}

func TestSessionFamilyCacheRetainedHistorySurvivesExecutionRedaction(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{session: &sessionState{
		familyCache: &sessionFamilyCacheState{history: true, repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}},
	}}}}
	steps, err := stores.CanonicalSessionFamilyCacheMigrationSource().Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal("retained family expansion unavailable", err)
	}
	if _, err := stores.sessionFamilyCacheMigrationCatalog(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := (StoreSet{}).CanonicalSessionFamilyCacheMigrationSource().Load(t.Context()); err == nil {
		t.Fatal("unselected expansion became runnable")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := stores.CanonicalSessionFamilyCacheMigrationSource().Load(ctx); err == nil || len(steps) != 0 {
		t.Fatal("cancelled expansion returned history")
	}
	if stores.state.features.session.config.Execution.Repository != (sessionpg.Config{}) {
		t.Fatal("family history restored redacted execution")
	}
	stores.state.features.composed = true
	stores.state.features.session.canonicalLifecycleHistory = true
	stores.state.features.session.cache = &sessionCacheState{}
	if h, err := FeatureSet(stores).CanonicalSessionFamilyCache(); err == nil || h != nil {
		t.Fatal("retained-only history activated worker")
	}
}

func TestSessionFamilyCacheHandleRequiresOriginalGraphAdmission(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	state := &storeState{lifetime: ctx, tenants: map[string]*tenantRecovery{string(tenant): {}}, features: &featureState{
		composed: true, timeout: time.Second, session: &sessionState{canonicalLifecycleHistory: true, cache: &sessionCacheState{},
			familyCache: &sessionFamilyCacheState{history: true, guard: new(sessionpg.FamilyReplayGuard)}},
	}}
	handle, err := (FeatureSet{state: state}).CanonicalSessionFamilyCache()
	if err != nil || handle == nil {
		t.Fatal("selected lazy handle unavailable", err)
	}
	deny := func(call context.Context, event identity.LifecycleEnvelopeV1) {
		t.Helper()
		if got, err := handle.Apply(call, event); err == nil || got != (sessionpg.CanonicalSessionCacheProgress{}) {
			t.Fatal("unadmitted graph applied family event", err)
		}
		if got, err := handle.Status(call, event); err == nil || got != (sessionpg.CanonicalSessionCacheProgress{}) {
			t.Fatal("unadmitted graph disclosed history", err)
		}
		if got, err := handle.CheckReplay(call, sessionpg.FamilyReplayInput{TenantID: event.Record().TenantID}); err == nil || got.Binding.CommandID != "" {
			t.Fatal("unadmitted graph reached original guard", err)
		}
		if state.active != 0 {
			t.Fatal("failed admission leaked graph custody")
		}
	}
	event := sessionFamilyCacheEvent(t, tenant)
	deny(t.Context(), event)
	state.features.ready = true
	deny(t.Context(), event) // No initialized concrete projection.
	deny(t.Context(), sessionFamilyCacheEvent(t, "BwcHBwcHBwcHBwcHBwcHBw"))
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	deny(nil, event)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	deny(cancelled, event)
	deny(t.Context(), canonicalSessionCacheEvent(t, tenant))
	state.closed = true
	deny(t.Context(), event)
	if h, err := (FeatureSet{state: state}).CanonicalSessionFamilyCache(); err == nil || h != nil {
		t.Fatal("closed graph returned worker")
	}
	if fmt.Sprintf("%#v", handle) != "reference.CanonicalSessionFamilyCacheService(redacted)" {
		t.Fatal("worker diagnostics traversed graph")
	}
	if _, err := json.Marshal(handle); err == nil {
		t.Fatal("worker graph custody serialized")
	}
}

func TestSessionFamilyReplayHTTPRequiresRefreshCookieAndFamilyConsumer(t *testing.T) {
	selected := func() StoreConfiguration {
		return StoreConfiguration{
			HTTPSession: &HTTPSessionConfiguration{Transport: session.CredentialCookie, Refresh: &HTTPSessionRefreshConfiguration{}, FamilyReplayRevocation: true},
			Session:     &SessionConfiguration{CanonicalFamilyCache: &SessionFamilyCacheConfiguration{ActorID: "BAQEBAQEBAQEBAQEBAQEBA"}},
		}
	}
	if err := validateSessionFamilyReplayHTTP(selected()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*StoreConfiguration){
		"refresh":         func(c *StoreConfiguration) { c.HTTPSession.Refresh = nil },
		"bearer":          func(c *StoreConfiguration) { c.HTTPSession.Transport = session.CredentialBearer },
		"family consumer": func(c *StoreConfiguration) { c.Session.CanonicalFamilyCache = nil },
		"session":         func(c *StoreConfiguration) { c.Session = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := selected()
			change(&c)
			if validateSessionFamilyReplayHTTP(c) == nil {
				t.Fatal("incomplete family replay route selected")
			}
		})
	}
	c := selected()
	c.HTTPSession.FamilyReplayRevocation = false
	c.Session.CanonicalFamilyCache = nil
	if err := validateSessionFamilyReplayHTTP(c); err != nil {
		t.Fatal("unselected route required the family consumer", err)
	}
}

func TestSessionFamilyCacheMigrationNamespaceFitsLedgerGrammar(t *testing.T) {
	// go-migrations accepts 1..46-byte lowercase snake-case namespaces.
	if n := len(CanonicalSessionFamilyCacheMigrationNamespace); n == 0 || n > 46 {
		t.Fatal("family migration namespace exceeds the ledger grammar", n)
	}
}
